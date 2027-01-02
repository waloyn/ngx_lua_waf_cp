local _M = {}
local cjson = require "cjson.safe"
local api = require "api"
local auth = require "auth"

-- 登录防爆破阈值：单 IP 5 分钟内最多允许 10 次失败尝试
local LOGIN_FAIL_LIMIT = 10
local LOGIN_FAIL_WINDOW = 300

-- 构建带安全属性的Cookie字符串
local function buildCookieStr(name, value, options)
    local cookie = name .. "=" .. value .. "; path=/; HttpOnly; SameSite=Strict"
    if ngx.var.scheme == "https" then
        cookie = cookie .. "; Secure"
    end
    if options and options.expires then
        cookie = cookie .. "; expires=" .. options.expires
    end
    return cookie
end

-- 响应JSON数据
local function response(data, code)
    code = code or 200
    auth.refreshSession() -- response terminates the request; refresh before ngx.exit
    ngx.status = code
    ngx.header.content_type = "application/json; charset=utf-8"
    ngx.say(cjson.encode({
        code = code,
        data = data,
        timestamp = ngx.time()
    }))
    ngx.exit(code)
end

-- 获取POST/PUT请求体（兼容大报文落盘与安全 JSON 解码）
local function getRequestBody()
    local data = require('request').readBody(524288)
    if not data or data == "" then
        return nil
    end
    local decoded, err = cjson.decode(data)
    if type(decoded) ~= 'table' then
        ngx.log(ngx.WARN, "Failed to decode request JSON body: ", tostring(err))
        return nil
    end
    return decoded
end

-- 归一化 query 参数：重复参数在 ngx.req.get_uri_args() 中是 table，避免把 table 当字符串使用导致 500
local function argString(v)
    if type(v) == 'string' then return v end
    return nil
end

-- 检查用户认证
local function checkAuth()
    if not auth.validateSession() then
        response({ message = "Unauthorized" }, 401)
        return false
    end
    return true
end

local function listResponse(ok, message, status, changed)
    response({success=ok, message=status and message or nil, changed=changed,
        publication=require('publication').status()}, status)
end

-- 路由处理函数
function _M.handle()
    if ensure_config_fresh then ensure_config_fresh() end
    local uri = ngx.var.uri
    local method = ngx.req.get_method()

    -- 登录接口（含防暴力破解速率限制）
    if uri == "/api/login" and method == "POST" then
        local client_ip = ngx.var.remote_addr or "unknown"
        local fail_key = "login_fail:" .. client_ip
        local sessions_dict = ngx.shared.sessions
        local fail_count = sessions_dict and tonumber(sessions_dict:get(fail_key) or 0) or 0
        if fail_count >= LOGIN_FAIL_LIMIT then
            response({ message = "Too many login attempts, please try again later" }, 429)
            return
        end

        local data = getRequestBody()
        if not data or type(data.username) ~= "string" or type(data.password) ~= "string" then
            response({ message = "Invalid request" }, 400)
            return
        end
        local session_id, csrf_token = auth.authenticate(data.username, data.password)
        if session_id then
            if sessions_dict then
                sessions_dict:delete(fail_key)
            end
            ngx.header["Set-Cookie"] = buildCookieStr("session_id", session_id)
            response({ message = "Login successful", csrf_token = csrf_token })
        else
            if sessions_dict then
                sessions_dict:incr(fail_key, 1, 0, LOGIN_FAIL_WINDOW)
            end
            response({ message = "Invalid credentials" }, 401)
        end
        return
    end

    -- 检查认证状态
    if string.match(uri, "^/api/") and uri ~= "/api/login" then
        if not checkAuth() then
            return
        end
        -- CSRF 验证：仅对写操作
        if method == "POST" or method == "PUT" or method == "DELETE" then
            if not auth.validateCsrf() then
                response({ message = "CSRF token invalid" }, 403)
                return
            end
        end
    end

    -- Logout is authenticated and CSRF-protected like every other write.
    if uri == '/api/logout' and method == 'POST' then
        auth.logout(ngx.var.cookie_session_id)
        ngx.header['Set-Cookie'] = buildCookieStr('session_id', '', { expires = 'Thu, 01 Jan 1970 00:00:00 GMT' })
        response({ message = 'Logout successful' })
        return
    end

    -- 统计数据接口
    if uri == "/api/stats" and method == "GET" then
        local args = ngx.req.get_uri_args()
        local period = args and argString(args.period)
        local stats = api.getStats(period)
        response(stats)
    elseif uri == '/api/geo-status' and method == 'GET' then
        response(api.getGeoStatus())
    elseif uri == "/api/stats/attack_distribution" and method == "GET" then
        local distribution = api.getAttackDistribution()
        response(distribution)
    elseif uri == "/api/stats/request_trend" and method == "GET" then
        local trend = api.getRequestTrend()
        response(trend)

    -- 重载配置接口
    elseif uri == "/api/reload-config" and method == "POST" then
        local success, message = api.reloadConfig()
        response({ success = success, message = message, publication = require('publication').status() })

    -- IP黑名单管理接口
    elseif uri == "/api/blacklist" then
        if method == "GET" then
            local blacklist = api.getBlackList()
            response(blacklist)
        elseif method == "POST" then
            local data = getRequestBody()
            if not data or not data.ip then
                response({ message = "Invalid request" }, 400)
                return
            end
            listResponse(api.addToBlackList(data.ip))
        elseif method == "DELETE" then
            local data = getRequestBody()
            if not data or not data.ip then
                response({ message = "Invalid request" }, 400)
                return
            end
            listResponse(api.removeFromBlackList(data.ip))
        end

    -- IP白名单管理接口
    elseif uri == "/api/whitelist" then
        if method == "GET" then
            local whitelist = api.getWhiteList()
            response(whitelist)
        elseif method == "POST" then
            local data = getRequestBody()
            if not data or not data.ip then
                response({ message = "Invalid request" }, 400)
                return
            end
            listResponse(api.addToWhiteList(data.ip))
        elseif method == "DELETE" then
            local data = getRequestBody()
            if not data or not data.ip then
                response({ message = "Invalid request" }, 400)
                return
            end
            listResponse(api.removeFromWhiteList(data.ip))
        end

    -- 规则配置接口
    elseif uri == "/api/rules" then
        if method == "GET" then
            local rules = api.getRules()
            response(rules)
        end
    elseif string.match(uri, "^/api/rules/([a-zA-Z0-9_]+%.lua)$") then
        local file = string.match(uri, "^/api/rules/([a-zA-Z0-9_]+%.lua)$")
        if method == "GET" then
            local content = api.getRuleContent(file)
            if content then
                response({ content = content, revision = api.revision(content) })
            else
                response({ message = "Rule file not found" }, 404)
            end
        elseif method == "PUT" then
            local data = getRequestBody()
            if not data then
                response({ message = "Invalid request" }, 400)
                return
            end

            if data.enabled ~= nil then
                local success = api.switchRule(file, data.enabled)
                response({ success = success })
                return
            end
            if data.content ~= nil then
                local success, message, status = api.updateRule(file, data.content, data.revision)
                if not success then
                    response({ message = status and message or "Invalid rule syntax or update failed", success = false }, status or 400)
                    return
                end
                response({ success = true, revision = api.revision(data.content) })
                return
            end
            response({ message = "Invalid request" }, 400)
        end

    -- 日志查看接口
    elseif uri == "/api/logs" then
        if method == "GET" then
            local args = ngx.req.get_uri_args()
            local host = args and argString(args.host) or "127.0.0.1"
            local date = args and argString(args.date) or ngx.today()
            local limit_arg = args and argString(args.limit)
            local limit = limit_arg and tonumber(limit_arg) or 100
            local kind = args and argString(args.kind)
            local logs = api.getLogs(host, date, limit, kind)
            response(logs)
        end

    -- 文件读取接口
    elseif uri == "/api/read-file" then
        if method == "GET" then
            local args = ngx.req.get_uri_args()
            local fileName = args and argString(args.file)
            if not fileName then
                response({ message = "Missing file parameter" }, 400)
                return
            end
            local content = api.readFile(fileName)
            if content then
                response({ content = content, revision = api.revision(content) })
            else
                response({ message = "File not found or access denied: " .. tostring(fileName) }, 404)
            end
        end

    -- 文件保存接口
    elseif uri == "/api/save-file" then
        if method == "POST" then
            local data = getRequestBody()
            if not data or not data.file or not data.content then
                response({ message = "Missing file or content parameter" }, 400)
                return
            end
            local success, message, status = api.saveFile(data.file, data.content, data.revision)
            local saved = success or status == 503
            response({ success = success, saved = saved or false,
                revision = saved and api.revision(data.content) or nil,
                publication = require('publication').status(),
                message = success and '保存成功' or (status and message or '文件写入失败，请检查权限、存储空间或文件占用')
            }, success and 200 or status or 500)
        end

    -- 404错误
    else
        response({ message = "Not Found" }, 404)
    end

    response({ message = 'Method Not Allowed' }, 405)
end

return _M
