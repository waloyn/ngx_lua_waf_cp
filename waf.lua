---@diagnostic disable: need-check-nil
local localCache = require "cache"
local localCount = require "count"
local cjson = require "cjson.safe"   -- safe 版本：编码失败返回 nil+err 而非 raise
local decoder = require "decoder"
local ip = require "ip"
local behavior = require "behavior"
local challenge = require "challenge"

-- 缓存 403 页面内容（模块级缓存，只读取一次；修改 403.html 需 reload nginx）
local cached403Content = nil
local function get403Content()
    if cached403Content then
        return cached403Content
    end
    local file, err = io.open(CURRENT_PATH .. "conf.d/403.html", "r")
    if not file then
        ngx.log(ngx.ERR, "Failed to open 403.html: ", err)
        return "<html><body><h1>403 Forbidden</h1></body></html>"
    end
    cached403Content = file:read("*all")
    file:close()
    return cached403Content
end

-- HTML 转义，防止模板渲染产生 XSS
local HTML_ESCAPE_MAP = { ['&'] = '&amp;', ['<'] = '&lt;', ['>'] = '&gt;', ['"'] = '&quot;', ["'"] = '&#39;' }
local function htmlEscape(s)
    if s == nil then return "" end
    return (string.gsub(tostring(s), "[&<>\"']", HTML_ESCAPE_MAP))
end

-- 安全替换模板占位符：用 function 形式，避免替换串中 `%` 被 gsub 当元字符处理
local function safeReplace(content, placeholder, value)
    local escaped = htmlEscape(value)
    return (string.gsub(content, placeholder, function() return escaped end))
end

-- 异步写日志，避免在 access 热路径同步 IO
local function asyncLog(host, logStr)
    local ok, err = ngx.timer.at(0, function(premature, h, s)
        if premature then return end
        -- 在 timer 上下文内重新 require，避免依赖跨上下文的 upvalue（reload/worker 边界下可能为 nil）
        local ok_req, logger_mod = pcall(require, "logger")
        if not ok_req or not logger_mod then
            ngx.log(ngx.ERR, "asyncLog: failed to require logger: ", tostring(logger_mod))
            return
        end
        local hostLogger = logger_mod:new(h)
        hostLogger:log(s .. '\n')
    end, host, logStr)
    if not ok then
        ngx.log(ngx.ERR, "failed to create log timer: ", err)
    end
end

-- 日志脱敏：凭证类字段只保留名称，值打码并保留字节数（区分空值与随机串）；递归覆盖嵌套 JSON
local SECRET_NAMES = {
    'password', 'passwd', 'pwd', 'passcode', 'secret', 'token', 'apikey', 'api_key',
    'private_key', 'authorization', 'cookie', 'session', 'csrf'
}
local SECRET_KEY = {}
for _, name in ipairs(SECRET_NAMES) do SECRET_KEY[name] = true end
local function isSecretKey(k)
    k = string.lower(tostring(k))
    if SECRET_KEY[k] then return true end
    for _, name in ipairs(SECRET_NAMES) do
        if k:find(name, 1, true) then return true end
    end
    return false
end

local function redactSecrets(t)
    local nodes = 0
    local function walk(v, depth)
        if type(v) ~= 'table' then return v end
        if depth > 16 then return '***(nested)' end
        local r = {}
        for k, val in pairs(v) do
            nodes = nodes + 1
            if nodes > 4096 then
                r['__truncated__'] = '***(limit)'
                break
            end
            if isSecretKey(k) then
                if type(val) == 'table' then
                    r[k] = '***(table)'
                elseif type(val) == 'string' then
                    r[k] = '***(' .. #val .. 'B)'
                else
                    r[k] = '***'
                end
            elseif type(val) == 'table' then
                r[k] = walk(val, depth + 1)
            else
                r[k] = val
            end
        end
        return r
    end
    return walk(t, 0)
end

-- 精确处理 k=v 表单/查询串：大小写不敏感扫描所有出现的敏感键，不因前面普通文本提前终止。
local function redactFormSecrets(s)
    if type(s) ~= 'string' or s == '' then return s or '' end
    for _, name in ipairs(SECRET_NAMES) do
        local init = 1
        while true do
            local lower = s:lower()
            local from = lower:find(name, init, true)
            if not from then break end
            local to = from + #name - 1
            local eqpos = to + 1
            while true do
                local c = s:sub(eqpos, eqpos)
                if c ~= ' ' and c ~= '\t' then break end
                eqpos = eqpos + 1
            end
            if s:sub(eqpos, eqpos) ~= '=' then
                init = from + #name
            else
                local vfrom, vto = s:find('[^&%s;,"\']*', eqpos + 1)
                if not vfrom then break end
                s = s:sub(1, eqpos) .. '***(' .. (vto - vfrom + 1) .. 'B)' .. s:sub(vto + 1)
                init = eqpos + 1
            end
        end
    end
    return s
end

-- multipart 表单中按 Content-Disposition 的 name 参数脱敏字段值；容忍审计截断的正文前缀。
local function redactMultipartSecrets(raw, content_type)
    if type(raw) ~= 'string' or raw == '' or type(content_type) ~= 'string' then
        return raw or ''
    end
    local media, params = decoder.parameters(content_type)
    if media ~= 'multipart/form-data' or not params or not params.boundary then
        return raw
    end
    local boundary = params.boundary
    if #boundary < 1 or #boundary > 70 then return raw end
    local delim = '--' .. boundary
    if raw:sub(1, #delim) ~= delim then return raw end
    local out, pos = {}, 1
    while pos <= #raw do
        if raw:sub(pos, pos + #delim - 1) ~= delim then
            out[#out + 1] = raw:sub(pos)
            break
        end
        local after_delim = pos + #delim
        if raw:sub(after_delim, after_delim + 1) == '--' then
            out[#out + 1] = raw:sub(pos)
            break
        end
        local headers_start = after_delim + 2
        local head_end = raw:find('\r\n\r\n', headers_start, true)
        if not head_end then
            out[#out + 1] = raw:sub(pos)
            break
        end
        local head = raw:sub(headers_start, head_end - 1)
        local content_start = head_end + 4
        local next_boundary = raw:find('\r\n' .. delim, content_start, true)
        while next_boundary do
            local suffix = raw:sub(next_boundary + 2 + #delim, next_boundary + 3 + #delim)
            if suffix == '--' or suffix == '\r\n' then break end
            next_boundary = raw:find('\r\n' .. delim, next_boundary + 2, true)
        end
        local content_end = next_boundary and (next_boundary - 1) or #raw
        local content = raw:sub(content_start, content_end)
        local disposition
        for line in (head .. '\r\n'):gmatch('(.-)\r\n') do
            local k, v = line:match('^([%w%-]+):%s*(.-)%s*$')
            if k and k:lower() == 'content-disposition' then disposition = v end
        end
        local _, p = decoder.parameters(disposition)
        if p and p.name and isSecretKey(p.name) then
            content = '***(' .. #content .. 'B)'
        end
        out[#out + 1] = raw:sub(pos, content_start - 1) .. content
        if not next_boundary then break end
        pos = next_boundary + 2
    end
    return table.concat(out)
end

-- XML 简单元素脱敏（如 <password>secret</password>）
local function redactXmlSecrets(s)
    if type(s) ~= 'string' or s == '' or not ngx.re or not ngx.re.gsub then return s end
    local names = table.concat(SECRET_NAMES, '|')
    local ok, out = pcall(ngx.re.gsub, s,
        '<(' .. names .. ')([^>]*)>([^<]*)<',
        function(m)
            return '<' .. m[1] .. m[2] .. '>***(' .. #(m[3] or '') .. 'B)<'
        end, 'ijo')
    return ok and out or s
end

-- 超大 JSON 只对受限前缀做键值脱敏，避免为审计完整解析/编码 5 MiB 正文
local function redactJsonLikeSecrets(s)
    if type(s) ~= 'string' or s == '' or not ngx.re or not ngx.re.gsub then return s end
    for _, name in ipairs(SECRET_NAMES) do
        local pat = '"([^"]*' .. name .. '[^"]*)"\\s*:\\s*"((?:[^"\\\\]|\\\\.)*)"'
        local ok, out = pcall(ngx.re.gsub, s, pat, function(m)
            return '"' .. m[1] .. '":"***(' .. #(m[2] or '') .. 'B)"'
        end, 'ijo')
        if ok and out then s = out end
    end
    return s
end

-- 转义不可打印字节并严格限制输出字节预算
local function escapeAudit(text, budget)
    local out, used = {}, 0
    for i = 1, #text do
        local b = text:byte(i)
        local piece
        if (b >= 32 and b <= 126) or b == 9 then
            piece = string.char(b)
        else
            piece = string.format('\\x%02X', b)
        end
        if used + #piece > budget then break end
        out[#out + 1] = piece
        used = used + #piece
    end
    return table.concat(out), used < #text
end

local Waf = {}
Waf.__index = Waf

-- Constructor
function Waf:new()
    local ipAddr = ip.getClientIP()
    local ipKey = ip.normalizeIP(ipAddr) or ipAddr
    -- 0 表示不限制 header 数量，避免攻击者发 >100 个 header 时形成 WAF 盲区
    local headers = ngx.req.get_headers(0)
    local host = ngx.var.server_name or 'unknown' -- configured identity, not client Host
    local instance = {
        ip = ipAddr,
        ip_key = ipKey,
        host = host,
        headers = headers,
        request_id = ngx.var.request_id,
        key_block = "block:" .. ipKey,
        key_possibly = "possibly:" .. ipKey,
        key_attack = "attack:" .. ipKey,
        key_attack_count = "attackCount:" .. ipKey,

        possibly_timeout = tonumber(WAF_CONFIG["possibly_timeout"]) or 300,
        possibly_count = tonumber(WAF_CONFIG["possibly_count"]) or 10,
        block_count = tonumber(WAF_CONFIG["block_count"]) or 10,
        block_time = tonumber(WAF_CONFIG["block_time"]) or 600,
        block_timeout = tonumber(WAF_CONFIG["block_timeout"]) or 600,
        cache = localCache:new(),
        count = localCount:new(),
    }
    setmetatable(instance, self)
    return instance
end

function Waf:isWhiteIp()
    if WHITE_IP_SET[self.ip] == true or WHITE_IP_SET[ip.normalizeIP(self.ip) or self.ip] == true then
        return true
    end
    return ip.isIpInCidrs(self.ip, WHITE_CIDRS)
end

function Waf:isWhiteHost()
    -- Host is not an authentication credential. Legacy whitehost never bypasses WAF.
    return false
end

function Waf:isBlackIp()
    if BLACK_IP_SET[self.ip] == true or BLACK_IP_SET[ip.normalizeIP(self.ip) or self.ip] == true then
        return true
    end
    return ip.isIpInCidrs(self.ip, BLACK_CIDRS)
end

function Waf:isBlockedIp()
    local value = self.cache:cacheGet(self.key_block)
    if value then
        return true
    end
    return false
end

-- 是否已通过人机挑战（签名 Cookie 绑定 IP，有效期由 cc_challenge_ttl 控制）
function Waf:hasPassedChallenge()
    if not self:isChallengeEnabled() then
        return false
    end
    return challenge.is_passed(self)
end

-- 静态资源扩展名：只对页面导航做挑战/行为评估，避免图片、脚本把挑战页当资源加载
local STATIC_EXT = {
    css = true, js = true, mjs = true, map = true,
    png = true, jpg = true, jpeg = true, gif = true, webp = true, avif = true, bmp = true, svg = true, ico = true,
    woff = true, woff2 = true, ttf = true, otf = true, eot = true,
    mp3 = true, mp4 = true, webm = true, ogg = true, wav = true, flv = true, m3u8 = true, ts = true,
    zip = true, gz = true, rar = true, ["7z"] = true, tar = true, pdf = true, doc = true, docx = true,
    xls = true, xlsx = true, ppt = true, pptx = true, txt = true, csv = true,
}

-- 静态资源扩展名判断
function Waf:isStaticResource()
    local uri = ngx.var.uri or ""
    local ext = uri:match("%.([%w]+)$")
    return ext ~= nil and STATIC_EXT[string.lower(ext)] == true
end

-- 仅对浏览器页面导航请求下发 HTML 人机挑战，静态资源/接口请求保持原有 429 语义
function Waf:isNavigationRequest()
    -- 只挑战 GET：HEAD 没有响应体，POST 多为接口提交
    if ngx.req.get_method() ~= "GET" then
        return false
    end
    if self:isStaticResource() then
        return false
    end
    local dest = behavior.header(self, "sec-fetch-dest")
    if dest then
        return dest == "document" or dest == "iframe" or dest == "frame"
    end
    local accept = behavior.header(self, "accept") or ""
    return string.find(string.lower(accept), "text/html", 1, true) ~= nil
end

-- 行为特征评估范围：覆盖浏览器页面导航以及无 Sec-Fetch-Dest 的通用 GET 脚本客户端
-- （如 curl/python-requests 发送 Accept: */* 或 Go-http-client 省略 Accept），
-- 排除静态资源、浏览器显式子资源/XHR 以及显式声明 JSON/XML 等结构化 Accept 的 API 客户端。
function Waf:isBehaviorCandidate()
    if ngx.req.get_method() ~= "GET" then
        return false
    end
    if self:isStaticResource() then
        return false
    end
    local dest = behavior.header(self, "sec-fetch-dest")
    if dest then
        return dest == "document" or dest == "iframe" or dest == "frame"
    end
    local accept = behavior.header(self, "accept")
    if not accept or accept == "" then
        return true
    end
    local lower = string.lower(accept)
    return string.find(lower, "text/html", 1, true) ~= nil
        or string.find(lower, "*/*", 1, true) ~= nil
end

-- 计算行为风险分（供行为判定与日志使用）；official 表示已通过官方宿主头部完整性校验
function Waf:behaviorScore()
    if WAF_CONFIG["behavior_defence"] == "off" then
        return 0, {}, false
    end
    return behavior.evaluate(self, self:isNavigationRequest())
end

-- 统一的拦截响应：按 status 返回（403=规则拦截，429=CC 限流）
function Waf:retStatus(status, msg)
    self.count:addReqDenyCount()
    local content = get403Content()

    ngx.header.content_type = "text/html"
    ngx.status = status
    -- 用 function 形式替换，避免替换串中 `%` 被 gsub 解释为捕获引用
    content = safeReplace(content, "{BLOCK_REASON}", msg)
    content = safeReplace(content, "{REQUEST_ID}", self.request_id)
    content = safeReplace(content, "{REQUEST_TIME}", ngx.localtime())
    content = safeReplace(content, "{IP}", self.ip)
    content = safeReplace(content, "{STATUS}", tostring(status))
    content = safeReplace(content, "{STATUS_TEXT}", status == 429 and "请求过于频繁" or "访问被拒绝")
    if WAF_CONFIG["debug"] == "on" then
        ngx.say(htmlEscape(msg))
    else
        ngx.say(content)
    end
    ngx.exit(status)
end

-- 兼容保留：默认 403 拦截
function Waf:ret403(msg)
    return self:retStatus(ngx.HTTP_FORBIDDEN, msg)
end

local function isSensitiveHeaderName(name)
    local n = string.lower(name)
    if n == 'cookie' or n == 'set-cookie' or n == 'authorization' or n == 'proxy-authorization' then
        return true
    end
    return n:find('token', 1, true) or n:find('secret', 1, true) or n:find('key', 1, true)
        or n:find('session', 1, true) or n:find('csrf', 1, true)
end

-- 在保持 JSON 合法的前提下压缩记录，确保审计记录不会因超过 logger 单条上限而被整条丢弃
local function encodeLogBounded(t, limit)
    local encoded = cjson.encode(t)
    if encoded and #encoded <= limit then return encoded end
    local function shrink(field)
        local v = t[field]
        if type(v) ~= 'string' or v == '' then return end
        local lo, hi = 0, #v
        while lo < hi do
            local mid = math.floor((lo + hi + 1) / 2)
            t[field] = v:sub(1, mid)
            local e = cjson.encode(t)
            if e and #e <= limit then lo = mid; encoded = e else hi = mid - 1 end
        end
        t[field] = v:sub(1, lo)
        encoded = cjson.encode(t)
    end
    if t.other_rules then
        t.other_rules = nil
        encoded = cjson.encode(t)
    end
    for _, field in ipairs({ 'request_data', 'query_string', 'request_uri', 'user_agent' }) do
        if encoded and #encoded <= limit then return encoded end
        shrink(field)
    end
    if not encoded or #encoded > limit then
        t.headers = {}
        encoded = cjson.encode(t)
    end
    return encoded
end

-- 区域限制是访问策略，不读取正文、不累计攻击评分；计数不受日志节流影响。
function Waf:checkRegion()
    local policy = WAF_CONFIG._geo_policy
    if not policy or policy.mode == 'off' then return false end
    local location = ip.getGeoIP(self.ip)
    local denied, reason = require('geo').denied(policy, location)
    if not denied then return false end
    self._security_event = true
    if challenge.is_verify_request(ngx.var.uri) then self.count:addReqCount(self.ip) end
    self.count:Incr('geo_denied_requests')
    if self:shouldLogThrottled('geo_' .. reason) then
        if location.status == 'unavailable' or location.status == 'error' then
            ngx.log(ngx.ERR, 'GeoIP request denied: ', location.error or location.status)
        end
        local event = {
            event_kind = 'region', attack_type = 'Region Control', action = 'block', status = 403,
            request_id = self.request_id, request_time = ngx.localtime(), ip = self.ip,
            ip_location = location.location, host = self.host, http_method = ngx.req.get_method(),
            request_uri = escapeAudit(tostring(ngx.var.uri or '/'), 512),
            geo = { country_code = location.country_code, country_name = location.country_name,
                status = location.status, policy = policy.mode, reason = reason,
                version = policy.version or 0 },
        }
        local encoded = cjson.encode(event)
        if encoded then asyncLog(self.host, encoded)
        else ngx.log(ngx.ERR, 'failed to encode region event') end
    end
    self:ret403('Access denied by region policy')
    return true
end

function Waf:recordRequest(rule, body, audit_kind, audit_reason)
    local audit = rule == 'Request Audited'
    -- 每请求只记录一条现场正文；但 Request Diagnostic 这类解析失败必须单独留存
    if self._logged_body and rule ~= 'Request Diagnostic' then
        return
    end
    self._logged_body = true
    local request_uri = escapeAudit(tostring(ngx.var.uri or '/'), 2048)
    local logTable = {
        request_id = self.request_id,
        attack_type = rule,
        ip = self.ip,
        request_time = ngx.localtime(),
        http_method = ngx.req.get_method(),
        request_uri = request_uri,
        request_protocol = ngx.var.server_protocol,
        host = self.host,
        audit_only = audit or nil,
        audit_kind = audit_kind,
        audit_reason = audit_reason,
        action = audit and 'audit' or self._rule_action,
        rule_match = self._primary_rule or self._observed_rule,
        rule_hits = self._rule_hits,
        other_rules = self._other_rules,
    }
    -- 普通写请求仅保留元数据，可疑访问额外保留 UA。两者均不采集正文、查询串和其他头部。
    if audit_kind ~= 'business' then
        logTable.user_agent = escapeAudit(tostring(ngx.var.http_user_agent or ''), 512)
    end
    if not audit then
        logTable.query_string = escapeAudit(redactFormSecrets(tostring(ngx.var.args or '')), 2048)
        logTable.request_data = self:auditBody()
        logTable.headers = {}
        local n = 0
        for k, v in pairs(self.headers) do
            local name = tostring(k):lower()
            if not isSensitiveHeaderName(name) then
                n = n + 1
                if n > 16 then break end
                local hv = escapeAudit(tostring(type(v) == 'table' and v[1] or v), 128)
                logTable.headers[name:sub(1, 64)] = hv
            end
        end
    end
    local max_len = math.max(1024, math.min(65536, tonumber(WAF_CONFIG.log_message_limit) or 8192))
    local logStr = encodeLogBounded(logTable, max_len)
    if logStr then
        asyncLog(self.host, logStr)
    else
        ngx.log(ngx.ERR, "failed to encode json: ", tostring(logStr))
    end
end

function Waf:blockIp(attackCount)
    -- debug 模式下不进行IP封锁
    if WAF_CONFIG["debug"] == "on" then
        return true
    end
    -- 在相当长的一段时间内如果又发生IP封禁行为，将会延长封禁时间
    self.cache:cacheSet(self.key_block, 1, self.block_timeout * attackCount)
    self.cache:cacheDel(self.key_possibly)
    self.cache:cacheDel(self.key_attack)
    -- 记录在100分钟内的攻击次数，用于提高封禁时间
    self.cache:cacheSet(self.key_attack_count, attackCount, self.block_timeout * 10)
    ngx.log(ngx.INFO, "Block IP: ", self.ip, " for ", self.block_timeout * attackCount, " seconds")
end

-- 按路径段匹配，避免将 /administrator、/.github 等普通路径当作探测。
local PROBE_SEGMENTS = {
    ['wp-admin'] = true, ['wp-login'] = true, ['wp-login.php'] = true,
    ['xmlrpc.php'] = true, phpmyadmin = true, ['cgi-bin'] = true,
    ['.env'] = true, ['.git'] = true, ['.svn'] = true, ['server-status'] = true,
}
local WRITE_METHODS = { POST = true, PUT = true, PATCH = true, DELETE = true }

local function suspiciousReason(self, method)
    local uri = (ngx.var.uri or ''):lower()
    for segment in uri:gmatch('[^/]+') do
        if PROBE_SEGMENTS[segment] then return '探测路径：' .. segment end
        if segment:find('^%.env%.') then return '探测路径：.env.*' end
    end
    -- 探针不依赖浏览器请求头，不应仅因缺少协商头被记为可疑。
    local endpoint = uri:match('/actuator/([^/]+)/?$')
    if endpoint == 'health' or endpoint == 'healthcheck' or endpoint == 'info' then return end
    if uri:find('/actuator/', 1, true) or uri:find('/actuator$') then return '探测路径：actuator' end
    -- 通用后台和文档路径本身不是异常；业务写入和跨域预检也不依赖浏览器导航头。
    if method ~= 'GET' and method ~= 'HEAD' then return end
    if self:isStaticResource() then return end
    local accept = behavior.header(self, 'accept')
    if (not accept or accept == '') and not behavior.header(self, 'sec-fetch-mode') then
        local ua = (behavior.header(self, 'user-agent') or ''):lower()
        if not ua:find('mozilla', 1, true) then
            return '非浏览器客户端缺少 Accept 和 Sec-Fetch-Mode'
        end
    end
end

local function auditFallback(self)
    if self._logged_body or self._security_event or WAF_CONFIG.mode == 'off' then return end
    local method = ngx.req.get_method()
    local business = WAF_CONFIG.business_audit == 'on' and WRITE_METHODS[method]
    local suspicious = WAF_CONFIG.suspicious_audit ~= 'off'
    if not suspicious and not business then return end
    local kind
    local observed = self._observed_rule
    local reason = suspiciousReason(self, method)
    if observed and not reason then reason = observed.family .. '：' .. observed.name end
    if reason then
        if not suspicious then return end
        kind = 'suspicious'
        -- 先计数再节流，统计不依赖采样日志条数。
        self.count:Incr('suspicious_requests')
    elseif business then
        kind, reason = 'business', '业务写请求'
    else
        return
    end
    if self:shouldLogThrottled('audit_' .. kind, tonumber(WAF_CONFIG.audit_log_interval) or 60) then
        self:recordRequest('Request Audited', '', kind, reason)
    end
end

local function shouldBlock(self, possibly)
    -- 监控模式下仅记录日志与统计，不拦截请求
    if WAF_CONFIG["mode"] == "monitor" then
        return false
    end

    -- 连续攻击封禁IP
    local attackCount = tonumber(self.cache:cacheGet(self.key_attack_count) or 0)
    ngx.log(ngx.INFO, self.ip, " attackCount: ", attackCount)
    if attackCount > 0 then
        self:blockIp(attackCount + 1)
        return true
    end

    -- 累加可疑度评分（原子递增，避免多 worker 竞态）
    local weight = tonumber(possibly) or 1
    local total = self.cache:cacheIncr(self.key_possibly, weight, self.possibly_timeout) or weight
    ngx.log(ngx.INFO, self.ip, " possibly: ", total)
    if total < tonumber(self.possibly_count) then
        -- 尚未达到触发拦截的置信度阈值，放行本次请求
        return false
    end

    -- 置信度达到阈值，记录本次恶意攻击行为并拦截本次请求
    local attackValue = self.cache:cacheIncr(self.key_attack, 1, self.block_time) or 1
    ngx.log(ngx.INFO, self.ip, " attack: ", attackValue)

    if attackValue >= self.block_count then
        self:blockIp(1)
    end
    return true
end

function Waf:inAttack(rule, body, level, desc, possibly)
    local block = shouldBlock(self, possibly)
    self._rule_action = block and 'block' or (WAF_CONFIG.mode == 'monitor' and 'monitor' or 'allow')
    self:recordRequest(rule, body)
    self.count:addAttackCount(rule, self.ip, self.host, ngx.var.request_uri)
    return block
end

function Waf:isBigRequest()
    local max_body_size = tonumber(WAF_CONFIG["body_max_size"]) or (1024 * 1024)
    -- 非 monitor 模式：优先用 Content-Length 判定。超大上传声明即拒绝，不把 5MiB 读进 Lua
    -- 只为算长度（body 读取失败时 attack() 仍按 413 处理，不会静默放行）。
    if WAF_CONFIG["mode"] ~= "monitor" then
        local size = 0
        for k, v in pairs(self.headers) do
            size = size + #k
            if type(v) == "table" then
                for _, vv in ipairs(v) do size = size + #vv end
            else
                size = size + #v
            end
        end
        size = size + (tonumber(ngx.var.content_length) or 0) + #ngx.var.request_method + #(ngx.var.request_uri or "")
        if size <= max_body_size then
            return false
        end
        return size
    end
    -- monitor 模式只记录不拦截，必须实测 chunked body 长度
    local body_size = self:calculateRequestSize()
    if body_size > max_body_size then
        return true
    end
    return false
end

-- 诊断仅包含路径，排除查询参数、请求头和正文。限制外部字段长度并转义控制字符。
function Waf:logCC(event, key, count, limit, seconds, err)
    local uri = escapeAudit(ngx.var.uri or '', 384)
    local reason = escapeAudit(tostring(err or '-'), 128)
    ngx.log(ngx.WARN, event, ' request_id=', self.request_id or '-',
        ' ip=', self.ip, ' ip_key=', self.ip_key or self.ip, ' key=', key,
        ' count=', count or '-', ' limit=', limit, ' seconds=', seconds,
        ' method=', ngx.req.get_method(), ' host=', self.host,
        ' error=', string.format('%q', reason), ' uri=', string.format('%q', uri))
end

function Waf:logCCExceeded(event)
    local cc = self.cc_exceeded
    if cc then
        self:logCC(event, cc.key, cc.count, cc.limit, cc.seconds)
    else
        ngx.log(ngx.WARN, event, ' ip=', self.ip)
    end
end

function Waf:isCCAttack(passed)
    if WAF_CONFIG["cc_defence"] == "off" then
        return false
    end
    local limit = tonumber(WAF_CONFIG["cc_limit"]) or 100
    local seconds = tonumber(WAF_CONFIG["cc_seconds"]) or 60
    local ip_key = self.ip_key or self.ip

    local key = 'ccw:' .. ip_key
    if passed then
        local method = ngx.req.get_method()
        if method == "GET" or method == "HEAD" then
            -- 已通过挑战的客户端读请求使用独立的高水位计数，防止“解一次题后无限刷”
            local factor = tonumber(WAF_CONFIG["cc_passed_factor"]) or 6
            if factor < 1 then factor = 1 end
            limit = limit * factor
            key = 'ccpw:' .. ip_key
        else
            -- POST/PUT/DELETE 等写/接口方法不享受通行 Cookie 倍数放大，仍按基础 cc_limit 限流
            key = 'ccpm:' .. ip_key
        end
    end

    -- 计数异常只跳过本次 CC 判定，后续行为检测和规则检测照常执行。
    local count, err
    if seconds <= 0 or limit < 1 then
        err = 'invalid CC configuration'
    else
        count, err = self.cache:cacheFixedIncr(key, 1, seconds)
    end
    if type(count) ~= 'number' or count < 1 or count % 1 ~= 0 then
        self:logCC('CC counter unavailable, fail-open', key, nil, limit, seconds, err or 'invalid count')
        return false
    end
    if count <= limit then return false end
    -- 仅在超限时保留现场，沿用原有挑战和拦截分支的日志节流。
    self.cc_exceeded = { key = key, count = count, limit = limit, seconds = seconds }
    return true
end

-- 人机挑战是否启用（cc_challenge=off 时全部回退为原有 429/403 语义）
function Waf:isChallengeEnabled()
    return (WAF_CONFIG["cc_challenge"] or "auto") ~= "off"
end

-- 行为特征风险分级：返回 "challenge"（进挑战/拦截）、"block"（直接拒绝）或 nil（放行）
function Waf:behaviorVerdict()
    if WAF_CONFIG["behavior_defence"] == "off" then
        return nil, 0, {}
    end
    local declared = behavior.isOfficialHostUA(self)
    if not self:isBehaviorCandidate() then
        -- 微信内置浏览器也携带宿主 UA，不能用原生小程序头部校验推翻子资源的排除结果。
        local dest = behavior.header(self, "sec-fetch-dest")
        if self:isStaticResource() or (dest and dest ~= "document" and dest ~= "iframe" and dest ~= "frame") then
            return nil, 0, {}
        end
        -- 声明为微信/企微/支付宝宿主却走结构化 API Accept：仍须匹配宿主请求形态，
        -- 不能仅凭 UA 借“非候选请求”绕过行为判定。
        if declared and not behavior.isOfficialClient(self) then
            return "challenge", 0, { "official-ua-mismatch" }
        end
        return nil, 0, {}
    end

    local block_score = tonumber(WAF_CONFIG["behavior_block_score"]) or 0
    -- 挑战关闭且未显式配置直接拦截阈值时，行为检测仅保持惰性，避免 403 误伤
    if not self:isChallengeEnabled() and block_score <= 0 then
        return nil, 0, {}
    end

    local sample = tonumber(WAF_CONFIG["behavior_sample"]) or 10
    local key = "behc:" .. (self.ip_key or self.ip)
    local seen = self.cache:cacheIncr(key, 1, tonumber(WAF_CONFIG["behavior_window"]) or 60) or 1
    if seen <= sample then
        return nil, 0, {}
    end

    local score, reasons, official = self:behaviorScore()
    if official then
        return nil, score, reasons
    end
    local challenge_score = tonumber(WAF_CONFIG["behavior_challenge_score"]) or 6
    -- 命中官方宿主 UA 但未通过头部完整性校验：至少进入挑战，不能因剩余特征分低而放行
    if declared then
        local attempt_score = tonumber(WAF_CONFIG["behavior_official_attempt_score"]) or 1
        if challenge_score > attempt_score then
            challenge_score = attempt_score
        end
    end

    if block_score > 0 and score >= block_score then
        return "block", score, reasons
    end
    if score >= challenge_score then
        return "challenge", score, reasons
    end
    return nil, score, reasons
end

-- CC/行为触发后的统一处置：
--   1. 挑战关闭或非导航请求：保持原有 429（不把 HTML 挑战页返回给接口客户端）；
--   2. 导航请求：下发人机挑战；下发失败时回退 429。
-- 同一 IP 的日志与统计按窗口节流，防止持续攻击把磁盘日志与共享计数打爆。
function Waf:shouldLogThrottled(kind, interval)
    local seconds = interval or tonumber(WAF_CONFIG["attack_log_interval"]) or 60
    if seconds <= 0 then
        return true
    end
    local key = "wafthrottle:" .. kind .. ":" .. (self.ip_key or self.ip)
    return self.cache:cacheAdd(key, 1, seconds) == true
end

-- 持续 CC 违规自动封禁：每个 CC 时间窗口最多计 1 次违规，在 block_time 内达到 cc_block_count 次则临时封禁 IP
function Waf:recordCCViolation()
    local threshold = tonumber(WAF_CONFIG["cc_block_count"]) or 0
    if threshold <= 0 or WAF_CONFIG["mode"] == "monitor" then
        return
    end
    local seconds = math.max(1, tonumber(WAF_CONFIG["cc_seconds"]) or 60)
    local ip_key = self.ip_key or self.ip
    if self.cache:cacheAdd("ccwin:" .. ip_key, 1, seconds) ~= true then
        return
    end
    local violations = self.cache:cacheIncr("ccvio:" .. ip_key, 1, self.block_time) or 1
    if violations >= threshold then
        self.cache:cacheDel("ccvio:" .. ip_key)
        local attackCount = tonumber(self.cache:cacheGet(self.key_attack_count) or 0)
        self:blockIp(attackCount + 1)
    end
end

function Waf:handleCC(reason, detail)
    -- issue records through on_issue before its terminating ngx.exit.
    if self:isChallengeEnabled() and self:isNavigationRequest() then
        local issued = challenge.issue(self, {
            reason = reason, orig = ngx.var.request_uri,
            on_issue = function(created)
                self.count:addReqDenyCount()
                if created and self:shouldLogThrottled('cc_challenge') then
                    self:logCCExceeded('CC Challenge')
                    self:recordRequest('CC Challenge', '')
                    self.count:addAttackCount('CC Challenge', self.ip, self.host, ngx.var.request_uri)
                end
            end,
        })
        if issued then return end
    end
    if self:shouldLogThrottled("cc_block") then
        self:logCCExceeded("CC Attack (" .. tostring(detail or reason) .. ")")
        self:recordRequest("CC Attack", "")
        self.count:addAttackCount("cc", self.ip, self.host, ngx.var.request_uri)
    end
    self:recordCCViolation()
    self:retStatus(429, "CC Attack")
end

-- 审计/日志用正文：默认保留现场（便于人工核查），敏感字段值脱敏，二进制转义，超长截断并标注。
-- 同一请求只计算一次：recordRequest 可能被多次调用（规则命中 + 封禁计数 + CC 记录）。
function Waf:auditBody()
    if self._audit_body ~= nil then
        return self._audit_body
    end
    local raw = self:_getRawBody()
    if raw == nil then
        self._audit_body = '[body unreadable: ' .. tostring(self._raw_body_error) .. ']'
        return self._audit_body
    end
    local content_type = ngx.var.content_type or self.headers['content-type'] or ''
    local media = decoder.media_type(content_type)
    -- CC 等事件可能早于 attack() 记录现场，此时还未完成上传分类。
    if self._file_upload or (self._file_upload == nil and (media == 'multipart/form-data'
        or decoder.is_binary_upload(raw, media))) then
        self._audit_body = '[upload body omitted: ' .. #raw .. ' bytes]'
        return self._audit_body
    end
    local limit = math.max(0, tonumber(WAF_CONFIG.log_body_limit) or 2048)
    local full_len = #raw
    local marker = full_len > limit and ('...(body truncated: ' .. full_len .. ' > ' .. limit .. ' bytes)') or ''
    if limit <= 0 then
        self._audit_body = marker
        return self._audit_body
    end
    local text = raw:sub(1, limit)
    local first_byte = raw:sub(1, 1)

    -- JSON：小正文精确解析脱敏，大正文只处理受限前缀，避免全量编码/内存放大。
    -- 也兼容调用方未设置 Content-Type 时明显以 { 或 [ 开头的 JSON 正文。
    if media == 'application/json' or media:match('%+json$')
        or first_byte == '{' or first_byte == '[' then
        local encoded
        if full_len <= math.max(65536, limit * 8) then
            local ok, decoded = pcall(cjson.decode, raw)
            if ok and decoded ~= nil then
                encoded = cjson.encode(redactSecrets(decoded))
            end
        end
        if encoded then
            if #encoded > limit then
                encoded = encoded:sub(1, limit)
            end
            self._audit_body = encoded .. marker
        else
            local escaped = escapeAudit(redactJsonLikeSecrets(text), limit)
            self._audit_body = escaped .. marker
        end
        return self._audit_body
    end

    -- 非 JSON：multipart/表单/XML 脱敏后按字节预算转义，保证日志行结构不被破坏。
    local redacted = text
    if media:match('^multipart/') then
        redacted = redactMultipartSecrets(text, content_type)
    end
    redacted = redactFormSecrets(redacted)
    redacted = redactXmlSecrets(redacted)
    local escaped = escapeAudit(redacted, limit)
    self._audit_body = escaped .. marker
    return self._audit_body
end

-- 读取并缓存请求 body（一次性）：避免 attack 和 calculateRequestSize 重复 read_body + io.open
function Waf:_getRawBody()
    if self._raw_body_cached then
        return self._raw_body
    end
    local limit = math.min(tonumber(WAF_CONFIG.body_max_size) or 1048576,
        tonumber(WAF_CONFIG.scan_max_size) or 1048576)
    local body, err = require('request').readBody(limit)
    self._raw_body, self._raw_body_error = body, err
    self._raw_body_cached = true
    return body
end

-- pairs 遍历次序不固定，同分时按规则族、特征名、命中位置选择主分类。
local function takesPriority(current, family, pattern, position)
    if not current then return true end
    if pattern.confidence ~= current.confidence then return pattern.confidence > current.confidence end
    if family ~= current.family then return family < current.family end
    if pattern.name ~= current.name then return pattern.name < current.name end
    return position < current.position
end

-- 同一输入在同一规则族内只计第一条评分规则。观察项不能终止后面的检测。
local function collectMatch(self, rule, pattern, item)
    local audit = pattern.action == 'audit'
    local current = self._primary_rule
    if audit then
        if current then return end
        current = self._observed_rule
    else
        self._rule_hits = (self._rule_hits or 0) + 1
        self._rule_weight = (self._rule_weight or 0) + pattern.confidence
    end
    local primary = takesPriority(current, rule.name, pattern, item.pos)
    if not primary and (audit or (self._other_rules and #self._other_rules >= 4)) then return end
    local hit = { family = rule.name, name = pattern.name, position = item.pos,
        confidence = pattern.confidence, level = rule.level }
    if audit then
        self._observed_rule = hit
        return
    end
    if primary then
        self._primary_rule = hit
        if WAF_CONFIG.debug == 'on' then
            self._debug_match = rule.name .. ' - ' .. pattern.name .. ' => ' .. pattern.pattern .. ' [TEXT] => ' .. item.text
        end
        hit = current
    end
    if hit then
        local others = self._other_rules or {}
        if #others < 4 then others[#others+1] = hit end
        self._other_rules = others
    end
end

function Waf:attack()
    local max_decode_count = tonumber(WAF_CONFIG["decode_max_count"] or 10)
    local raw_uri = ngx.var.request_uri or ""
    local checkData = {}

    local uri = decoder.unescape(raw_uri, max_decode_count)
    if uri == nil then
        if self:inAttack("Malicious encoding - URI", "", "high", "恶意编码攻击", self.possibly_count) then
            self:ret403("Malicious encoding detected.")
        end
        return
    end
    table.insert(checkData, { pos = "uri", is_header = false, text = uri })

    -- headers 逐值入 checkData，避免 join 后跨值误命中
    for k, v in pairs(self.headers) do
        local k_lower = string.lower(tostring(k))
        local values = type(v) == "table" and v or { v }
        for _, vv in ipairs(values) do
            local decoded_val = decoder.unescape(tostring(vv), max_decode_count)
            if decoded_val == nil then
                if self:inAttack("Malicious encoding - Header", "", "high", "恶意编码攻击", self.possibly_count) then
                    self:ret403("Malicious encoding detected.")
                end
                return
            end
            table.insert(checkData, {
                pos = k_lower,
                is_header = true,
                text = k_lower .. ": " .. decoded_val
            })
        end
    end

    local raw_body = self:_getRawBody()
    if raw_body == nil then
        if WAF_CONFIG.mode ~= 'monitor' then self:retStatus(413, 'Request scan limit exceeded') end
        return
    end
    local content_type = ngx.var.content_type or self.headers['content-type'] or ''
    local media = decoder.media_type(content_type)
    local method = ngx.req.get_method()
    local file_limit = tonumber(WAF_CONFIG.file_scan_max_size) or 262144
    local visible, files, parse_err
    if (method == 'POST' or method == 'PUT' or method == 'PATCH') and decoder.is_binary_upload(raw_body, media) then
        -- 复用原始字节，避免对 Office / PDF 数据做 URL 或实体解码。
        if #raw_body > file_limit then
            parse_err = decoder.FILE_LIMIT_ERROR
        else
            visible, files = '', { raw_body }
            -- 直传请求的文件名位于顶层 Content-Disposition，而非 multipart 分段中。
            local disposition = behavior.header(self, 'content-disposition')
            if disposition then
                local _, params = decoder.parameters(disposition)
                visible = disposition
                if params and params.filename then visible = visible .. '\r\nfilename="' .. params.filename .. '"' end
                if params and params['filename*'] then visible = visible .. '\r\nfilename*=' .. params['filename*'] end
            end
        end
    elseif media == 'multipart/form-data' then
        visible, files, parse_err = decoder.multipart(raw_body, content_type, file_limit)
    else
        visible, files = raw_body, {}
    end
    if parse_err == decoder.FILE_LIMIT_ERROR then
        self._file_upload = true
        self:recordRequest('File scan limit', '')
        if WAF_CONFIG.mode ~= 'monitor' then self:retStatus(413, 'File scan limit exceeded') end
        return
    end
    if not visible then
        if self:inAttack('Invalid multipart body', '', 'high', parse_err, self.possibly_count) then
            self:ret403('Invalid multipart body')
        end
        return
    end
    self._file_upload = #files > 0
    local body = visible == '' and '' or decoder.unescape(visible, max_decode_count)
    if not body then
        if self:inAttack('Malicious encoding - Body', '', 'high', 'encoding', self.possibly_count) then
            self:ret403('Malicious encoding detected.')
        end
        return
    end
    local is_json_media = media == 'application/json' or media:match('%+json$')
    -- JSON 正文随后按字符串值逐个扫描；避免原始 JSON 与解码值重复做全量正则匹配。
    if body ~= '' and not is_json_media then checkData[#checkData+1] = { pos='body', text=body } end
    for _, file in ipairs(files) do
        -- Full bounded file body: use dedicated upload patterns, not generic binary-sensitive rules.
        checkData[#checkData+1] = { pos='file', text=file }
    end
    if raw_body ~= '' and is_json_media then
        local values, err = decoder.json_values(raw_body)
        if not values then
            if self:inAttack('Invalid JSON body', '', 'high', err, self.possibly_count) then self:ret403('Invalid JSON body') end
            return
        end
        for _, value in ipairs(values) do
            local text = decoder.unescape(value, max_decode_count)
            if not text then
                if self:inAttack('Malicious encoding - JSON', '', 'high', 'encoding', self.possibly_count) then self:ret403('Malicious encoding detected.') end
                return
            end
            checkData[#checkData+1] = { pos='body', text=text }
        end
    end

    -- 规则匹配（positions 和 pattern 已在 init 阶段预处理）
    for _, item in ipairs(checkData) do
        for rule_key, rule in pairs(RULE_FILES) do
            local hit_pos = nil
            for _, p in ipairs(rule.positions) do
                if item.pos == p or (p == 'headers' and item.is_header)
                    or (item.pos == 'file' and rule_key == 'upload' and p == 'body') then
                    hit_pos = item.pos
                    break
                end
            end
            if hit_pos then
                for _, patternItem in ipairs(rule.rules) do
                    local matched, _, err = ngx.re.find(item.text, patternItem.pattern, 'isjo')
                    if err then
                        ngx.log(ngx.ERR, 'WAF regex failed: ', err)
                        if WAF_CONFIG.mode ~= 'monitor' then self:ret403('Inspection failed') end
                        return
                    end
                    if matched then
                        collectMatch(self, rule, patternItem, item)
                        if patternItem.action ~= 'audit' then break end
                    end
                end
            end
        end
    end
    local hit = self._primary_rule
    if not hit then return auditFallback(self) end

    -- 规则次数和攻击请求数分开；同一次请求只做一次 IP 计分、攻击统计和日志处置。
    self.count:Incr('rule_hits', nil, self._rule_hits)
    local label = hit.family .. ' - ' .. hit.position .. ' - ' .. hit.name
    if self:inAttack(label, body, hit.level, nil, self._rule_weight) then
        self:ret403(self._debug_match and ('Attack detected, Debug msg: ' .. self._debug_match) or 'Attack detected.')
    end
end

function Waf:calculateRequestSize()
    local headers_size = 0
    for k, v in pairs(self.headers) do
        headers_size = headers_size + #k
        if type(v) == "table" then
            for _, vv in ipairs(v) do
                headers_size = headers_size + #vv
            end
        else
            headers_size = headers_size + #v
        end
    end

    -- chunked 传输无 content_length，复用已缓存的 body 长度（避免重复读文件）
    local body_length = tonumber(ngx.var.content_length)
    if not body_length then
        local body = self:_getRawBody()
        if body == nil then return math.huge end
        body_length = #body
    end
    local method_size = #ngx.req.get_method()
    local uri_size = #ngx.var.request_uri

    return headers_size + body_length + method_size + uri_size
end

function Waf:process()
    -- 名单热更新：管理员改动 IP 黑白名单 / Host 白名单后，本 worker 下一次请求即生效（无需重载 nginx）
    if ensure_config_fresh then ensure_config_fresh() end
    if ensure_lists_fresh then ensure_lists_fresh() end

    -- 人机验证提交入口：必须在统计/名单/CC 判定之前处理，否则验证请求自身会被计入 CC 计数
    if challenge.is_verify_request(ngx.var.uri) then
        if WAF_CONFIG.mode ~= 'off' and not self:isWhiteIp() and self:checkRegion() then return end
        if WAF_CONFIG["mode"] == "protection" then
            challenge.handle_verify(self)
        else
            ngx.exit(ngx.HTTP_NOT_FOUND)
        end
        return
    end

    self.count:addReqCount(self.ip)
    local mode = WAF_CONFIG["mode"]
    if mode == "off" then
        ngx.log(ngx.INFO, "WAF is off")
        return
    elseif self:isWhiteIp() then
        ngx.log(ngx.INFO, "White IP: ", self.ip)
        return
    end

    local is_monitor = (mode == "monitor")
    if self:isBlackIp() then
        self._security_event = true
        ngx.log(ngx.WARN, "Black IP: ", self.ip)
        if not is_monitor then
            self:ret403("Your IP has been blacklisted")
            return
        end
    elseif self:isBlockedIp() then
        self._security_event = true
        ngx.log(ngx.WARN, "Blocked IP: ", self.ip)
        if not is_monitor then
            self:ret403("Your IP has been blocked")
            return
        end
    end

    if self:checkRegion() then return end
    -- 通行 Cookie 仅豁免 CC/行为检测，不能绕过区域控制。
    local passed = self:hasPassedChallenge()

    if not passed and self:isCCAttack(false) then
        if is_monitor then
            -- 安全事件即使被日志节流，也不应再归类为普通审计。
            self._security_event = true
            if self:shouldLogThrottled("cc_block") then
                self:logCCExceeded("CC Attack (monitor)")
                self:recordRequest("CC Attack", "")
                self.count:addAttackCount("cc", self.ip, self.host, ngx.var.request_uri)
            end
        else
            self:handleCC("cc", "rate-limit")
            return
        end
    elseif passed and self:isCCAttack(true) then
        self._security_event = true
        -- 已通过挑战但仍超出限流阈值，说明是持续刷量，直接 429（累计多窗后可触发临时封禁）
        if self:shouldLogThrottled("cc_block") then
            self:logCCExceeded("CC flood after challenge")
            self:recordRequest("CC Attack", "")
            self.count:addAttackCount("cc", self.ip, self.host, ngx.var.request_uri)
        end
        if not is_monitor then
            self:recordCCViolation()
            self:retStatus(429, "CC Attack")
            return
        end
    elseif not passed then
        local verdict, score, reasons = self:behaviorVerdict()
        if is_monitor and verdict then
            self._security_event = true
            -- 监控模式仅记录行为判定结果
            if self:shouldLogThrottled("behavior_monitor") then
                ngx.log(ngx.WARN, "Behavior ", verdict, " (monitor): ", self.ip, " score=", score,
                    " reasons=", table.concat(reasons, ","))
                self:recordRequest("Behavior Detection", "")
                self.count:addAttackCount("Behavior Detection", self.ip, self.host, ngx.var.request_uri)
            end
        elseif verdict == "block" then
            if self:shouldLogThrottled("behavior_block") then
                ngx.log(ngx.WARN, "Behavior blocked: ", self.ip, " score=", score,
                    " reasons=", table.concat(reasons, ","))
                self:recordRequest("Behavior Detection", "")
                self.count:addAttackCount("Behavior Detection", self.ip, self.host, ngx.var.request_uri)
            end
            self:ret403("Abnormal access behavior detected")
            return
        elseif verdict == "challenge" then
            local issued = false
            -- 仅对浏览器导航请求下发 HTML 挑战页；非导航脚本客户端（如 curl/python/go）直接 403 阻断
            if self:isNavigationRequest() then
                issued = challenge.issue(self, {
                    reason = 'behavior', orig = ngx.var.request_uri,
                    on_issue = function(created)
                        self.count:addReqDenyCount()
                        if created and self:shouldLogThrottled('behavior_challenge') then
                            self:recordRequest('Behavior Challenge', '')
                            self.count:addAttackCount('Behavior Challenge', self.ip, self.host, ngx.var.request_uri)
                        end
                    end,
                })
            end
            if not issued then
                -- 非导航客户端或挑战下发失败：按可疑行为降级处置，避免放行
                if self:shouldLogThrottled("behavior_block") then
                    ngx.log(ngx.WARN, "Behavior blocked (non-nav or challenge unavailable): ", self.ip,
                        " score=", score, " reasons=", table.concat(reasons, ","))
                    self:recordRequest("Behavior Detection", "")
                    self.count:addAttackCount("Behavior Detection", self.ip, self.host, ngx.var.request_uri)
                end
                self:ret403("Abnormal access behavior detected")
                return
            end
            return
        end
    end

    local oversize = self:isBigRequest()
    if oversize and not is_monitor then
        ngx.log(ngx.WARN, "Big request: ", self.ip, " declared size ", oversize)
        self:recordRequest("Request size limit", "")
        self:ret403("Request body is too large")
        return
    end
    if oversize then
        ngx.log(ngx.WARN, "Big request (monitor): ", self.ip)
    end

    self:attack()
end

if ngx and ngx.get_phase and ngx.get_phase() == "access" then
    -- Refresh before constructing request-local thresholds from configuration.
    if ensure_config_fresh then ensure_config_fresh() end
    if ensure_lists_fresh then ensure_lists_fresh() end
    local myWaf = Waf:new()
    myWaf:process()
end

return Waf
