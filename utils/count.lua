local localCache = require "cache"
local _M = {}
_M.__index = _M

-- 动态统计键默认 TTL（24 小时），防止恶意扫描随机 Referer/Host 撑爆 nova_waf_count 共享内存
local DYNAMIC_KEY_TTL = 86400
local history = require 'stat_history'
local function windowTTL() return DYNAMIC_KEY_TTL - ngx.time() % DYNAMIC_KEY_TTL end

-- 按前缀限制动态统计键基数：超出后归入 <prefix>overflow，防止随机 Host/Referer/IP 撑爆统计字典
local function dynamicKey(self, prefix, value)
    local key = prefix .. value
    if self.cache:cacheGet(self.KEY_PREFIX .. key) ~= nil then return key end
    local cap = math.max(16, math.min(65536, tonumber(WAF_CONFIG and WAF_CONFIG.max_dynamic_keys) or 2048))
    local counter = "__dyn_count_" .. prefix
    local n = tonumber(self.cache:cacheGet(counter) or 0)
    if n >= cap then return prefix .. "overflow" end
    local new = self.cache:cacheFixedIncr(counter, 1, windowTTL())
    if not new or tonumber(new) > cap then return prefix .. "overflow" end
    return key
end

-- 创建新的统计对象
function _M:new()
    local t = {
        KEY_PREFIX = "count_",
        REQ_COUNT = "reqCount",
        REQ_DENY_COUNT = "reqDenyCount",
        LOCK_KEY = "count_lock",
        cache = localCache:new("nova_waf_count"),
        lock_dict = ngx.shared.dict_locks
    }

    setmetatable(t, self)
    return t
end

-- 函数用于判断是否为爬虫
local function is_crawler(ua)
    local crawlers = {
        "bot", "spider", "crawler", "slurp", "archiver", "search"
    }
    local lower_ua = string.lower(ua)
    for _, crawler in ipairs(crawlers) do
        if string.find(lower_ua, crawler, 1, true) then
            return true
        end
    end
    return false
end

-- 有序操作系统匹配列表（必须先匹配移动/子特征如 Windows Phone、Android、iPhone/iPad，再匹配通用 Linux / Mac OS X）
local OS_PATTERNS = {
    { "Windows Phone", "Windows Phone" },
    { "Android",       "Android" },
    { "iPhone",        "iOS" },
    { "iPad",          "iOS" },
    { "Windows NT 10.0", "Windows 10/11" },
    { "Windows NT 6.3",  "Windows 8.1" },
    { "Windows NT 6.2",  "Windows 8" },
    { "Windows NT 6.1",  "Windows 7" },
    { "Windows NT 6.0",  "Windows Vista" },
    { "Windows NT 5.2",  "Windows Server 2003/XP x64" },
    { "Windows NT 5.1",  "Windows XP" },
    { "Windows NT 5.0",  "Windows 2000" },
    { "Macintosh",     "Mac OS X" },
    { "BlackBerry",    "BlackBerry" },
    { "FreeBSD",       "FreeBSD" },
    { "OpenBSD",       "OpenBSD" },
    { "NetBSD",        "NetBSD" },
    { "SunOS",         "Solaris" },
    { "Linux",         "Linux" },
}

local function detect_os(ua)
    for i = 1, #OS_PATTERNS do
        local item = OS_PATTERNS[i]
        if string.find(ua, item[1], 1, true) then
            return item[2]
        end
    end
    return "Unknown"
end

function _M:addReqCount(ip)
    if WAF_CONFIG.statistics == 'off' then return end
    self:Incr(self.REQ_COUNT)

    -- 记录当前小时请求趋势
    local current_time = os.date("*t", ngx.time())
    if current_time and current_time.hour then
        self:Incr("requests_hour_" .. current_time.hour)
    end

    -- 进行UA分析
    local ua = ngx.var.http_user_agent
    local key = "os_Unknown"
    if ua then
        if is_crawler(ua) then
            key = "os_crawler"
        else
            key = "os_" .. detect_os(ua)
        end
    end
    self:Incr(key)

    -- 进行访问域名分析（截断超长异常 Host 并设置 TTL 防共享内存耗尽）
    local host = ngx.var.host
    if host and #host > 0 and #host <= 128 then
        self:Incr(dynamicKey(self, "host_", host), DYNAMIC_KEY_TTL)
    end

    -- 进行来源分析（仅提取 Referer 域名部分或截断至 128 字符，防随机 URL 撑爆字典）
    local referer = ngx.var.http_referer
    if referer and #referer > 0 then
        local ref_host = referer:match("^https?://([^/]+)") or referer:sub(1, 128)
        self:Incr(dynamicKey(self, "referer_", ref_host:sub(1,128)), DYNAMIC_KEY_TTL)
    end

    -- 进行IP来源分析
    if ip and #ip <= 64 then
        self:Incr(dynamicKey(self, "ip_", ip), DYNAMIC_KEY_TTL)
    end
end

function _M:addStatusCount()
    local status = ngx.status
    if status then
        self:Incr("status_" .. status)
    end
end

function _M:addReqDenyCount()
    self:Incr(self.REQ_DENY_COUNT)
end

-- 记录人机挑战下发/通过/失败统计（含按类型细分）
function _M:addChallengeCount(result, kind)
    if not result then
        return
    end
    self:Incr("challenge_" .. result)
    if kind and #kind <= 32 then
        self:Incr("challenge_" .. result .. "_" .. kind)
    end
end

-- 智能分类攻击类型、统计键名、攻击目标与是否为CC攻击（对齐安全分析报告）
local function classifyAttack(ruleName, uri)
    local lower = string.lower(ruleName or '')
    local family = lower:match('^(.-)%s+%-%s+') or lower
    local families = {
        ['sql injection']={'SQL注入攻击','sqli','数据',false},
        ['nosql injection']={'NoSQL注入','nosql','数据',false},
        ['xss']={'跨站脚本攻击(XSS)','xss','应用',false},
        ['xxe']={'XML外部实体注入','xxe','数据',false},
        ['ssrf']={'SSRF漏洞攻击','ssrf','应用',false},
        ['ssti']={'SSTI模板注入','ssti','应用',false},
        ['spring boot']={'Spring框架漏洞攻击','spring','应用',false},
        ['path traversal']={'文件包含漏洞攻击','file_inclusion','文件',false},
        ['command injection']={'远程代码执行漏洞攻击','cmd','服务器',false},
        ['deserialization']={'反序列化漏洞攻击','deserialize','服务器',false},
        ['dnslog']={'DNS重绑定攻击','dns','服务器',false},
        ['ldap injection']={'LDAP注入','ldap','数据',false},
        ['file upload']={'恶意文件上传','upload','文件',false},
        ['backup file']={'可疑文件访问','suspicious_file','文件',false},
        ['sensitive file exposure']={'敏感文件探测','sensitive_file','文件',false},
        ['bot']={'Unknown扫描','scanner','其他',false},
    }
    local category = families[family]
    if family == 'sql injection' and (lower:find('sleep',1,true) or lower:find('benchmark',1,true)
        or lower:find('blind',1,true) or lower:find('waitfor',1,true)) then
        return 'SQL盲注攻击探测', 'sql_blind', '数据', false
    end
    if category then return unpack(category) end

    if lower:find("behavior challenge", 1, true) or lower:find("behavior detection", 1, true) then
        return "异常行为访问", "behavior", "其他", true
    elseif lower:find("cc challenge", 1, true) then
        return "CC攻击", "cc", "其他", true
    elseif lower:find("challenge failure", 1, true) then
        return "人机验证失败", "challenge", "其他", true
    elseif lower == 'cc' or lower:match('^cc%s') then
        return "CC攻击", "cc", "其他", true
    elseif lower:find("blind", 1, true) or lower:find("sleep", 1, true) or lower:find("benchmark", 1, true) or lower:find("waitfor", 1, true) then
        return "SQL盲注攻击探测", "sql_blind", "数据", false
    elseif lower:find('nosql', 1, true) then
        return 'NoSQL注入', 'nosql', '数据', false
    elseif lower:find("sql", 1, true) then
        return "SQL注入攻击", "sqli", "数据", false
    elseif lower:find("xss", 1, true) or lower:find("script", 1, true) or lower:find("alert", 1, true) then
        return "跨站脚本攻击(XSS)", "xss", "应用", false
    elseif lower:find("command", 1, true) or lower:find("cmd", 1, true) or lower:find("rce", 1, true) or lower:find("execution", 1, true) then
        return "远程代码执行漏洞攻击", "cmd", "服务器", false
    elseif lower:find("path traversal", 1, true) or lower:find("traversal", 1, true) or lower:find("include", 1, true) or lower:find("lfi", 1, true) or lower:find("rfi", 1, true) or lower:find("/%.%./", 1, true) then
        return "文件包含漏洞攻击", "file_inclusion", "文件", false
    elseif lower:find("sensitive", 1, true) and (lower:find("dir", 1, true) or lower:find("directory", 1, true) or lower:find("path", 1, true)) then
        return "敏感目录访问", "sensitive_dir", "文件", false
    elseif lower:find("sensitive", 1, true) or lower:find("info%.php", 1, true) or lower:find("install%.php", 1, true) or lower:find("swagger", 1, true) then
        return "敏感文件探测", "sensitive_file", "文件", false
    elseif lower:find("backup", 1, true) or lower:find("leak", 1, true) or lower:find("%.zip", 1, true) or lower:find("%.tar", 1, true) or lower:find("%.rar", 1, true) or lower:find("%.bak", 1, true) or lower:find("upload", 1, true) or lower:find("%.env", 1, true) then
        return "可疑文件访问", "suspicious_file", "文件", false
    elseif lower:find("bot", 1, true) or lower:find("crawler", 1, true) or lower:find("scan", 1, true) or lower:find("spider", 1, true) or lower:find("unknown", 1, true) then
        return "Unknown扫描", "scanner", "其他", false
    elseif lower:find("encoding", 1, true) or lower:find("character", 1, true) or lower:find("special", 1, true) then
        return "特殊字符URL访问", "special_url", "应用", false
    elseif lower:find("xxe", 1, true) or lower:find("entity", 1, true) then
        return "XML外部实体注入", "xxe", "数据", false
    elseif lower:find("ssrf", 1, true) then
        return "SSRF漏洞攻击", "ssrf", "应用", false
    elseif lower:find("ssti", 1, true) then
        return "SSTI模板注入", "ssti", "应用", false
    elseif lower:find("deserialize", 1, true) then
        return "反序列化漏洞攻击", "deserialize", "服务器", false
    elseif lower:find("spring", 1, true) then
        return "Spring框架漏洞攻击", "spring", "应用", false
    elseif lower:find("dns", 1, true) or lower:find("ceye", 1, true) then
        return "DNS重绑定攻击", "dns", "服务器", false
    elseif lower:find("nosql", 1, true) then
        return "NoSQL注入", "nosql", "数据", false
    else
        return "其他攻击", "other", "其他", false
    end
end
_M.classifyAttack = classifyAttack

-- 记录攻击类型分布及多维指标
function _M:addAttackCount(ruleName, ip, host, uri)
    if WAF_CONFIG.statistics == 'off' or ruleName == 'Request Audited' then
        return
    end
    if not ruleName then
        self:Incr("attack_other")
        return
    end

    local cat_name, cat_key, target, is_cc = classifyAttack(ruleName, uri)
    local current_time = os.date("*t", ngx.time())
    local hour = (current_time and current_time.hour) or 0

    -- 1. 兼容原有统计键 (attack_sqli, attack_xss, etc.)
    self:Incr("attack_" .. cat_key)
    if cat_key == 'behavior' then self:Incr('attack_behavior_total') end

    -- 2. 细化中文分类统计（用于漏洞类型饼图与行为统计矩阵）
    self:Incr("atkname_" .. cat_name)

    -- 3. 攻击目标分类统计（数据、应用、服务器、文件、其他，用于雷达图）
    self:Incr("target_" .. target)

    -- 4. 区分漏洞攻击与 CC 攻击
    if is_cc then
        self:Incr("attack_cc_total")
        self:Incr("cc_hour_" .. hour)
        if ip and #ip <= 64 then
            self:Incr(dynamicKey(self, "cc_ip_", ip), DYNAMIC_KEY_TTL)
        end
    else
        self:Incr("attack_vuln_total")
        self:Incr("vuln_hour_" .. hour)
        if ip and #ip <= 64 then
            self:Incr(dynamicKey(self, "vuln_ip_", ip), DYNAMIC_KEY_TTL)
        end
    end

    local location
    -- 5. 恶意 IP 统计与地理归属统计
    if ip and #ip <= 64 then
        self:Incr(dynamicKey(self, "attacker_ip_", ip), DYNAMIC_KEY_TTL)
        local ok, ipUtil = pcall(require, "ip")
        if ok and ipUtil and ipUtil.getIPLocation then
            local loc = ipUtil.getIPLocation(ip)
            location = loc
            if loc and loc ~= "" then
                local country = loc:match("^([^-]+)") or loc
                if country == "内网IP" then country = "局域网" end
                self:Incr("attack_geo_" .. country)
            end
        end
    end

    -- Only retain display metadata. Never store the query string, headers or body in the ring.
    history.remember({ip=ip, location=location or '-', host=(host or ''):sub(1,128),
        request_uri=(uri or '/'):match('^[^?]*'):sub(1,512), method=ngx.req.get_method(),
        type=cat_name, category=cat_name, attack_type=ruleName:sub(1,256), target=target, cc=is_cc})

    -- 6. 受攻击 HOST 统计
    if host and #host > 0 and #host <= 128 then
        self:Incr(dynamicKey(self, "attack_host_", host), DYNAMIC_KEY_TTL)
    end
end

-- The active hour is a high-water mark. A writer reserves its bucket before
-- checking the mark, so a concurrent closer never deletes a live increment.
local function prefix(id) return 'hourly_' .. id .. ':' end
function _M:save2Disk(day, hour, final)
    local id = day .. string.format(':%02d',hour)
    local d = self.cache.cache
    if final and (id >= (d:get('active_hour') or id) or (d:get('writers:'..id) or 0)>0) then return false end
    local values, keys = {}, {}
    local start = prefix(id)
    for _,key in ipairs(d:get_keys(0)) do
        if key:sub(1,#start)==start then
            values['count_' .. key:sub(#start+1)] = d:get(key)
            keys[#keys+1] = key
        end
    end
    if not history.archive(id, values, final) then return false end
    if final then
        for _,key in ipairs(keys) do d:delete(key) end
        d:delete('pending:'..id)
        d:delete('writers:'..id)
    end
    return true
end

local function drain(self, exiting)
    local d = self.cache.cache
    if not self.lock_dict:add(self.LOCK_KEY,true,60) then return false end
    local ok, err = pcall(function()
        local current = d:get('active_hour') or history.bucket()
        local failed = {}
        for _,key in ipairs(d:get_keys(0)) do
            local id = key:match('^pending:(.+)$')
            if id and (exiting or id < current) then
                local final = id < current
                -- Do not let one unreadable hour prevent later snapshots on shutdown.
                local called, saved = pcall(self.save2Disk, self, id:sub(1,10), tonumber(id:sub(-2)), final)
                if not called or not saved then failed[#failed+1] = id end
            end
        end
        if #failed > 0 then error('could not archive '..table.concat(failed, ', ')) end
        d:set('archived_before',current)
    end)
    self.lock_dict:delete(self.LOCK_KEY)
    if not ok then ngx.log(ngx.ERR, 'WAF counters retained for retry: ', err) end
    return ok
end

function _M:onExitNginx()
    return drain(self,true)
end

local function rollover(premature)
    if not premature then drain(_M:new(),false) end
end

function _M:Incr(key, expireTime, amount)
    if WAF_CONFIG and WAF_CONFIG.statistics == 'off' then return end
    local d = self.cache.cache
    local id = history.bucket()
    local active = d:get('active_hour')
    if not active then
        d:add('active_hour',id)
        d:add('archived_before',id)
        active = d:get('active_hour')
    end
    if id > active then
        d:set('active_hour',id)
    elseif active > id then id = active end
    local guard = 'writers:'..id
    if not d:incr(guard,1,0) then return end
    active = d:get('active_hour')
    if active and active > id then
        d:incr(guard,-1)
        return self:Incr(key,expireTime,amount)
    end
    d:add('pending:'..id,true)
    if expireTime == DYNAMIC_KEY_TTL then expireTime = windowTTL() end
    self.cache:cacheFixedIncr(self.KEY_PREFIX..key, amount or 1, expireTime)
    self.cache:cacheIncr(prefix(id)..key, amount or 1)
    d:incr(guard,-1)
    if d:get('archived_before') ~= id and d:add('archive_tick',true,1) then
        local ok,err = ngx.timer.at(0,rollover)
        if not ok then ngx.log(ngx.ERR,'Cannot schedule WAF archive: ',err) end
    end
end

return _M
