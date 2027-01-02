-- 初始化
-- 获取当前路径
CURRENT_PATH = os.getenv('WAF_ROOT') or (ngx.config.prefix() .. 'waf/')
CURRENT_PATH = CURRENT_PATH:gsub('\\', '/')
if CURRENT_PATH:sub(-1) ~= '/' then CURRENT_PATH = CURRENT_PATH .. '/' end
-- 全局变量
RULE_FILES = {}
WAF_CONFIG = {}
WHITE_IPS = {}
WHITE_HOST = {}
BLACK_IPS = {}
WHITE_CIDRS = {}
BLACK_CIDRS = {}
-- 派生的 O(1) 查询 set，由 load_ips/load_hosts 在 init 阶段填充
WHITE_IP_SET = {}
WHITE_HOST_SET = {}
BLACK_IP_SET = {}
LOGGERS = {}
DEBUG = false
-- 名单热更新：跨 worker 变更信号所用的共享字典版本号键
WAF_LISTS_VERSION_KEY = "__waf_lists_version"

local function buildSet(list, set)
    for k in pairs(set) do set[k] = nil end
    if list then
        for _, v in ipairs(list) do
            set[v] = true
        end
    end
end

local function cleanLine(line)
    if not line then return "" end
    -- 剥离注释与回车换行符，并去除首尾空白
    line = string.match(line, "^[^#]*") or ""
    line = string.gsub(line, "[\r\n]+", "")
    return (string.gsub(line, "^%s*(.-)%s*$", "%1"))
end

-- 更新 package.path 以包含 utils 和 rules 目录（防重复追加）
if not string.find(package.path, CURRENT_PATH .. "utils/?.lua", 1, true) then
    package.path = package.path .. ";" .. CURRENT_PATH .. "utils/?.lua;" .. CURRENT_PATH .. "rules/?.lua"
end

local function parse_config_text(text)
    if type(text) ~= 'string' then return nil, 'Invalid config content' end
    local config = {}
    local line_no = 0
    for raw_line in (text .. "\n"):gmatch("(.-)\n") do
        line_no = line_no + 1
        local line = cleanLine(raw_line)
        if line ~= "" then
            local key, value = string.match(line, "^([^=%s]+)%s*=%s*(.-)$")
            if key and value then
                -- 剔除首尾成对的双引号或单引号，保留值内部合法空格
                value = string.gsub(value, '^"(.-)"$', "%1")
                value = string.gsub(value, "^'(.-)'$", "%1")
                config[key] = value
            else
                return nil, 'Invalid config line at line ' .. tostring(line_no) .. ': ' .. line
            end
        end
    end
    return config
end

local function validate_config_table(config)
    if config.mode ~= 'off' and config.mode ~= 'monitor' and config.mode ~= 'protection' then
        return false, 'Invalid WAF mode'
    end
    local limits = {
        cc_limit={1,100000}, cc_seconds={1,3600}, cc_block_count={0,10000}, decode_max_count={1,32},
        body_max_size={1,16777216}, scan_max_size={1,16777216}, file_scan_max_size={1,16777216},
        log_max_hosts={1,256}, log_message_limit={1024,65536}, log_body_limit={0,32768},
        attack_log_interval={0,86400}, audit_log_interval={0,86400},
        max_dynamic_keys={16,65536},
        possibly_timeout={1,86400}, possibly_count={1,100},
        block_time={1,86400}, block_count={1,10000}, block_timeout={1,604800},
        cc_passed_factor={1,1000},
        cc_challenge_ttl={0,604800}, cc_challenge_delay={0,120}, cc_challenge_pow={1,6},
        cc_challenge_max_fail={1,10000}, cc_challenge_fail_time={1,86400},
        cc_challenge_issue_max={1,100000},
        behavior_window={1,3600}, behavior_sample={1,100000},
        behavior_challenge_score={0,1000}, behavior_block_score={0,1000},
    }
    for key, bounds in pairs(limits) do
        if config[key] ~= nil then
            local n = tonumber(config[key])
            if not n or n ~= math.floor(n) or n < bounds[1] or n > bounds[2] then
                return false, 'Invalid ' .. key
            end
        end
    end
    for _, key in ipairs({ 'suspicious_audit', 'business_audit' }) do
        if config[key] ~= nil and config[key] ~= 'on' and config[key] ~= 'off' then
            return false, 'Invalid ' .. key
        end
    end
    if config.admin_username ~= nil and not config.admin_username:match('^[%w_%-]+$') then
        return false, 'Invalid admin_username'
    end
    if config.challenge_secret and config.challenge_secret ~= '' and #config.challenge_secret < 32 then
        return false, 'challenge_secret must contain at least 32 bytes'
    end
    local policy, err = require('geo').compile(config)
    if not policy then return false, err end
    return true, nil, policy
end

-- 加载配置文件
function load_config()
    local filename = CURRENT_PATH .. "conf.d/waf.conf"
    local f = io.open(filename, "r")
    if not f then
        error('Failed to open config file: ' .. filename)
    end
    local content = f:read("*a")
    f:close()
    local config, err = parse_config_text(content)
    if not config then error(err) end
    local ok, verr, policy = validate_config_table(config)
    if not ok then error(verr) end
    if policy.mode ~= 'off' and config.mode ~= 'off' then
        local ready, reason = require('ip').geoReady(true)
        if not ready then error('GeoIP preflight failed: ' .. tostring(reason)) end
    end
    policy.version = ngx.shared.nova_waf:get('__waf_config_version') or 0
    config._geo_policy = policy
    WAF_CONFIG = config
end

-- 供管理后台保存 waf.conf 前预检，避免把可解析但语法/范围错误的配置写回磁盘
function validate_config_content(content)
    local config, err = parse_config_text(content)
    if not config then return false, err end
    local valid, reason = validate_config_table(config)
    if not valid then return false, reason end
    return true, nil, config
end

-- 加载 IP 列表
function load_ips()
    local WHITE_IPS, BLACK_IPS, WHITE_CIDRS, BLACK_CIDRS = {}, {}, {}, {}

    if WAF_CONFIG["mode"] == "off" then
        ngx.log(ngx.INFO, "WAF is off")
        return
    end

    local white_ip_file = CURRENT_PATH .. "conf.d/whiteIp"
    local black_ip_file = CURRENT_PATH .. "conf.d/blackIp"
    local iputils = require("ip")

    local wf = assert(io.open(white_ip_file, 'r'))
    if wf then
        for line in wf:lines() do
            line = cleanLine(line)
            if line ~= "" then
                if line:find("/", 1, true) then
                    local range = iputils.parseCidrRange(line)
                    if range then
                        table.insert(WHITE_CIDRS, range)
                        table.insert(WHITE_IPS, line)
                    else
                        ngx.log(ngx.WARN, "Invalid white CIDR line: ", line)
                    end
                else
                    local key = iputils.isValidIPv6(line) and iputils.normalizeIP(line) or line
                    table.insert(WHITE_IPS, key)
                end
            end
        end
        wf:close()
    end
    ngx.log(ngx.INFO, "WAF white ips: " .. #WHITE_IPS .. " (cidrs: " .. #WHITE_CIDRS .. ")")

    local bf = assert(io.open(black_ip_file, 'r'))
    if bf then
        for line in bf:lines() do
            line = cleanLine(line)
            if line ~= "" then
                if line:find("/", 1, true) then
                    local range = iputils.parseCidrRange(line)
                    if range then
                        table.insert(BLACK_CIDRS, range)
                        table.insert(BLACK_IPS, line)
                    else
                        ngx.log(ngx.WARN, "Invalid black CIDR line: ", line)
                    end
                else
                    local key = iputils.isValidIPv6(line) and iputils.normalizeIP(line) or line
                    table.insert(BLACK_IPS, key)
                end
            end
        end
        bf:close()
    end
    ngx.log(ngx.INFO, "WAF black ips: " .. #BLACK_IPS .. " (cidrs: " .. #BLACK_CIDRS .. ")")

    _G.WHITE_IPS, _G.BLACK_IPS = WHITE_IPS, BLACK_IPS
    _G.WHITE_CIDRS, _G.BLACK_CIDRS = WHITE_CIDRS, BLACK_CIDRS
    WHITE_IP_SET, BLACK_IP_SET = {}, {}
    buildSet(WHITE_IPS, WHITE_IP_SET)
    buildSet(BLACK_IPS, BLACK_IP_SET)
end

-- 函数：遍历目录（确保关闭 popen 句柄，避免子进程句柄泄漏）
local function iterate_directory(directory)
    local files = {}
    local is_windows = package.config:sub(1, 1) == "\\"
    local cmd
    if is_windows then
        local win_dir = directory:gsub("/", "\\")
        cmd = 'dir "' .. win_dir .. '" /b /a-d'
    else
        cmd = 'ls -1 "' .. directory .. '"'
    end
    local iter = io.popen(cmd)
    if iter then
        for file in iter:lines() do
            file = file:gsub("[\r\n]+", "")
            if file ~= "" and file ~= "." and file ~= ".." then
                table.insert(files, file)
            end
        end
        iter:close()
    end
    local idx = 0
    return function()
        idx = idx + 1
        return files[idx]
    end
end

--加载HOST白名单
function load_hosts()
    local WHITE_HOST = {}

    if WAF_CONFIG["mode"] == "off" then
        ngx.log(ngx.INFO, "WAF is off")
        return
    end

    local white_host_file = CURRENT_PATH .. "conf.d/whitehost"
    local hf = assert(io.open(white_host_file, 'r'))
    if hf then
        for line in hf:lines() do
            line = cleanLine(line)
            if line ~= "" then
                table.insert(WHITE_HOST, line:lower())
            end
        end
        hf:close()
    end
    ngx.log(ngx.INFO, "WAF white hosts: " .. #WHITE_HOST)

    _G.WHITE_HOST = WHITE_HOST
    WHITE_HOST_SET = {}
    buildSet(WHITE_HOST, WHITE_HOST_SET)
end

-- ============ 名单热更新（IP 黑白名单 / Host 白名单改动后立即生效） ============
-- 每个 worker 拥有独立的 Lua VM，管理员在某个 worker 内改写名单文件后，其余 worker 的内存副本不会自动同步。
-- 这里借助 nova_waf 共享字典维护一个单调递增的版本号：写入方 incr 广播变更，各 worker 在请求热路径比对版本号，
-- 发现变化才重新读取磁盘（O(1) 共享字典读取，零文件 IO 常态开销）。
local LISTS_VERSION = nil  -- 当前 worker 已应用的名单版本号

-- 广播名单变更（由 api.lua 在保存名单后调用），返回是否成功
function notify_lists_changed()
    local dict = ngx and ngx.shared and ngx.shared["nova_waf"]
    if not dict then
        return false
    end
    local ver, err = dict:incr(WAF_LISTS_VERSION_KEY, 1, 0)
    if not ver then
        ngx.log(ngx.ERR, "failed to bump lists version: ", err)
        return false
    end
    return true
end

-- 请求热路径调用：仅当共享版本号变化时才重载名单，实现跨 worker 立即生效
function ensure_lists_fresh()
    local dict = ngx and ngx.shared and ngx.shared["nova_waf"]
    if not dict then
        return
    end
    local ver = dict:get(WAF_LISTS_VERSION_KEY)
    if ver == nil or ver == LISTS_VERSION then
        return
    end
    -- 重载失败时不推进版本号，下次请求自动重试，避免瞬时 IO 异常清空名单导致防护失效
    local previous = { WHITE_IPS, BLACK_IPS, WHITE_CIDRS, BLACK_CIDRS, WHITE_IP_SET, BLACK_IP_SET, WHITE_HOST, WHITE_HOST_SET }
    local ok, err = pcall(function()
        load_ips()
        load_hosts()
    end)
    if ok then
        LISTS_VERSION = ver
        ngx.log(ngx.INFO, "WAF lists hot-reloaded, version: ", tostring(ver))
    else
        WHITE_IPS, BLACK_IPS, WHITE_CIDRS, BLACK_CIDRS, WHITE_IP_SET, BLACK_IP_SET, WHITE_HOST, WHITE_HOST_SET = unpack(previous)
        ngx.log(ngx.ERR, "failed to hot-reload WAF lists: ", tostring(err))
    end
end

-- 加载规则
-- 合法 position 集合（支持 uri/body/cookie/user-agent/headers）
local VALID_POSITIONS = { uri = true, body = true, cookie = true, ["user-agent"] = true, headers = true }

function load_rules()
    local RULE_FILES = {}
    if WAF_CONFIG["mode"] == "off" then
        _G.RULE_FILES = RULE_FILES
        return
    end

    -- 加载期 pattern 编译校验开关（init 上下文不支持 ngx.re 时降级为一次告警）
    local can_validate = true
    local rules_directory = CURRENT_PATH .. "rules/"

    for file in iterate_directory(rules_directory) do
        if file:match("%.lua$") then
            local key = file:match("^([%w_]+)%..*$")  -- 例如 "sqli"
            if key then
                local config_key = "exp_" .. key  -- 例如 "exp_backup"
                if WAF_CONFIG[config_key] == "off" then
                    -- 跳过处理此文件
                else
                    local file_path = rules_directory .. file
                    ngx.log(ngx.INFO, "WAF initialized with rule: ", file_path)
                    local raw, load_err = require('rule_loader').read(file_path)
                    local ok = raw ~= nil
                    if ok and type(raw) == "table" then
                        -- 切分 positions 并做白名单校验（未知 position 会被规则静默失效，必须告警）
                        local positions = {}
                        for part in string.gmatch(raw.position or "", '([^,]+)') do
                            part = part:match("^%s*(.-)%s*$"):lower()
                            if VALID_POSITIONS[part] then
                                table.insert(positions, part)
                            else
                                ngx.log(ngx.WARN, "rule ", key, ": unknown position '", part,
                                    "' (valid: uri/body/cookie/user-agent/headers)")
                            end
                        end

                        -- 派生独立的预处理 rules 列表，不写回 require 表（保持规则文件作为只读 DSL）
                        local preprocessed = {}
                        if raw.rules then
                            for _, item in ipairs(raw.rules) do
                                if item.pattern then
                                    local p = item.pattern:match("^%s*(.-)%s*$")
                                    -- 加载期编译校验：pattern 编译失败时 ngx.re.match 只返回 nil（被匹配逻辑视为未命中），
                                    -- 规则会静默失效（如 Lua 长字符串截断），必须在加载期显式告警。
                                    if can_validate then
                                        local pok, _, _, rerr = pcall(ngx.re.find, "validate", p, "isjo")
                                        if not pok then
                                            can_validate = false
                                            ngx.log(ngx.WARN, "[waf] pattern validation unavailable in this context: ", tostring(rerr))
                                        elseif rerr then
                                            ngx.log(ngx.ERR, "[waf] rule ", key, " pattern compile failed (",
                                                tostring(item.name), "): ", tostring(rerr))
                                        end
                                    end
                                    table.insert(preprocessed, {
                                        pattern    = p,
                                        name       = item.name,
                                        confidence = item.confidence,
                                        action     = item.action or 'score',
                                    })
                                end
                            end
                        end

                        RULE_FILES[key] = {
                            name      = raw.name or key,
                            desc      = raw.desc or "",
                            level     = raw.level or "medium",
                            positions = positions,
                            rules     = preprocessed,
                        }
                    else
                        error('Failed to load rule ' .. key .. ': ' .. tostring(load_err))
                    end
                end
            end
        end
    end
    _G.RULE_FILES = RULE_FILES
end

local CONFIG_VERSION_KEY = '__waf_config_version'
local CONFIG_VERSION = nil

function snapshot_waf_state()
    return { WAF_CONFIG, RULE_FILES, WHITE_IPS, BLACK_IPS, WHITE_CIDRS, BLACK_CIDRS,
        WHITE_IP_SET, BLACK_IP_SET, WHITE_HOST, WHITE_HOST_SET, DEBUG }
end

function restore_waf_state(s)
    WAF_CONFIG, RULE_FILES, WHITE_IPS, BLACK_IPS, WHITE_CIDRS, BLACK_CIDRS,
        WHITE_IP_SET, BLACK_IP_SET, WHITE_HOST, WHITE_HOST_SET, DEBUG = unpack(s)
end

function reload_waf_transaction()
    local previous = snapshot_waf_state()
    local ok, err = pcall(function()
        load_config(); load_ips(); load_hosts(); load_rules(); load_debug()
    end)
    if not ok then restore_waf_state(previous) end
    return ok, err
end

function notify_config_changed()
    local version, err = ngx.shared.nova_waf:incr(CONFIG_VERSION_KEY, 1, 0)
    if not version then return false, err end
    CONFIG_VERSION = version
    WAF_CONFIG._geo_policy.version = version
    return true
end

function ensure_config_fresh()
    local version = ngx.shared.nova_waf:get(CONFIG_VERSION_KEY)
    if version == nil or version == CONFIG_VERSION then return end
    local ok, err = reload_waf_transaction()
    if ok then
        CONFIG_VERSION = version
        WAF_CONFIG._geo_policy.version = version
    else ngx.log(ngx.ERR, 'configuration reload failed, old state retained: ', err) end
end

function load_debug()
    DEBUG = (WAF_CONFIG["debug"] == "on")

    local logPath = WAF_CONFIG["log_path"]
    if logPath and logPath ~= "" then
        local localFile = require("localFile")
        assert(localFile.ensureDirExists(logPath), 'Cannot create log directory')
    end
end

ngx.log(ngx.INFO, "WAF init...... ")

-- Non-security visual noise only; authentication uses security.random().

ngx.log(ngx.INFO, "WAF loading config......")
-- 执行初始化函数
load_config()
ngx.log(ngx.INFO, "WAF loading ips......")
load_ips()
ngx.log(ngx.INFO, "WAF loading hosts......")
load_hosts()
ngx.log(ngx.INFO, "WAF loading rules......")
load_rules()
ngx.log(ngx.INFO, "WAF init finished.")
load_debug()

