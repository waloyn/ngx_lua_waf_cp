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
    policy.version = 0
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
    -- LuaJIT 的 pclose 在一些平台不报告子进程的非零退出码。
    local iter = assert(io.popen(cmd .. ' && echo __WAF_LIST_OK__'), 'Cannot list rules')
    local complete = false
    do
        for file in iter:lines() do
            file = file:gsub("[\r\n]+", "")
            if file == '__WAF_LIST_OK__' then complete = true
            elseif file ~= "" and file ~= "." and file ~= ".." then
                table.insert(files, file)
            end
        end
        local closed = iter:close()
        assert(complete and (closed == true or closed == 0), 'Incomplete rule directory listing')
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

-- 规则文件是声明式数据；rule_loader 已校验位置、权重和正则表达式。
function load_rules()
    local rules = {}
    if WAF_CONFIG.mode == 'off' then RULE_FILES = rules; return end
    local dir = CURRENT_PATH .. 'rules/'
    local files, disabled = 0, false
    for file in iterate_directory(dir) do
        if file:match('%.lua$') then
            local key = assert(file:match('^([%w_]+)%.lua$'), 'Invalid rule filename')
            files = files + 1
            if WAF_CONFIG['exp_'..key] ~= 'off' then
                local raw, err = require('rule_loader').read(dir .. file)
                if not raw then error('Failed to load rule '..key..': '..tostring(err)) end
                assert(#raw.rules > 0, 'Empty enabled rule: '..key)
                local positions = {}
                for part in raw.position:gmatch('[^,]+') do
                    positions[#positions+1] = part:match('^%s*(.-)%s*$'):lower()
                end
                for _,item in ipairs(raw.rules) do item.action = item.action or 'score' end
                rules[key] = {name=raw.name or key, desc=raw.desc or '', level=raw.level or 'medium',
                    positions=positions, rules=raw.rules}
            end
        end
    end
    for field,value in pairs(WAF_CONFIG) do
        local key = field:match('^exp_([%w_]+)$')
        if key then
            if value == 'off' then disabled = true
            else assert(rules[key], 'Missing enabled rule: '..key) end
        end
    end
    for key in pairs(RULE_FILES) do
        assert(rules[key] or WAF_CONFIG['exp_'..key]=='off', 'Missing previously active rule: '..key)
    end
    assert(files > 0 or disabled, 'No rule files found')
    RULE_FILES = rules
end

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

function load_debug()
    DEBUG = (WAF_CONFIG["debug"] == "on")

    local logPath = WAF_CONFIG["log_path"]
    if logPath and logPath ~= "" then
        local localFile = require("localFile")
        assert(localFile.ensureDirExists(logPath), 'Cannot create log directory')
    end
end

require('publication').init()
require('stat_history').init()
ngx.log(ngx.INFO, 'WAF init finished.')
