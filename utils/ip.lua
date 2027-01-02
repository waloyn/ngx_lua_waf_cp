-- Apache License, Version 2.0 (http://www.apache.org/licenses/LICENSE-2.0)
-- Copyright (c) 2023 bukale bukale2022@163.com

local _M = {}

local pairs = pairs
local ipairs = ipairs
local tonumber = tonumber
local type = type
local find = string.find
local sub = string.sub
local insert = table.insert

-- MaxMind GeoIP2 数据库实例
local geo = nil
local geo_init_tried = false
local geo_error = nil

-- 受信 CDN / 反向代理节点 IP/CIDR 解析缓存，避免每次请求重复解析配置字符串
local cached_cdn_ips_str = nil
local cached_cdn_ips_parsed = nil
local cached_proxy_ips_str = nil
local cached_proxy_ips_parsed = nil

-- 主流公网 CDN 专属真实 IP 头部清单（按权威性与优先级排序）
-- 阿里 ESA 边缘节点会将真实客户端 IP 写入 Ali-CDN-Real-IP，客户端无法伪造
local CDN_PROPRIETARY_HEADERS = {
    "ali-cdn-real-ip",     -- 阿里 ESA (Edge Security Acceleration) / 阿里云 CDN / 全站加速
    "cf-connecting-ip",    -- Cloudflare
    "true-client-ip",      -- Cloudflare Enterprise / Akamai
    "eo-client-ip",        -- 腾讯云 EdgeOne / CDN
}

-- 常见通用反向代理请求头清单
local PROXY_STANDARD_HEADERS = {
    "x-real-ip",
    "x-forwarded-for",
    "x-client-ip",
    "wl-proxy-client-ip",
}

-- 去除字符串两端空白字符的 trim 函数
local function trim(s)
    if type(s) ~= "string" then return "" end
    return (s:gsub("^%s*(.-)%s*$", "%1"))
end

_M.trim = trim

-- 校验是否为合法的标准 IPv4 地址（0.0.0.0 ~ 255.255.255.255，拒绝前导0与超出范围的数值）
function _M.isValidIPv4(ip)
    if type(ip) ~= "string" or #ip < 7 or #ip > 15 then
        return false
    end
    local o1, o2, o3, o4 = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not o1 or not o2 or not o3 or not o4 then
        return false
    end
    -- 避免前导 0 带来的歧义，例如 01.02.03.04
    if (#o1 > 1 and o1:sub(1, 1) == "0") or
       (#o2 > 1 and o2:sub(1, 1) == "0") or
       (#o3 > 1 and o3:sub(1, 1) == "0") or
       (#o4 > 1 and o4:sub(1, 1) == "0") then
        return false
    end
    o1, o2, o3, o4 = tonumber(o1), tonumber(o2), tonumber(o3), tonumber(o4)
    if not o1 or not o2 or not o3 or not o4 then
        return false
    end
    if o1 > 255 or o2 > 255 or o3 > 255 or o4 > 255 then
        return false
    end
    return true
end

local function parse_ipv4_v6(s)
    if not _M.isValidIPv4(s) then return nil end
    local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
    return { a * 256 + b, c * 256 + d }
end

local function split_v6_groups(part, allow_v4)
    local out = {}
    if part == '' then return out end
    local items, start = {}, 1
    while true do
        local d = part:find(':', start, true)
        if not d then
            items[#items + 1] = part:sub(start)
            break
        end
        items[#items + 1] = part:sub(start, d - 1)
        start = d + 1
    end
    for i = 1, #items do
        local item = items[i]
        if item == '' then return nil end
        if item:find('.', 1, true) then
            if not allow_v4 or i ~= #items then return nil end
            local v4 = parse_ipv4_v6(item)
            if not v4 then return nil end
            out[#out + 1] = v4[1]
            out[#out + 1] = v4[2]
        else
            if #item > 4 or not item:match('^[a-fA-F0-9]+$') then return nil end
            out[#out + 1] = tonumber(item, 16)
        end
    end
    return out
end

local function parse_ipv6(s)
    if type(s) ~= 'string' or #s < 2 or #s > 45 or not s:find(':', 1, true) then return nil end
    if s:find('[^a-fA-F0-9:.]') then return nil end
    local pos = s:find('::', 1, true)
    local lgroups, rgroups, compressed
    if pos then
        if s:find('::', pos + 2, true) then return nil end
        lgroups = split_v6_groups(s:sub(1, pos - 1), false)
        rgroups = split_v6_groups(s:sub(pos + 2), true)
        if not lgroups or not rgroups then return nil end
        compressed = true
    else
        lgroups = split_v6_groups(s, true)
        if not lgroups then return nil end
        rgroups = {}
        compressed = false
    end
    local total = #lgroups + #rgroups
    if compressed then
        if total > 7 then return nil end
    elseif total ~= 8 then
        return nil
    end
    return lgroups, rgroups, compressed
end

local function ipv6_groups_to_hex(lgroups, rgroups, compressed)
    local groups = {}
    for _, g in ipairs(lgroups) do groups[#groups + 1] = g end
    if compressed then
        for _ = 1, 8 - #lgroups - #rgroups do groups[#groups + 1] = 0 end
    end
    for _, g in ipairs(rgroups) do groups[#groups + 1] = g end
    local out = {}
    for i = 1, #groups do out[i] = string.format('%04x', groups[i]) end
    return table.concat(out)
end

local function ipv6_to_hex(s)
    local l, r, c = parse_ipv6(s)
    if not l then return nil end
    return ipv6_groups_to_hex(l, r, c)
end

local function ipv6_prefix_equal(a, b, prefix)
    local full = math.floor(prefix / 4)
    if full > 0 and a:sub(1, full) ~= b:sub(1, full) then return false end
    local rem = prefix % 4
    if rem == 0 then return true end
    local av = tonumber(a:sub(full + 1, full + 1), 16) or 0
    local bv = tonumber(b:sub(full + 1, full + 1), 16) or 0
    local shift = 4 - rem
    return math.floor(av / (2 ^ shift)) == math.floor(bv / (2 ^ shift))
end

-- 校验是否为合法的 IPv6 地址（严格组数、单次 ::、仅末尾可嵌入 IPv4）
function _M.isValidIPv6(ip)
    return parse_ipv6(ip) ~= nil
end

-- 校验是否为合法有效 IP (IPv4 或 IPv6)
function _M.isValidIP(ip)
    return _M.isValidIPv4(ip) or _M.isValidIPv6(ip)
end

-- 归一化 IPv6 文本表示（压缩/大小写/省略零差异统一为 32 位十六进制）；IPv4 原样返回
function _M.normalizeIP(ip)
    if type(ip) ~= 'string' then return nil end
    if _M.isValidIPv4(ip) then return ip end
    return ipv6_to_hex(ip)
end

-- 清洗并验证单个 IP 字符串（支持剥离端口号、方括号及单双引号）
function _M.cleanAndValidateIP(raw)
    if type(raw) ~= "string" or #raw == 0 then
        return nil
    end
    raw = trim(raw)
    -- 去除可能包裹的单双引号
    raw = raw:gsub('^["\'](.-)["\']$', "%1")
    raw = trim(raw)
    if #raw == 0 or raw:lower() == "unknown" then
        return nil
    end

    -- 检查 IPv6 带方括号和端口: [2001:db8::1]:8080
    local ipv6_port = raw:match("^%[([^%]]+)%]:%d+$")
    if ipv6_port and _M.isValidIPv6(ipv6_port) then
        return ipv6_port
    end

    -- 检查 IPv6 方括号形式: [2001:db8::1]
    local ipv6_bracket = raw:match("^%[([^%]]+)%]$")
    if ipv6_bracket and _M.isValidIPv6(ipv6_bracket) then
        return ipv6_bracket
    end

    -- 检查 IPv4 带端口: 1.2.3.4:8080
    local ipv4_port = raw:match("^(%d+%.%d+%.%d+%.%d+):%d+$")
    if ipv4_port and _M.isValidIPv4(ipv4_port) then
        return ipv4_port
    end

    -- 标准 IPv4 或 IPv6
    if _M.isValidIP(raw) then
        return raw
    end

    return nil
end

-- 提取首个合法 IP（兼容 table 类型的同名多 Header、逗号分隔链及端口去除）
function _M.extractFirstIP(raw)
    if type(raw) == "table" then
        for i = 1, #raw do
            local cand = _M.extractFirstIP(raw[i])
            if cand then
                return cand
            end
        end
        return nil
    end
    if type(raw) ~= "string" or #raw == 0 then
        return nil
    end
    -- 若包含逗号分隔链（如 X-Forwarded-For），依次寻找首个合法 IP
    if find(raw, ",", 1, true) then
        for part in raw:gmatch("([^,]+)") do
            local cand = _M.cleanAndValidateIP(part)
            if cand then
                return cand
            end
        end
        return nil
    end
    return _M.cleanAndValidateIP(raw)
end

-- 兼容本地别名
local extractFirstIP = _M.extractFirstIP

-- 安全读取 HTTP 请求头值（优先尝试 ngx.var 原生变量，其次尝试 headers table）
local function getHeaderValue(headerName, headers)
    if not headerName or headerName == "" then
        return nil
    end
    local lowerName = headerName:lower()
    -- 1. 尝试从 ngx.var 中直接读取（例如 http_ali_cdn_real_ip）
    if ngx and ngx.var then
        local varName = "http_" .. lowerName:gsub("-", "_")
        local val = ngx.var[varName]
        if val and val ~= "" then
            return val
        end
    end
    -- 2. 尝试从 headers table 中读取
    if headers and type(headers) == "table" then
        local val = headers[lowerName] or headers[headerName]
        if val and val ~= "" then
            return val
        end
    end
    return nil
end

-- 解析 IP/CIDR 列表字符串为 { ips = set, cidrs = list }
function _M.parseIpList(raw)
    if type(raw) ~= "string" or #raw == 0 then
        return nil
    end
    local ips = {}
    local cidrs = {}
    local count = 0
    for item in raw:gmatch("[^,\r\n]+") do
        item = trim(item)
        if item ~= "" and not item:find("^#") then
            if find(item, "/", 1, true) then
                local range = _M.parseCidrRange(item)
                if range then
                    insert(cidrs, range)
                    count = count + 1
                end
            elseif _M.isValidIP(item) then
                ips[_M.normalizeIP(item) or item] = true
                count = count + 1
            end
        end
    end
    if count == 0 then
        return nil
    end
    return { ips = ips, cidrs = cidrs }
end

-- 判断 IP 是否在已解析的列表中
function _M.isIpInList(ip, parsedList)
    if not ip or not parsedList then
        return false
    end
    if parsedList.ips and (parsedList.ips[ip] or parsedList.ips[_M.normalizeIP(ip) or ip]) then
        return true
    end
    if parsedList.cidrs and #parsedList.cidrs > 0 then
        return _M.isIpInCidrs(ip, parsedList.cidrs)
    end
    return false
end

-- 获取已缓存解析的受信反向代理 IP/CIDR 列表
local function getParsedProxyList(proxy_ips_str)
    if type(proxy_ips_str) ~= "string" or proxy_ips_str == "" then
        return nil
    end
    if cached_proxy_ips_str ~= proxy_ips_str then
        cached_proxy_ips_parsed = _M.parseIpList(proxy_ips_str)
        cached_proxy_ips_str = proxy_ips_str
    end
    return cached_proxy_ips_parsed
end

-- 检查 IP 是否属于配置的受信任 CDN 节点 IP/CIDR 范围（带缓存）
function _M.isIpInConfiguredCdn(ip, cdn_ips_str)
    if not ip or not cdn_ips_str or cdn_ips_str == "" then
        return false
    end
    if cached_cdn_ips_str ~= cdn_ips_str then
        cached_cdn_ips_parsed = _M.parseIpList(cdn_ips_str)
        cached_cdn_ips_str = cdn_ips_str
    end
    return _M.isIpInList(ip, cached_cdn_ips_parsed)
end

-- 获取客户端真实 IP（兼容阿里 ESA 等主流 CDN、内网反向代理以及自定义 CDN 请求头）
function _M.getClientIP(headers)
    local remote_addr = (ngx and ngx.var and ngx.var.remote_addr) or "unknown"
    remote_addr = trim(remote_addr)

    local cdn_mode = WAF_CONFIG and (WAF_CONFIG["cdn_mode"] == "on" or WAF_CONFIG["cdn_mode"] == "true")
    local trust_proxy = WAF_CONFIG and (WAF_CONFIG["trust_proxy"] == "on" or WAF_CONFIG["trust_proxy"] == "true")
    local cdn_header = WAF_CONFIG and WAF_CONFIG["cdn_header"]
    local cdn_ips_config = WAF_CONFIG and WAF_CONFIG["cdn_ips"]

    -- 未启用 CDN 模式也未启用代理信任时，保持严格防御模式，不信任任何转发头以防伪造绕过
    if not cdn_mode and not trust_proxy then
        return remote_addr
    end

    -- No implicit private-network trust, provider auto-detection or leftmost-XFF trust.
    local req_headers = headers or ngx.req.get_headers(0)
    if cdn_mode and type(cdn_header) == 'string' and cdn_header:match('^[%w%-]+$')
        and _M.isIpInConfiguredCdn(remote_addr, cdn_ips_config) then
        local value = getHeaderValue(cdn_header, req_headers)
        local real_ip = type(value) == 'string' and _M.cleanAndValidateIP(value) or nil
        return real_ip or remote_addr
    end
    local proxy_list = trust_proxy and getParsedProxyList(WAF_CONFIG.proxy_ips) or nil
    if not _M.isIpInList(remote_addr, proxy_list) then return remote_addr end
    local raw = getHeaderValue('x-forwarded-for', req_headers)
    if raw == nil then
        local value = getHeaderValue('x-real-ip', req_headers)
        return (type(value) == 'string' and _M.cleanAndValidateIP(value)) or remote_addr
    end
    if type(raw) ~= 'string' or #raw > 4096 then return remote_addr end
    local chain = {}
    for item in (raw .. ','):gmatch('(.-),') do
        local candidate = _M.cleanAndValidateIP(item)
        if not candidate or #chain >= 32 then return remote_addr end
        chain[#chain+1] = candidate
    end
    local current = remote_addr
    for i = #chain, 1, -1 do
        if not _M.isIpInList(current, proxy_list) then break end
        current = chain[i]
    end
    return current
end

-- 是否内网IP
function _M.isPrivateIP(ip)
    if ip == 'localhost' then return true end
    if _M.isValidIPv4(ip) then
        local a, b = ip:match('^(%d+)%.(%d+)%.')
        a, b = tonumber(a), tonumber(b)
        return a == 10 or a == 127 or (a == 172 and b >= 16 and b <= 31)
            or (a == 192 and b == 168) or (a == 100 and b >= 64 and b <= 127)
            or (a == 169 and b == 254)
    end
    local hex = ipv6_to_hex(ip)
    if not hex then return false end
    if hex:sub(1, 24) == '00000000000000000000ffff' then
        local tail = hex:sub(25)
        local octets = {}
        for i = 1, 8, 2 do octets[#octets + 1] = tonumber(tail:sub(i, i + 1), 16) end
        return _M.isPrivateIP(table.concat(octets, '.'))
    end
    local first, second = tonumber(hex:sub(1, 2), 16), tonumber(hex:sub(3, 4), 16)
    return hex == '00000000000000000000000000000001'
        or first == 0xfc or first == 0xfd
        or (first == 0xfe and second >= 0x80 and second <= 0xbf)
end

local bit = require("bit")

function _M.ip2number(ip)
    if type(ip) ~= "string" then
        return nil
    end
    local o1, o2, o3, o4 = ip:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    o1, o2, o3, o4 = tonumber(o1), tonumber(o2), tonumber(o3), tonumber(o4)
    if not o1 or not o2 or not o3 or not o4 then
        return nil
    end
    if o1 > 255 or o2 > 255 or o3 > 255 or o4 > 255 then
        return nil
    end
    return 16777216 * o1 + 65536 * o2 + 256 * o3 + o4
end

function _M.number2ip(number)
    local o1 = math.floor(number / 16777216) % 256
    local o2 = math.floor(number / 65536) % 256
    local o3 = math.floor(number / 256) % 256
    local o4 = number % 256
    return string.format("%d.%d.%d.%d", o1, o2, o3, o4)
end

-- 解析 CIDR：IPv4 使用数值区间，IPv6 使用规范化 32 位十六进制前缀比较
function _M.parseCidrRange(cidr)
    if type(cidr) ~= "string" then
        return nil
    end
    local ip_str, prefix_str = cidr:match("^([^/]+)/(%d+)$")
    if not ip_str then return nil end
    local prefix = tonumber(prefix_str)
    if _M.isValidIPv4(ip_str) then
        if not prefix or prefix < 0 or prefix > 32 then return nil end
        local ip_num = _M.ip2number(ip_str)
        if not ip_num then return nil end
        local size = 2 ^ (32 - prefix)
        local start_ip = math.floor(ip_num / size) * size
        return {
            cidr = cidr,
            family = 'v4',
            start_ip = start_ip,
            end_ip = start_ip + size - 1,
            count = size
        }
    end
    if _M.isValidIPv6(ip_str) then
        if not prefix or prefix < 0 or prefix > 128 then return nil end
        local hex = ipv6_to_hex(ip_str)
        if not hex then return nil end
        return {
            cidr = cidr,
            family = 'v6',
            prefix = prefix,
            network = hex
        }
    end
    return nil
end

-- 判断 IP 是否落在任一 CIDR 区间内（IPv4 / IPv6）
function _M.isIpInCidrs(ip, cidrRanges)
    if not ip or not cidrRanges or #cidrRanges == 0 then
        return false
    end
    local ip_num = _M.ip2number(ip)
    local ip_hex = ipv6_to_hex(ip)
    if not ip_num and not ip_hex then
        return false
    end
    for i = 1, #cidrRanges do
        local r = cidrRanges[i]
        if r.family == 'v6' then
            if ip_hex and ipv6_prefix_equal(ip_hex, r.network, r.prefix) then
                return true
            end
        elseif ip_num and r.start_ip and ip_num >= r.start_ip and ip_num <= r.end_ip then
            return true
        end
    end
    return false
end

-- 兼容保留：仅对小网段（>= /24）展开单 IP 列表，防止大网段触发 OOM
function _M.parseCidr(cidr)
    local range = _M.parseCidrRange(cidr)
    if not range then
        return {}
    end
    if not range.count or range.count > 256 then
        if ngx and ngx.log and ngx.WARN then
            ngx.log(ngx.WARN, "parseCidr: CIDR block too large or IPv6 cannot expand: ", cidr)
        end
        return {}
    end
    local ips = {}
    for i = 0, range.count - 1 do
        insert(ips, _M.number2ip(range.start_ip + i))
    end
    return ips
end

-- Some resty.maxminddb versions do not expose metadata. Read only the final
-- MMDB metadata section. Unsupported key encodings are reported as unknown.
local buildEpoch
local function readBuildEpoch(file)
    local size = file:seek('end')
    if not size or not file:seek('set', math.max(0, size-131072)) then return end
    local tail = file:read(131072) or ''
    local _, marker = tail:find('\171\205\239MaxMind.com',1,true)
    if not marker then return end
    local _, pos = tail:find('\075build_epoch',marker+1,true)
    if not pos then return end
    local bytes, extendedType = tail:byte(pos+1,pos+2)
    if extendedType ~= 2 or bytes < 1 or bytes > 8 or pos+2+bytes > #tail then return end
    local epoch = 0
    for i=pos+3,pos+2+bytes do epoch = epoch*256 + tail:byte(i) end
    if epoch > 0 and epoch < 4102444800 then return epoch end
end

function _M.geoMetadata()
    if not buildEpoch then return {update_status='unknown'} end
    local age = math.floor((ngx.time()-buildEpoch)/86400)
    return {build_epoch=buildEpoch, build_date=os.date('!%Y-%m-%d',buildEpoch), age_days=age,
        update_status=age < 0 and 'clock_skew' or age >= 90 and 'stale' or 'recent'}
end

-- 初始化失败只记录一次；配置重载允许在依赖/文件修复后重新尝试。
local function initGeoIP(retry)
    if retry and not geo then geo_init_tried = false end
    if geo_init_tried then return geo, geo_error end
    geo_init_tried = true
    local function unavailable(reason)
        geo_error = reason
        ngx.log(ngx.WARN, 'GeoIP unavailable: ', reason)
        return nil, reason
    end
    local ok, db = pcall(require, 'resty.maxminddb')
    if not ok then
        -- LuaJIT 会缓存加载失败标记；否则显式重载也无法在依赖修复后恢复。
        package.loaded['resty.maxminddb'] = nil
        return unavailable('dependency_missing')
    end
    local path = CURRENT_PATH .. 'conf.d/GeoLite2-Country.mmdb'
    local f = io.open(path, 'rb')
    if not f then return unavailable('database_missing') end
    local epoch = readBuildEpoch(f)
    f:close()
    local initialized, ready = pcall(function()
        if not db.initted() then
            local result = db.init(path)
            if not result then return false end
        end
        return db.initted()
    end)
    if not initialized or not ready then return unavailable('database_init_failed') end
    -- 即使没有该 IP 的记录也可用；查询错误不能误报为就绪。
    local queried, result, err = pcall(db.lookup, '1.1.1.1')
    if not queried or (not result and err ~= nil and err ~= 'not found') then
        return unavailable('database_query_failed')
    end
    geo, geo_error, buildEpoch = db, nil, epoch
    return geo
end

function _M.geoReady(retry)
    local was_ready = geo ~= nil
    local db, err = initGeoIP(retry)
    if db and retry and was_ready then
        local ok, record, lookup_err = pcall(db.lookup, '1.1.1.1')
        if not ok or (not record and lookup_err ~= nil and lookup_err ~= 'not found') then
            return false, 'database_query_failed'
        end
    end
    return db ~= nil, err
end

function _M.getGeoIP(address)
    -- 只缓存当前 access 请求最后一次查询，不建立无界 IP 缓存。
    local ctx = ngx.get_phase and ngx.get_phase() == 'access' and ngx.ctx
    if ctx and ctx.waf_geo_address == address and ctx.waf_geo_result then
        return ctx.waf_geo_result
    end
    local result
    if not _M.isValidIP(address) then
        result = { status = 'unknown', location = '未知' }
    elseif _M.isPrivateIP(address) then
        result = { status = 'private', location = '内网IP' }
    else
        local db, err = initGeoIP()
        if not db then
            result = { status = 'unavailable', location = '未知', error = err }
        else
            local ok, record, lookup_err = pcall(db.lookup, address)
            if not ok or (not record and lookup_err ~= nil and lookup_err ~= 'not found') then
                result = { status = 'error', location = '未知', error = 'database_query_failed' }
            else
                local country = record and record.country
                local code = country and country.iso_code
                local names = country and country.names
                local name = names and (names['zh-CN'] or names.en)
                local city_names = record and record.city and record.city.names
                local city = city_names and (city_names['zh-CN'] or city_names.en)
                local location = name or code or '未知'
                if city then location = location .. '-' .. city end
                result = { status = code and 'ok' or 'unknown', country_code = code,
                    country_name = name, location = location }
            end
        end
    end
    if ctx then ctx.waf_geo_address, ctx.waf_geo_result = address, result end
    return result
end

function _M.getIPLocation(address)
    return _M.getGeoIP(address).location
end

return _M
