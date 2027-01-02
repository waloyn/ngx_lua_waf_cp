local _M = {}
local cjson = require "cjson.safe"
local logger = require "logger"
local localFile = require "localFile"
local ipUtil = require "ip"

-- 攻击目标与类型映射字典（对齐安全分析报告）
local TARGET_MAPPING = {
    ["SQL注入攻击"] = "数据",
    ["SQL盲注攻击探测"] = "数据",
    ["NoSQL注入"] = "数据",
    ["XML外部实体注入"] = "数据",
    ["跨站脚本攻击(XSS)"] = "应用",
    ["SSRF漏洞攻击"] = "应用",
    ["SSTI模板注入"] = "应用",
    ["Spring框架漏洞攻击"] = "应用",
    ["特殊字符URL访问"] = "应用",
    ["远程代码执行漏洞攻击"] = "服务器",
    ["命令注入"] = "服务器",
    ["反序列化漏洞攻击"] = "服务器",
    ["DNS重绑定攻击"] = "服务器",
    ["文件包含漏洞攻击"] = "文件",
    ["敏感目录访问"] = "文件",
    ["敏感文件探测"] = "文件",
    ["可疑文件访问"] = "文件",
    ["恶意文件上传"] = "文件",
    ["Unknown扫描"] = "其他",
    ["CC攻击"] = "其他",
    ["异常行为访问"] = "其他",
    ["人机验证失败"] = "其他",
    ["其他攻击"] = "其他"
}

local empty_array_mt = cjson.empty_array_mt
local function ensure_array(t)
    if type(t) == "table" and #t == 0 and empty_array_mt then
        setmetatable(t, empty_array_mt)
    end
    return t
end

local history = require 'stat_history'

-- Read bounded tails, discard a partial first line, and limit decode work.
local function logLines(file, budget)
    local size = file:seek('end')
    if not size then return function() end, 0 end
    local start = math.max(0, size - math.min(262144, budget))
    file:seek('set', start)
    local data = file:read(math.min(262144, budget)) or ''
    if start > 0 then data = data:match('^[^\n]*\n(.*)$') or '' end
    local iter = (data .. '\n'):gmatch('([^\n]*)\n')
    return function()
        while true do
            local line = iter()
            if not line then return nil end
            if #line <= 65536 then return line end
        end
    end, #data
end

local function isRegion(item)
    return item.event_kind == 'region' or item.attack_type == 'Region Control'
end

local function isAudit(item)
    return item.audit_only == true or item.attack_type == 'Request Audited' or item.audit_kind == 'capacity'
        or item.attack_type == 'Request size limit' or item.attack_type == 'File scan limit'
end

-- 保存后需要立即生效的名单文件（IP 黑名单 / IP 白名单 / Host 白名单）
local HOT_RELOAD_FILES = { blackIp = true, whiteIp = true, whitehost = true }

-- 名单热更新仅替换已发布镜像中的名单，不发布其他草稿。
local function signalListsChanged()
    if not notify_lists_changed or not notify_lists_changed() then
        return false, '名单已写盘，未发布。请检查服务日志并重试保存。', 503
    end
    return true
end

-- 校验规则文件名（严格白名单：仅允许字母、数字、下划线并以 .lua 结尾，阻断 ../ 与 Windows 反斜杠 \ 穿越）
local function isValidRuleFile(ruleFile)
    if type(ruleFile) ~= "string" then
        return false
    end
    return ruleFile:match("^[a-zA-Z0-9_]+%.lua$") ~= nil
end

-- 在空环境沙箱中预校验规则 Lua 源码（防 RCE 注入与语法损坏）
local function validateRuleCode(code)
    local data, err = require('rule_loader').parse(code)
    return data ~= nil, err
end

-- 内部辅助：合并一条统计计数至 stats 结构（统一操作系统 unknown/Unknown 大小写并累加）
local function mergeStatKey(stats, ip_counts, attacker_ip_counts, vuln_ip_counts, cc_ip_counts, geo_counts, key, val)
    val = tonumber(val) or 0
    if val == 0 then return end

    local sub_key = key:match("^count_(.+)$") or key:match("^hourly_(.+)$")
    if not sub_key then return end

    local overflow = sub_key:match('^(.+)_overflow$')
    if overflow then
        stats.other[overflow] = (stats.other[overflow] or 0) + val
        return
    end
    if sub_key == "reqCount" then
        stats.total_requests = stats.total_requests + val
        return
    end

    if sub_key == 'json_limit_requests' or sub_key == "suspicious_requests" or sub_key == "rule_hits" or sub_key == 'geo_denied_requests' then
        stats[sub_key] = stats[sub_key] + val
        return
    end

    if sub_key == "reqDenyCount" then
        stats.blocked_requests = stats.blocked_requests + val
        return
    end

    if sub_key == "attack_vuln_total" then
        stats.vuln_requests = stats.vuln_requests + val
        return
    end

    if sub_key == "attack_cc_total" then
        stats.cc_requests = stats.cc_requests + val
        return
    end

    if sub_key == "attack_behavior_total" then
        stats.behavior_requests = (stats.behavior_requests or 0) + val
        return
    end

    -- 人机挑战统计（下发 / 通过 / 失败），并按挑战类型细分
    local chal_result, chal_kind = sub_key:match("^challenge_(%a+)_([%w]+)$")
    if chal_result then
        local type_key = chal_result .. ":" .. chal_kind
        stats.challenge_by_type[type_key] = (stats.challenge_by_type[type_key] or 0) + val
        return
    end
    local chal_match = sub_key:match("^challenge_(%a+)$")
    if chal_match then
        stats.challenge[chal_match] = (stats.challenge[chal_match] or 0) + val
        return
    end

    -- 统计操作系统分布（合并 unknown 与 Unknown，统一格式为 Unknown）
    local os_match = sub_key:match("^os_(.+)$")
    if os_match then
        if os_match:lower() == "unknown" then
            os_match = "Unknown"
        end
        stats.os_distribution[os_match] = (stats.os_distribution[os_match] or 0) + val
        return
    end

    -- 统计状态码分布
    local status_match = sub_key:match("^status_(%d+)$")
    if status_match then
        stats.status_distribution[status_match] = (stats.status_distribution[status_match] or 0) + val
        return
    end

    -- 统计域名访问分布
    local host_match = sub_key:match("^host_(.+)$")
    if host_match then
        stats.host_distribution[host_match] = (stats.host_distribution[host_match] or 0) + val
        return
    end

    -- 统计细化攻击分类名称
    local atkname_match = sub_key:match("^atkname_(.+)$") or sub_key:match("^attack_cat_(.+)$")
    if atkname_match then
        stats.attack_types_detail[atkname_match] = (stats.attack_types_detail[atkname_match] or 0) + val
        return
    end

    -- 统计攻击目标分类 (数据/应用/服务器/文件/其他)
    local target_match = sub_key:match("^target_(.+)$")
    if target_match then
        stats.attack_targets[target_match] = (stats.attack_targets[target_match] or 0) + val
        return
    end

    -- 统计攻击来源地理分布
    local geo_match = sub_key:match("^attack_geo_(.+)$")
    if geo_match then
        geo_counts[geo_match] = (geo_counts[geo_match] or 0) + val
        return
    end

    -- 统计每小时请求数
    local req_h = sub_key:match("^requests_hour_(%d+)$")
    if req_h then
        local h = tonumber(req_h)
        if h and h >= 0 and h <= 23 then
            stats.attack_trend.total[h + 1] = (stats.attack_trend.total[h + 1] or 0) + val
        end
        return
    end

    -- 统计每小时漏洞攻击数
    local vuln_h = sub_key:match("^vuln_hour_(%d+)$")
    if vuln_h then
        local h = tonumber(vuln_h)
        if h and h >= 0 and h <= 23 then
            stats.attack_trend.vuln[h + 1] = (stats.attack_trend.vuln[h + 1] or 0) + val
        end
        return
    end

    -- 统计每小时CC攻击数
    local cc_h = sub_key:match("^cc_hour_(%d+)$")
    if cc_h then
        local h = tonumber(cc_h)
        if h and h >= 0 and h <= 23 then
            stats.attack_trend.cc[h + 1] = (stats.attack_trend.cc[h + 1] or 0) + val
        end
        return
    end

    -- 攻击者IP统计
    local atkip = sub_key:match("^attacker_ip_(.+)$")
    if atkip then
        attacker_ip_counts[atkip] = (attacker_ip_counts[atkip] or 0) + val
        return
    end

    local vulnip = sub_key:match("^vuln_ip_(.+)$")
    if vulnip then
        vuln_ip_counts[vulnip] = (vuln_ip_counts[vulnip] or 0) + val
        return
    end

    local ccip = sub_key:match("^cc_ip_(.+)$")
    if ccip then
        cc_ip_counts[ccip] = (cc_ip_counts[ccip] or 0) + val
        return
    end

    -- 统计攻击类型分布 (旧格式兼容: attack_sqli, attack_xss, etc.)
    local attack_match = sub_key:match("^attack_(.+)$")
    if attack_match then
        stats.attack_types[attack_match] = (stats.attack_types[attack_match] or 0) + val
        return
    end

    -- 统计IP访问
    local ip_match = sub_key:match("^ip_(.+)$")
    if ip_match then
        ip_counts[ip_match] = (ip_counts[ip_match] or 0) + val
        return
    end
end

-- 内部辅助：整理并最终化仪表盘全部指标与类目
local function finalizeStats(stats, ip_counts, attacker_ip_counts, vuln_ip_counts, cc_ip_counts, geo_counts, log_res, period_label)
    -- 1. 访问 IP Top 20 排序
    for ip, count in pairs(ip_counts) do
        table.insert(stats.top_ips, { ip = ip, count = count })
    end
    table.sort(stats.top_ips, function(a, b) return a.count > b.count end)
    if #stats.top_ips > 20 then
        local top20 = {}
        for i = 1, 20 do
            top20[i] = stats.top_ips[i]
        end
        stats.top_ips = top20
    end
    ensure_array(stats.top_ips)

    -- 精确计数只取自计数器。拒绝、区域限制、挑战和抽样记录不能推导出检测量。
    local total_detected_attacks = stats.vuln_requests + stats.cc_requests

    if stats.total_requests > 0 then
        stats.block_rate = string.format("%.2f%%", (stats.blocked_requests / stats.total_requests) * 100)
    else
        stats.block_rate = "0%"
    end

    -- 5. 统计攻击者去重 IP 数量及类型数
    local all_ip_cnt, v_ip_cnt, c_ip_cnt = 0, 0, 0
    for _ in pairs(attacker_ip_counts) do all_ip_cnt = all_ip_cnt + 1 end
    for _ in pairs(vuln_ip_counts) do v_ip_cnt = v_ip_cnt + 1 end
    for _ in pairs(cc_ip_counts) do c_ip_cnt = c_ip_cnt + 1 end
    if all_ip_cnt == 0 then
        for ip, cnt in pairs(vuln_ip_counts) do
            attacker_ip_counts[ip] = (attacker_ip_counts[ip] or 0) + cnt
        end
        for ip, cnt in pairs(cc_ip_counts) do
            attacker_ip_counts[ip] = (attacker_ip_counts[ip] or 0) + cnt
        end
        all_ip_cnt = 0
        for _ in pairs(attacker_ip_counts) do all_ip_cnt = all_ip_cnt + 1 end
    end
    stats.attack_ips_count = all_ip_cnt
    stats.attacker_ips_count = all_ip_cnt
    stats.vuln_ips_count = v_ip_cnt
    stats.cc_ips_count = c_ip_cnt

    local at_cnt = 0
    for _ in pairs(stats.attack_types_detail) do at_cnt = at_cnt + 1 end
    stats.attack_types_count = at_cnt

    -- 6. 域名数量统计
    local domain_cnt = 0
    for _ in pairs(stats.host_distribution) do domain_cnt = domain_cnt + 1 end
    stats.domain_count = domain_cnt
    local black_set = BLACK_IP_SET or {}

    -- 8. 恶意 IP 列表生成
    local function buildIpRank(map, total_cnt, default_type)
        local list = {}
        for ip, count in pairs(map) do
            local pct = total_cnt > 0 and string.format("%.3f%%", (count / total_cnt) * 100) or "0%"
            local loc = log_res.locations[ip] or '-'
            local ip_t = default_type
            if not ip_t then
                if vuln_ip_counts[ip] and cc_ip_counts[ip] then
                    ip_t = "混合攻击"
                elseif cc_ip_counts[ip] then
                    ip_t = "CC攻击"
                else
                    ip_t = "漏洞攻击"
                end
            end
            table.insert(list, {
                ip = ip,
                count = count,
                location = loc,
                percent = pct,
                type = ip_t,
                is_blocked = (black_set[ip] == true)
            })
        end
        table.sort(list, function(a, b) return a.count > b.count end)
        if #list > 100 then stats.coverage.rank_truncated = true end
        for i = #list, 101, -1 do list[i] = nil end
        for idx, item in ipairs(list) do
            item.rank = idx
        end
        return ensure_array(list)
    end

    stats.malicious_ips = {
        all = buildIpRank(attacker_ip_counts, total_detected_attacks, nil),
        vuln = buildIpRank(vuln_ip_counts, stats.vuln_requests, "漏洞攻击"),
        cc = buildIpRank(cc_ip_counts, stats.cc_requests, "CC攻击")
    }

    -- 9. 攻击类型排行榜
    stats.attack_types_list = {}
    for name, val in pairs(stats.attack_types_detail) do
        local pct = total_detected_attacks > 0 and string.format("%.2f%%", (val / total_detected_attacks) * 100) or "0%"
        table.insert(stats.attack_types_list, {
            name = name,
            value = val,
            percent = pct,
            target = TARGET_MAPPING[name] or "其他"
        })
    end
    table.sort(stats.attack_types_list, function(a, b) return a.value > b.value end)
    ensure_array(stats.attack_types_list)

    -- 10. 攻击源地理分布列表
    stats.attack_geo = {}
    for name, val in pairs(geo_counts) do
        local pct = total_detected_attacks > 0 and string.format("%.2f%%", (val / total_detected_attacks) * 100) or "0%"
        table.insert(stats.attack_geo, {
            name = name,
            value = val,
            percent = pct
        })
    end
    table.sort(stats.attack_geo, function(a, b) return a.value > b.value end)
    ensure_array(stats.attack_geo)

    -- 11. 雷达图数据与指标组装
    local max_target_val = 10
    for _, v in pairs(stats.attack_targets) do
        if v > max_target_val then max_target_val = v end
    end
    stats.attack_targets_radar = {
        labels = ensure_array({ "数据", "其他", "应用", "服务器", "文件" }),
        values = ensure_array({
            stats.attack_targets["数据"] or 0,
            stats.attack_targets["其他"] or 0,
            stats.attack_targets["应用"] or 0,
            stats.attack_targets["服务器"] or 0,
            stats.attack_targets["文件"] or 0
        }),
        max = max_target_val
    }

    -- 12. 提取峰值时段与最高频攻击源
    local top_vuln_ip, top_vuln_count, top_vuln_loc, top_vuln_pct = "-", 0, "-", "0%"
    if #stats.malicious_ips.vuln > 0 then
        local topItem = stats.malicious_ips.vuln[1]
        top_vuln_ip = topItem.ip
        top_vuln_count = topItem.count
        top_vuln_loc = topItem.location
        top_vuln_pct = topItem.percent
    end

    local peak_v_h, peak_v_cnt = 0, 0
    for h = 0, 23 do
        local v = stats.attack_trend.vuln[h + 1] or 0
        if v > peak_v_cnt then
            peak_v_cnt = v
            peak_v_h = h
        end
    end

    local peak_c_h, peak_c_cnt = 0, 0
    for h = 0, 23 do
        local c = stats.attack_trend.cc[h + 1] or 0
        if c > peak_c_cnt then
            peak_c_cnt = c
            peak_c_h = h
        end
    end

    -- 13. 高危攻击明细记录
    if log_res and log_res.records then
        table.sort(log_res.records, function(a, b) return (a.time or "") > (b.time or "") end)
        for i = 1, math.min(#log_res.records, 100) do
            local r = log_res.records[i]
            r.id = i
            r.is_blocked = (black_set[r.ip] == true)
            table.insert(stats.recent_attacks, r)
        end
    end
    ensure_array(stats.recent_attacks)

    ensure_array(stats.attack_trend.hours)
    ensure_array(stats.attack_trend.vuln)
    ensure_array(stats.attack_trend.cc)
    ensure_array(stats.attack_trend.total)

    -- 顶层挑战指标（前端直接读取，便于非仪表盘场景复用）
    stats.challenge_issued = stats.challenge.issued or 0
    stats.challenge_passed = stats.challenge.passed or 0
    stats.challenge_failed = stats.challenge.failed or 0

    -- 14. 态势简报 (时间序列)
    stats.security_summary = {
        domain_count = stats.domain_count,
        time_period = period_label,
        total_attacks = total_detected_attacks,
        last_attack_time = (log_res and log_res.last_attack and log_res.last_attack.time) or "-",
        duration = "实时持续监控中",
        vuln_ip_count = stats.vuln_ips_count,
        vuln_attack_count = stats.vuln_requests,
        first_vuln_time = (log_res and log_res.first_vuln and log_res.first_vuln.time) or "-",
        first_vuln_ip = (log_res and log_res.first_vuln and log_res.first_vuln.ip) or "-",
        first_vuln_location = (log_res and log_res.first_vuln and log_res.first_vuln.location) or "-",
        first_vuln_type = (log_res and log_res.first_vuln and log_res.first_vuln.type) or "-",
        top_vuln_ip = top_vuln_ip,
        top_vuln_location = top_vuln_loc,
        top_vuln_count = top_vuln_count,
        top_vuln_percent = top_vuln_pct,
        peak_vuln_hour = peak_v_cnt > 0 and string.format("%02d点", peak_v_h) or "-",
        peak_vuln_count = peak_v_cnt,
        cc_ip_count = stats.cc_ips_count,
        cc_attack_count = stats.cc_requests,
        peak_cc_hour = peak_c_cnt > 0 and string.format("%02d点", peak_c_h) or "-",
        peak_cc_count = peak_c_cnt,
        challenge_issued = stats.challenge.issued or 0,
        challenge_passed = stats.challenge.passed or 0,
        challenge_failed = stats.challenge.failed or 0,
        challenge_by_type = stats.challenge_by_type,
    }

    return stats
end

-- 仅返回区域能力状态与公开国家代码，不暴露配置原文或本地路径。
function _M.getGeoStatus()
    local ready, err = ipUtil.geoReady(true)
    local policy = WAF_CONFIG._geo_policy
    return { ready = ready, error = err, country_codes = require('geo').codes,
        database = ipUtil.geoMetadata(), publication = require('publication').status(),
        active_policy = policy and policy.mode or 'off', version = policy and policy.version or 0 }
end

-- 获取统计数据（默认：今日；支持快捷筛选项：hour / day / week / month / process）
function _M.getStats(period)
    if type(period) ~= 'string' then period = nil end
    local p = (period or "day"):lower()
    if p == "" or p == "today" then
        p = "day"
    elseif p == "all" or p == "total" or p == "process" then
        p = "process"
    elseif p == "7d" then
        p = "week"
    elseif p == "30d" then
        p = "month"
    end

    local now_ts = ngx.time()
    local labels = { hour='当前小时', day='今日', week='7 天', month='30 天', process='启动至今' }
    if not labels[p] then p = 'day' end

    local stats = {
        total_requests = 0,
        json_limit_requests = 0,
        other = {},
        suspicious_requests = 0,
        rule_hits = 0,
        blocked_requests = 0,
        geo_denied_requests = 0,
        vuln_requests = 0,
        cc_requests = 0,
        behavior_requests = 0,
        blocked_ips = (BLACK_IPS and #BLACK_IPS) or 0,
        attacker_ips_count = 0,
        vuln_ips_count = 0,
        cc_ips_count = 0,
        attack_types_count = 0,
        domain_count = 0,
        block_rate = "0%",
        os_distribution = {},
        status_distribution = {},
        host_distribution = {},
        attack_types = {},          -- key -> count
        attack_types_detail = {},   -- name -> count
        attack_types_list = ensure_array({}),     -- array of { name, value, percent, target }
        attack_targets = {
            ["数据"] = 0,
            ["应用"] = 0,
            ["服务器"] = 0,
            ["文件"] = 0,
            ["其他"] = 0
        },
        attack_trend = {
            hours = ensure_array({}),
            vuln = ensure_array({}),
            cc = ensure_array({}),
            total = ensure_array({})
        },
        attack_geo = ensure_array({}),            -- array of { name, value, percent }
        top_ips = ensure_array({}),               -- access IP top 20
        malicious_ips = {
            all = ensure_array({}),
            vuln = ensure_array({}),
            cc = ensure_array({})
        },
        security_summary = {},
        recent_attacks = ensure_array({}),
        challenge = { issued = 0, passed = 0, failed = 0 },
        challenge_by_type = {},
        period = p,
        runtime_mode = WAF_CONFIG and WAF_CONFIG.mode,
        report_time = os.date("%Y-%m-%d %H:%M:%S", now_ts)
    }

    for i = 0, 23 do
        table.insert(stats.attack_trend.hours, string.format("%02d:00", i))
        stats.attack_trend.vuln[i + 1] = 0
        stats.attack_trend.cc[i + 1] = 0
        stats.attack_trend.total[i + 1] = 0
    end

    local ip_counts = {}
    local attacker_ip_counts = {}
    local vuln_ip_counts = {}
    local cc_ip_counts = {}
    local geo_counts = {}

    local totals, sample, coverage = history.read(p, now_ts)
    stats.coverage = coverage
    stats.log_dropped_since_start = ngx.shared.nova_waf_count:get('log_dropped') or 0
    for key, value in pairs(totals) do
        mergeStatKey(stats, ip_counts, attacker_ip_counts, vuln_ip_counts, cc_ip_counts, geo_counts, key, value)
    end
    return finalizeStats(stats, ip_counts, attacker_ip_counts, vuln_ip_counts, cc_ip_counts, geo_counts, sample, labels[p])
end

-- 获取攻击类型分布（使用已定义的 nova_waf_count 共享内存字典）
function _M.getAttackDistribution()
    local countCache = require("cache"):new("nova_waf_count")
    local distribution = {
        sqli  = tonumber(countCache:cacheGet("count_attack_sqli")) or 0,
        xss   = tonumber(countCache:cacheGet("count_attack_xss")) or 0,
        cc    = tonumber(countCache:cacheGet("count_attack_cc")) or 0,
        cmd   = tonumber(countCache:cacheGet("count_attack_cmd")) or 0,
        other = tonumber(countCache:cacheGet("count_attack_other")) or 0
    }
    return distribution
end

-- 获取请求趋势数据（使用已定义的 nova_waf_count 共享内存字典）
function _M.getRequestTrend()
    local countCache = require("cache"):new("nova_waf_count")
    local trend = {}
    for i = 0, 23 do
        local key = string.format("count_requests_hour_%d", i)
        trend[i + 1] = tonumber(countCache:cacheGet(key)) or 0
    end
    return trend
end

-- 获取IP黑名单
function _M.getBlackList()
    local blacklist = {}
    local file = io.open(CURRENT_PATH .. "conf.d/blackIp", "r")
    if file then
        for line in file:lines() do
            line = ipUtil.trim(line:match('^[^#]*') or '')
            if line ~= "" then
                table.insert(blacklist, line)
            end
        end
        file:close()
    end
    return blacklist
end

-- 重载WAF配置
function _M.reloadConfig()
    if not reload_waf_transaction or not notify_config_changed then return false, '配置加载器不可用' end
    local store = require 'file_store'
    return store.withPublishLock(function()
        if not ensure_config_fresh() then return false, '当前进程尚未应用上次发布，请重试' end
        local snapshot = snapshot_waf_state()
        local ok, err = reload_waf_transaction()
        if not ok then
            ngx.log(ngx.ERR, 'WAF configuration reload failed: ', err)
            return false, '配置重载失败，保留原版本。请检查配置、规则清单及 GeoIP 状态。'
        end
        local called, notified, notify_err = pcall(notify_config_changed)
        if not called or not notified then
            restore_waf_state(snapshot)
            ngx.log(ngx.ERR, 'WAF publication failed: ', tostring(called and notify_err or notified))
            return false, '版本发布失败，保留原版本。请检查共享字典容量及服务日志。'
        end
        return true, '配置/规则/名单已验证并广播到各 worker；waf.lua、utils/*.lua、init.lua、header.lua、exit.lua 等 Lua 代码变更仍需 nginx -s reload'
    end)
end

local function updateList(name, ip, remove)
    if type(ip) == 'string' then ip = ipUtil.trim(ip) end
    if type(ip) ~= 'string' or not (ipUtil.isValidIP(ip) or ipUtil.parseCidrRange(ip)) then return false end
    local store, path = require('file_store'), CURRENT_PATH .. 'conf.d/' .. name
    return store.withPublishLock(function()
        local f = io.open(path, 'r')
        if not f then return false end
        local lines, found = {}, 0
        for line in f:lines() do
            local value = ipUtil.trim(line:match('^[^#]*') or '')
            if value == ip then found = found + 1 end
            if not remove or value ~= ip then lines[#lines+1] = line end
        end
        f:close()
        local changed = remove and found or (found == 0 and 1 or 0)
        if not remove and changed > 0 then lines[#lines+1] = ip end
        if changed > 0 and not store.write(path, table.concat(lines, '\n') .. '\n') then return false end
        local ok, message, status = signalListsChanged()
        return ok, message, status, changed
    end)
end

function _M.addToBlackList(ip) return updateList('blackIp', ip, false) end
function _M.removeFromBlackList(ip) return updateList('blackIp', ip, true) end

-- 获取IP白名单
function _M.getWhiteList()
    local whitelist = {}
    local file = io.open(CURRENT_PATH .. "conf.d/whiteIp", "r")
    if file then
        for line in file:lines() do
            line = ipUtil.trim(line:match('^[^#]*') or '')
            if line ~= "" then
                table.insert(whitelist, line)
            end
        end
        file:close()
    end
    return whitelist
end

function _M.addToWhiteList(ip) return updateList('whiteIp', ip, false) end
function _M.removeFromWhiteList(ip) return updateList('whiteIp', ip, true) end

-- 获取规则配置
function _M.getRules()
    local rules = {}
    -- 磁盘开关与当前 worker 的值可能不同；仅返回每条规则对应的布尔值。
    local _, _, saved = validate_config_content(_M.readFile('waf.conf'))
    local rulesPath = CURRENT_PATH .. "rules/"
    local files = localFile.getFiles(rulesPath)

    for _, file in ipairs(files) do
        if isValidRuleFile(file) then
            local ruleName = file:match("^([a-zA-Z0-9_]+)%.lua$")
            if ruleName then
                -- 安全地加载规则模块
                local ruleModule = require('rule_loader').read(rulesPath .. file)
                if ruleModule then
                    local configKey = "exp_" .. ruleName
                    local enabled = WAF_CONFIG and WAF_CONFIG[configKey] ~= "off"

                    rules[ruleName] = {
                        file = file,
                        name = ruleModule.name or ruleName,
                        desc = ruleModule.desc or "",
                        level = ruleModule.level or "medium",
                        position = ruleModule.position or "uri,body",
                        enabled = enabled,
                        saved_enabled = saved and saved[configKey] ~= 'off'
                    }
                else
                    ngx.log(ngx.WARN, "Failed to load rule module: ", ruleName)
                end
            end
        end
    end

    return rules
end

-- 获取单个规则文件内容
function _M.getRuleContent(ruleFile)
    if not isValidRuleFile(ruleFile) then
        ngx.log(ngx.WARN, "Rejected invalid rule file name: ", tostring(ruleFile))
        return nil
    end
    local file = io.open(CURRENT_PATH .. "rules/" .. ruleFile, "r")
    if file then
        local content = file:read("*a")
        file:close()
        return content
    end
    return nil
end

-- ETags are optimistic concurrency tokens, not credentials. Normalize Windows line endings.
function _M.revision(content)
    return content and ngx.md5((content:gsub('\r\n','\n')))
end
local function saveDraft(path, content, revision, current, publish)
    if type(revision) ~= 'string' then return false, '请先读取最新文件版本', 428 end
    if not current or revision ~= _M.revision(current) then
        return false, '文件已被其他编辑者修改，未覆盖磁盘内容。', 409
    end
    if not require('file_store').write(path,content) then return false end
    if publish then return signalListsChanged() end
    return true
end

-- 更新规则配置（含文件名白名单校验与空环境沙箱语法/结构预检）
function _M.updateRule(ruleFile, ruleContent, revision)
    if not isValidRuleFile(ruleFile) then
        ngx.log(ngx.WARN, "Rejected invalid rule file name on update: ", tostring(ruleFile))
        return false
    end
    local valid, err = validateRuleCode(ruleContent)
    if not valid then
        ngx.log(ngx.ERR, "Rejected unsafe or invalid rule content for ", ruleFile, ": ", err)
        return false
    end
    local store = require 'file_store'
    local path = CURRENT_PATH .. 'rules/' .. ruleFile
    return store.withPublishLock(function()
        return saveDraft(path,ruleContent,revision,_M.getRuleContent(ruleFile))
    end)
end

-- 读取配置文件
function _M.readFile(fileName)
    -- 只允许读取conf.d目录下的特定文件
    local allowedFiles = {
        blackIp = true,
        whiteIp = true,
        whitehost = true,
        ["waf.conf"] = true
    }

    if not allowedFiles[fileName] then
        return nil
    end

    local file = io.open(CURRENT_PATH .. "conf.d/" .. fileName, "r")
    if file then
        local content = file:read("*a")
        file:close()
        return content
    end
    return nil
end

-- 更新规则状态
function _M.switchRule(ruleFile, enabled)
    if not isValidRuleFile(ruleFile) or type(enabled) ~= 'boolean' then return false end
    local key = 'exp_' .. ruleFile:match('^([%w_]+)%.lua$')
    local store, path = require('file_store'), CURRENT_PATH .. 'conf.d/waf.conf'
    return store.withPublishLock(function()
        local f = io.open(path, 'r')
        if not f then return false end
        local lines, found = {}, false
        for line in f:lines() do
            if line:match('^%s*([%w_]+)%s*=') == key then
                line = key .. ' = "' .. (enabled and 'on' or 'off') .. '"'
                found = true
            end
            lines[#lines+1] = line
        end
        f:close()
        if not found then lines[#lines+1] = key .. ' = "' .. (enabled and 'on' or 'off') .. '"' end
        -- No worker-local half-apply: administrator calls reload-config after saving.
        return store.write(path, table.concat(lines, '\n') .. '\n')
    end)
end

-- 保存配置文件
function _M.saveFile(fileName, content, revision)
    -- 只允许保存conf.d目录下的特定文件
    local allowedFiles = {
        blackIp = true,
        whiteIp = true,
        whitehost = true,
        ["waf.conf"] = true
    }

    if not allowedFiles[fileName] then return false, '不允许保存此文件', 403 end
    if type(content) ~= 'string' then return false, '文件内容必须为文本', 400 end
    if fileName == 'waf.conf' and validate_config_content then
        local valid, err = validate_config_content(content)
        if not valid then
            local messages = {
                ['Invalid geo_policy'] = 'geo_policy 必须为 off、deny 或 allow',
                ['Invalid geo_unknown_action'] = 'geo_unknown_action 必须为 allow 或 deny',
                ['Invalid geo_private_action'] = 'geo_private_action 必须为 allow 或 deny',
                ['Invalid country code in geo_countries'] = 'geo_countries 包含无效的国家/地区代码',
                ['geo_countries exceeds 1024 bytes'] = 'geo_countries 不能超过 1024 字节',
                ['geo_countries must not be empty when enabled'] = '启用区域策略时 geo_countries 不能为空',
            }
            -- 解析错误可能包含配置原文，不能直接回显或写入日志。
            return false, messages[err] or '配置校验失败，请检查配置语法和字段取值', 400
        end
    end

    local store, path = require('file_store'), CURRENT_PATH .. 'conf.d/' .. fileName
    return store.withPublishLock(function()
        return saveDraft(path,content,revision,_M.readFile(fileName),HOT_RELOAD_FILES[fileName])
    end)
end

local auditLabels = { capacity = '检查容量限制', suspicious = '可疑访问', business = '业务写入' }
local function matchesLogKind(item, kind)
    if not kind or kind == 'all' then return true end
    if isRegion(item) then return kind == 'region' end
    if isAudit(item) then
        return kind == 'audit' or (auditLabels[kind] and item.audit_kind == kind)
    end
    local behavior = item.attack_type == 'Behavior Detection' or item.attack_type == 'Behavior Challenge'
    return kind == (behavior and 'behavior' or 'attack')
end

-- 在截取最新 limit 条之前过滤；扫描预算仍按所有日志计算。
function _M.getLogs(host, date, limit, kind)
    if type(host) ~= "string" then host = nil end
    if type(date) ~= "string" or not date:match("^%d%d%d%d%-%d%d%-%d%d$") then
        ngx.log(ngx.WARN, "Invalid log query date: ", tostring(date))
        return {}
    end
    limit = tonumber(limit) or 100
    if limit < 1 then limit = 1 elseif limit > 1000 then limit = 1000 end

    local ipUtil = require("ip")
    local countMod = require("count")
    local baseLogsPath = (WAF_CONFIG and WAF_CONFIG["log_path"]) or (CURRENT_PATH .. "../logs/waf")
    local files_to_read = {}

    if not host or host == "" or host == "all" then
        local dayDir = baseLogsPath .. "/" .. date
        local files = localFile.getFiles(dayDir)
        if files and #files > 0 then
            for _, fn in ipairs(files) do
                if fn:match("%.log$") then
                    table.insert(files_to_read, dayDir .. "/" .. fn)
                end
            end
        end
    else
        local safeHost = logger.sanitizeHost(host)
        table.insert(files_to_read, baseLogsPath .. "/" .. date .. "/" .. safeHost .. ".log")
    end

    local all_records = {}
    local budget, opened, scanned = 4194304, 0, 0
    for _, logFilePath in ipairs(files_to_read) do
        if budget <= 0 or opened >= 64 then break end
        local file = io.open(logFilePath, "r")
        if file then
            opened = opened + 1
            local lines, bytes = logLines(file, budget)
            budget = budget - bytes
            for line in lines do
                if scanned >= 10000 then budget = 0;break end
                if line ~= "" then
                    scanned = scanned + 1
                    local ok, logData = pcall(cjson.decode, line)
                    if ok and type(logData) == 'table' and matchesLogKind(logData, kind) then
                        if not logData.host and not (type(logData.headers) == 'table' and logData.headers.host) then
                            logData.host = logFilePath:match('([^/]+)%.log$')
                        end
                        if logData.ip and not logData.ip_location then
                            logData.ip_location = ipUtil.getIPLocation(logData.ip)
                        end
                        if isRegion(logData) then
                            logData.category_name = '区域访问控制'
                            logData.is_attack = false
                        elseif isAudit(logData) then
                            logData.category_name = auditLabels[logData.audit_kind] or '审计留档'
                            logData.is_attack = false
                        elseif countMod and countMod.classifyAttack and logData.attack_type then
                            local cat_name = countMod.classifyAttack(logData.attack_type, logData.request_uri)
                            logData.category_name = cat_name
                        end
                        table.insert(all_records, logData)
                    end
                end
            end
            file:close()
        end
    end

    table.sort(all_records, function(a, b) return (a.request_time or "") > (b.request_time or "") end)

    local content = {}
    local count = math.min(#all_records, limit)
    for i = 1, count do
        table.insert(content, cjson.encode(all_records[i]))
    end
    return ensure_array(content)
end

return _M
