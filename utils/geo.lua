-- 国家/地区访问策略；代码采用 ISO 3166-1 alpha-2，不使用展示名称参与匹配。
local _M = {}
local codes = [[AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW]]
_M.codes = {}
local valid = {}
for code in codes:gmatch('%S+') do
    valid[code] = true
    _M.codes[#_M.codes + 1] = code
end

function _M.compile(config)
    local mode = config.geo_policy or 'off'
    if mode ~= 'off' and mode ~= 'deny' and mode ~= 'allow' then
        return nil, 'Invalid geo_policy'
    end
    local policy = { mode = mode, countries = {} }
    for _, key in ipairs({ 'geo_unknown_action', 'geo_private_action' }) do
        local value = config[key] or 'allow'
        if value ~= 'allow' and value ~= 'deny' then return nil, 'Invalid ' .. key end
        policy[key] = value
    end
    local raw = config.geo_countries or ''
    if #raw > 1024 then return nil, 'geo_countries exceeds 1024 bytes' end
    local n = 0
    if raw:match('%S') then
        for token in (raw .. ','):gmatch('(.-),') do
            local code = token:match('^%s*(.-)%s*$'):upper()
            if not valid[code] then return nil, 'Invalid country code in geo_countries' end
            if not policy.countries[code] then n = n + 1 end
            policy.countries[code] = true
        end
    end
    if mode ~= 'off' and n == 0 then return nil, 'geo_countries must not be empty when enabled' end
    return policy
end

-- 允许仅表示通过区域检查；查询故障始终拒绝，不归入可配置的“无记录”。
function _M.denied(policy, location)
    if not policy or policy.mode == 'off' then return false end
    if location.status == 'private' then
        return policy.geo_private_action == 'deny', 'private'
    elseif location.status == 'unknown' then
        return policy.geo_unknown_action == 'deny', 'unknown'
    elseif location.status ~= 'ok' then
        return true, location.status
    end
    local listed = policy.countries[location.country_code] == true
    if policy.mode == 'deny' then return listed, 'country_denied' end
    return not listed, 'country_not_allowed'
end

return _M
