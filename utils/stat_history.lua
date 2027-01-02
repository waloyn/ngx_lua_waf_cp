-- Only init reads archives. The dashboard combines daily rollups, open buckets and
-- a bounded, process-local-generation event sample, never a log directory scan.
local json = require 'cjson.safe'
local M = {}
local retention = 32 * 86400
local sample_size = 100
local function store() return ngx.shared.nova_waf_history or ngx.shared.nova_waf_count end
local function put(dict, key, value, ttl)
    local ok, err = (dict.safe_set or dict.set)(dict, key, value, ttl)
    if not ok then ngx.log(ngx.ERR, 'cannot cache WAF statistics: ', key, ': ', err) end
    return ok
end

function M.bucket(ts) return os.date('%Y-%m-%d:%H', ts or ngx.time()) end
local function date(ts, ago)
    local t = os.date('*t', ts)
    t.day, t.hour, t.min, t.sec, t.isdst = t.day - ago, 12, 0, 0, nil
    local timestamp = os.time(t)
    -- Windows cannot represent dates before 1970; os.date(nil) would silently use today.
    return timestamp and os.date('%Y-%m-%d', timestamp) or '0000-00-00'
end
local function empty() return { totals={}, closed={}, sizes={} } end
local function summary(day)
    local text = store():get('day:' .. day)
    return text and json.decode(text) or empty()
end

-- Keep core metrics exact. Bound high-cardinality rankings independently of
-- request counters; excess entries are reported separately, never as real IPs.
local dimensions = {'ip_', 'host_', 'attacker_ip_', 'vuln_ip_', 'cc_ip_'}
local function merge(target, values, cap)
    local totals = target.totals
    for key, value in pairs(values) do
        if type(key) == 'string' and key:sub(1,6) == 'count_' and tonumber(value)
            and not (cap and (key:find('^count_referer_') or key:find('^count_attack_host_'))) then
            if cap and not totals[key] then
                for _, name in ipairs(dimensions) do
                    local prefix = 'count_' .. name
                    if key:sub(1,#prefix) == prefix and key ~= prefix .. 'overflow' then
                        local size = target.sizes[name] or 0
                        if size >= cap then key = prefix .. 'overflow'
                        else target.sizes[name] = size + 1 end
                        break
                    end
                end
            end
            totals[key] = (totals[key] or 0) + tonumber(value)
        end
    end
end

local function normalize(values)
    for _, kind in ipairs({'issued','passed','failed'}) do
        local total = 'count_challenge_' .. kind
        if not values[total] then
            local n = 0
            for k,v in pairs(values) do
                if type(k)=='string' and k:find('^' .. total .. '_') then n = n + (tonumber(v) or 0) end
            end
            if n > 0 then values[total] = n end
        end
    end
    values.count_attack_behavior_total = values.count_attack_behavior_total or values.count_attack_behavior
    return values
end

local function readHour(dir, hour)
    local f, _, code = io.open(dir .. string.format('%02d.json',hour), 'rb')
    if not f and code == 2 and hour < 10 then f, _, code = io.open(dir .. hour .. '.json', 'rb') end
    if not f then return nil, code ~= 2 end
    local size = f:seek('end')
    local data = size and size > 0 and size <= 16777216 and f:seek('set') and f:read(size)
    f:close()
    if not data or #data ~= size then return nil,true end
    local ok, obj = pcall(json.decode, data)
    if ok and type(obj)=='table' then return normalize(obj) end
    -- Legacy files may contain multiple newline-delimited JSON objects.
    local batch = empty()
    for line in data:gmatch('[^\r\n]+') do
        ok, obj = pcall(json.decode, line)
        if not ok or type(obj)~='table' then return nil,true end
        merge(batch, normalize(obj))
    end
    return batch.totals
end

function M.init()
    local d = store()
    if d:get('history:started') then return end -- graceful reload inherits shared memory
    local now = ngx.time()
    local current = M.bucket(now)
    local base = (WAF_CONFIG.log_path or CURRENT_PATH .. '../logs/waf') .. '/count/'
    for ago=0,29 do
        local day = date(now,ago)
        local row = empty()
        for h=0,23 do
            local id = day .. string.format(':%02d',h)
            if id > current then break end
            local values, failed = readHour(base .. day .. '/',h)
            if failed then
                row.incomplete = true
                ngx.log(ngx.ERR, 'invalid or unreadable WAF archive: ', id)
                if id == current then assert(put(d, 'invalid:'..id, true, retention)) end
            elseif values then
                if id == current then
                    -- Previous process in this hour. Merge this baseline once, not on every snapshot.
                    assert(put(d, 'base:'..id, assert(json.encode(values)), retention))
                    ngx.shared.nova_waf_count:add('pending:'..id, true)
                else
                    merge(row, values, 512)
                    row.closed[id] = true
                end
            end
        end
        if next(row.closed) or row.incomplete then
            assert(put(d, 'day:'..day, assert(json.encode(row)), retention))
        end
    end
    ngx.shared.nova_waf_count:add('active_hour', current)
    ngx.shared.nova_waf_count:add('archived_before', current)
    assert(put(d, 'history:started', now))
end

local function baseline(id)
    local text = store():get('base:'..id)
    return text and json.decode(text) or {}
end

-- A closed marker and its daily aggregate share ONE atomic dict value. Readers
-- that race cleanup see either the live bucket or its rollup, never both.
function M.archive(id, values, final)
    local d, day = store(), id:sub(1,10)
    local row = summary(day)
    if row.closed[id] then return true end
    if d:get('invalid:'..id) then return false end
    local combined = empty()
    merge(combined, baseline(id))
    merge(combined, normalize(values))
    local data = combined.totals
    data.instance = d:get('history:started')
    data.snapshot = not final
    local text = json.encode(data)
    if not text or not require('localFile').writeFile('count/'..day, id:sub(-2)..'.json', text, 'wb') then
        return false
    end
    if not final then return true end
    merge(row, data, 512)
    row.closed[id] = true
    return put(d, 'day:'..day, assert(json.encode(row)), retention)
end

function M.remember(event)
    local d = store()
    local seq = d:incr('sample:sequence',1,0)
    if not seq then return end
    event.seq, event.time = seq, ngx.localtime()
    local text = json.encode(event)
    if text then put(d, 'sample:' .. (seq % sample_size), text) end
end

local function sampleSince(start)
    local d = store()
    local last = d:get('sample:sequence') or 0
    local out = {records={}, locations={}, truncated=last > sample_size}
    for seq=last,math.max(1,last-sample_size+1),-1 do
        local text = d:get('sample:'..(seq % sample_size))
        local item = text and json.decode(text)
        if not item or item.seq ~= seq then out.truncated = true
        elseif item.time >= start then
            out.records[#out.records+1] = item
            out.last_attack = out.last_attack or item
            if not item.cc then out.first_vuln = item end
            if item.ip then out.locations[item.ip] = item.location end
        end
    end
    return out
end

function M.read(period, now)
    local dict, d = ngx.shared.nova_waf_count, store()
    local current = M.bucket(now)
    local started = d:get('history:started') or now
    local days = period == 'month' and 30 or period == 'week' and 7 or 1
    local first = date(now,days-1)
    local start = first .. ' 00:00:00'
    if period == 'hour' then start = first .. ' ' .. current:sub(-2) .. ':00:00' end
    local boot = os.date('%Y-%m-%d %H:%M:%S', started)
    if period == 'process' then start = boot end
    local rows, result = {}, empty()
    local coverage = {started_at=boot, from=start, sampled=true, incomplete=false,
        sample_from=start > boot and start or boot, sample_limit=sample_size}
    for _,key in ipairs(dict:get_keys(0)) do
        if period == 'process' then
            if key:sub(1,6)=='count_' then result.totals[key] = dict:get(key) end
        else
            local id, metric = key:match('^hourly_(%d%d%d%d%-%d%d%-%d%d:%d%d):(.+)$')
            id = id or key:match('^pending:(.+)$')
            if id and id >= first and id <= current and (period ~= 'hour' or id == current) then
                rows[id] = rows[id] or {}
                if metric then rows[id]['count_'..metric] = dict:get(key) end
            end
        end
    end
    if period ~= 'process' then
        for ago=0,days-1 do
            local day = date(now,ago)
            local row = summary(day)
            if row.incomplete then coverage.incomplete = true end
            if period ~= 'hour' then merge(result, row.totals, 2048) end
            for id, values in pairs(rows) do
                if id:sub(1,10)==day and not row.closed[id] then
                    merge(result, baseline(id), 2048)
                    merge(result, normalize(values), 2048)
                end
            end
        end
    end
    local sample = sampleSince(start)
    coverage.truncated = sample.truncated or start < boot
    coverage.sample_count = #sample.records
    return normalize(result.totals), sample, coverage
end
return M
