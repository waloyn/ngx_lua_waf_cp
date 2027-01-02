local concat = table.concat
local timerat = ngx.timer.at

local _M = {}
local mt = { __index = _M }
local localFile = require "localFile"

-- 清理 host 中的文件名非法字符
-- Windows 非法: \ / : * ? " < > |；其中 `:` 在 NTFS 中会被识别为 ADS 分隔符，
-- 导致 "host:port.log" 被解析为「主文件 host + ADS 流 port.log」，主文件落盘为空，.log 后缀"丢失"。
-- 同时去除首尾空白、首尾的 `.`（Windows 不允许文件名以点或空格结尾；
-- 全是点的 host 如 "." / ".." / "..." 视为非法，回落 unknown）。
local function sanitizeHost(host)
    if not host or host == "" then
        return "unknown"
    end
    local s = ngx.re.gsub(host, [=[[\\/:*?"<>|\x00-\x1f]]=], "_", "jo")
    s = ngx.re.gsub(s, [=[^[.\s]+|[.\s]+$]=], "", "jo")
    if not s or #s > 128 or s == "" or s:match("^%.+$") then
        return "unknown"
    end
    return s
end

_M.sanitizeHost = sanitizeHost

-- 模块级实例缓存：相同 host 复用同一 logger，让内部 batching 生效
-- （require 缓存保证该表跨请求存活；多 worker 各自一份，无需共享）
local loggers_by_host = {}
local host_count = 0

-- 创建/复用日志对象
function _M:new(host)
    host = sanitizeHost(host)
    local max_hosts = math.max(1, math.min(256, tonumber(WAF_CONFIG.log_max_hosts) or 64))
    if not loggers_by_host[host] and host_count >= max_hosts then host = 'unknown' end
    local cached = loggers_by_host[host]
    if cached then
        return cached
    end
    local t = {
        flush_limit = 4096,                -- 4KB的刷新限制
        flush_timeout = 1,                 -- 1秒的刷新超时

        buffered_size = 0,                 -- 当前缓冲区大小
        batches = {},                      -- 按事件日期分桶，写入确认后才清空

        host = host,                       -- 主机名（已清理非法字符）
        timer = false,                     -- 定时器
    }

    setmetatable(t, mt)
    loggers_by_host[host] = t
    host_count = host_count + 1
    return t
end

function _M.dropped(n, reason)
    ngx.shared.nova_waf_count:incr('log_dropped', n, 0)
    ngx.log(ngx.ERR, 'WAF log records dropped: ', n, ' reason: ', reason or 'unknown')
    return false
end

local function flushBuffer(self, exiting)
    for day,batch in pairs(self.batches) do
        local ok, written = pcall(localFile.writeFile, day, self.host..'.log', concat(batch.lines))
        if not ok or not written then
            batch.failures = batch.failures + 1
            ngx.log(ngx.ERR, 'WAF log flush failed for ', self.host, ' attempt ', batch.failures)
            if exiting or batch.failures >= 3 then
                _M.dropped(#batch.lines, 'write failed')
            end
        end
        if (ok and written) or exiting or batch.failures >= 3 then
            self.buffered_size = self.buffered_size - batch.bytes
            self.batches[day] = nil
        end
    end
end

function _M.flushAll(exiting)
    for _,logger in pairs(loggers_by_host) do flushBuffer(logger, exiting) end
end

local function schedule(self)
    if self.timer or self.buffered_size == 0 then return end
    local ok, err = timerat(self.flush_timeout, function(premature)
        self.timer = false
        flushBuffer(self, premature)
        if not premature then schedule(self) end
    end)
    if not ok then
        ngx.log(ngx.ERR, 'WAF log retry timer unavailable: ', err)
        flushBuffer(self, true)
        return
    end
    self.timer = true
end

function _M:log(msg, day)
    msg = tostring(msg)
    day = day or ngx.today()
    local limit = math.max(1024, math.min(65536, tonumber(WAF_CONFIG.log_message_limit) or 8192))
    if #msg > limit then return _M.dropped(1,'oversized record') end
    if self.buffered_size + #msg > 131072 then return _M.dropped(1,'buffer full') end
    local batch = self.batches[day] or {lines={}, bytes=0, failures=0}
    self.batches[day] = batch
    batch.lines[#batch.lines+1] = msg
    batch.bytes = batch.bytes + #msg
    self.buffered_size = self.buffered_size + #msg
    if self.buffered_size >= self.flush_limit and batch.failures == 0 then flushBuffer(self) end
    schedule(self)
    return true
end

return _M
