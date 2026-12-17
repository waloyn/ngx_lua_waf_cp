ngx.log(ngx.INFO, "Nginx Worker is shutting down. Performing cleanup tasks.")

-- 刷新当前 Worker 内残留的异步日志缓冲
local ok_log, logger_mod = pcall(require, "logger")
if ok_log and logger_mod and logger_mod.flushAll then
    pcall(logger_mod.flushAll)
end

-- 使用带 TTL 的原子锁确保短时间窗口内仅一个 Worker 生成退出快照。
-- 不主动删除锁：退出快照只读共享计数且不删除 hourly 键，避免后续 Worker 用空数据覆盖。
local lock_dict = ngx.shared.dict_locks
local LOCK_KEY = "nginx_exit_lock"
if lock_dict and not lock_dict:add(LOCK_KEY, true, 5) then
    return
end

local count_mod = require "count"
count_mod:new():onExitNginx()
