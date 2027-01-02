ngx.log(ngx.INFO, "Nginx Worker is shutting down. Performing cleanup tasks.")

-- 刷新当前 Worker 内残留的异步日志缓冲
local ok_log, logger_mod = pcall(require, "logger")
if ok_log and logger_mod and logger_mod.flushAll then
    logger_mod.flushAll(true)
end

-- 与小时滚动共用同一把锁；后退出的进程可再次快照最新计数。
require('count'):new():onExitNginx()
