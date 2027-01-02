-- Serialize read/modify/write and publish complete files only.
local _M = {}
local security = require 'security'
function _M.withLock(path, fn)
    local dict = ngx.shared.dict_locks
    local key = 'file:' .. path
    if not dict or not dict:add(key, true, 30) then return false, 'file busy' end
    local ok, a, b, c, d = pcall(fn)
    dict:delete(key)
    if not ok then ngx.log(ngx.ERR, 'file transaction failed: ', a);return false, tostring(a) end
    return a, b, c, d
end
function _M.withPublishLock(fn)
    return _M.withLock(CURRENT_PATH .. 'reload', fn)
end
function _M.write(path, content, maxSize)
    if type(content) ~= 'string' or #content > (maxSize or 1048576) then return false, 'invalid file size' end
    local suffix, err = security.randomHex(16)
    if not suffix then return false, err end
    local temp = path .. '.tmp.' .. suffix
    local f; f, err = io.open(temp, 'wb')
    if not f then return false, err end
    local ok; ok, err = f:write(content)
    local closed, close_err = f:close()
    if not ok or not closed then os.remove(temp);return false, err or close_err end
    if package.config:sub(1,1) == '\\' then
        local ffi = require 'ffi'
        ffi.cdef[[int MoveFileExA(const char *existing, const char *target, unsigned long flags);]]
        local kernel = ffi.load('kernel32')
        ok = kernel.MoveFileExA(temp, path, 9) ~= 0 -- replace existing + write through
        if not ok then err = 'MoveFileEx failed' end
    else
        ok, err = os.rename(temp, path)
    end
    if not ok then os.remove(temp) end
    return not not ok, err
end
return _M
