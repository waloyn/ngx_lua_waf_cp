-- Cryptographic helpers. Never fall back to math.random for credentials/tokens.
local _M = {}
local bit = require "bit"

function _M.hex(bytes)
    return (bytes:gsub('.', function(c) return string.format('%02x', c:byte()) end))
end

function _M.unhex(s)
    if type(s) ~= 'string' or #s % 2 ~= 0 or s:find('[^a-fA-F0-9]') then return nil end
    return (s:gsub('..', function(c) return string.char(tonumber(c, 16)) end))
end

function _M.random(bytes)
    local ok, random = pcall(require, 'resty.random')
    if ok then
        local value = random.bytes(bytes, true)
        if value and #value == bytes then return value end
    end
    -- Linux offline tools may not have lua-resty-string. Windows must provide it.
    if package.config:sub(1, 1) ~= '\\' then
        local f = io.open('/dev/urandom', 'rb')
        if f then
            local value = f:read(bytes)
            f:close()
            if value and #value == bytes then return value end
        end
    end
    return nil, 'secure random source unavailable'
end

function _M.randomHex(bytes)
    local value, err = _M.random(bytes)
    return value and _M.hex(value) or nil, err
end

function _M.equal(a, b)
    if type(a) ~= 'string' or type(b) ~= 'string' or #a ~= #b then return false end
    local diff = 0
    for i = 1, #a do diff = bit.bor(diff, bit.bxor(a:byte(i), b:byte(i))) end
    return diff == 0
end

-- Hash format: pbkdf2-sha256$iterations$salt_hex$digest_hex.
function _M.verifyPassword(password, encoded)
    if type(password) ~= 'string' or #password > 1024 or type(encoded) ~= 'string' then return false end
    local rounds, salt, expected = encoded:match('^pbkdf2%-sha256%$(%d+)%$([a-fA-F0-9]+)%$([a-fA-F0-9]+)$')
    rounds = tonumber(rounds)
    if not rounds or rounds < 100000 or rounds > 1000000 or #salt < 32 or #salt > 128 or #expected ~= 64 then
        return false
    end
    salt = _M.unhex(salt)
    if not salt then return false end
    local ok, kdf = pcall(require, 'resty.openssl.kdf')
    if not ok then
        ngx.log(ngx.ERR, 'admin authentication requires lua-resty-openssl')
        return false
    end
    local derived, err = kdf.derive({ type = kdf.PBKDF2, md = 'sha256', outlen = 32,
        pass = password, salt = salt, pbkdf2_iter = rounds })
    if not derived then ngx.log(ngx.ERR, 'password derivation failed: ', err); return false end
    return _M.equal(_M.hex(derived), expected:lower())
end

return _M
