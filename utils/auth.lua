local _M = {}
local security = require "security"
local PREFIX = 'session:'
local TTL = 3600

local function adminName()
    local name = WAF_CONFIG and WAF_CONFIG.admin_username or 'admin'
    if type(name) ~= 'string' or not name:match('^[%w_%-]+$') then return nil end
    return name
end

local function validId(id)
    return type(id) == 'string' and #id == 64 and id:match('^[a-f0-9]+$') ~= nil
end

local function session(id)
    if not validId(id) then return nil end
    local raw = ngx.shared.sessions:get(PREFIX .. id)
    if type(raw) ~= 'string' then return nil end
    local user, csrf = raw:match('^v1|([%w_%-]+)|([a-f0-9]+)$')
    if user ~= adminName() or not validId(csrf) then return nil end
    return raw, csrf
end

function _M.authenticate(username, password)
    if username ~= adminName() or not security.verifyPassword(password,
        WAF_CONFIG and WAF_CONFIG.admin_password_hash) then return nil end
    local id = security.randomHex(32)
    local csrf = security.randomHex(32)
    if not id or not csrf then return nil end
    -- One typed record: no half-created session/CSRF pair, no cache-key confusion.
    local ok = ngx.shared.sessions:safe_add(PREFIX .. id, 'v1|' .. username .. '|' .. csrf, TTL)
    if not ok then return nil end
    return id, csrf
end

function _M.validateSession()
    return session(ngx.var.cookie_session_id) ~= nil
end

function _M.validateCsrf()
    local _, csrf = session(ngx.var.cookie_session_id)
    local headers = ngx.req.get_headers()
    local token = headers['x-csrf-token'] or headers['X-CSRF-Token']
    return csrf ~= nil and security.equal(csrf, token)
end

function _M.refreshSession()
    local id = ngx.var.cookie_session_id
    if not session(id) then return false end
    return ngx.shared.sessions:expire(PREFIX .. id, TTL)
end

function _M.logout(id)
    if not validId(id) then return false end
    ngx.shared.sessions:delete(PREFIX .. id)
    return true
end

return _M
