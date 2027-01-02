-- The draft files are read only by the publisher. A version points to one
-- immutable, validated in-memory image, including rules and list indexes.
local json = require 'cjson.safe'
local M = {}
local current, fingerprint
local pointer = '__waf_config_version'
local function storage() return ngx.shared.nova_waf_publish or ngx.shared.nova_waf end
local function slot(ver) return '__waf_image:'..ver end
local function install(version, digest)
    current, fingerprint = version, digest
    WAF_CONFIG._geo_policy.version = version
end
function M.status()
    return {applied=current, published=storage():get(pointer), digest=fingerprint}
end

-- Called under the same lock as save, list edits and rule switches. Keep the
-- last good image until the pointer write succeeds, even under memory pressure.
function notify_config_changed()
    local d = storage()
    local prev = d:get(pointer)
    local ver = prev and prev+1 or 0
    local image, err = json.encode(snapshot_waf_state())
    if not image then return false,err end
    local digest = ngx.md5(image) -- revision identifier only, not authentication
    local set = d.safe_set or d.set
    local ok
    ok, err = set(d, slot(ver), digest .. image)
    if not ok then return false,err end
    ok, err = set(d, pointer, ver)
    if not ok then d:delete(slot(ver)); return false,err end
    install(ver, digest)
    if prev then d:delete(slot(prev)) end
    return true
end

local function apply(d, version)
    local blob = assert(d:get(slot(version)), 'published snapshot unavailable')
    local digest, image = blob:sub(1,32), blob:sub(33)
    assert(ngx.md5(image)==digest, 'snapshot mismatch')
    local state = assert(json.decode(image))
    local cfg = state[1]
    if cfg.mode ~= 'off' and cfg._geo_policy.mode ~= 'off' then
        assert(require('ip').geoReady(true))
    end
    assert(d:get(pointer)==version, 'publication superseded')
    restore_waf_state(state)
    install(version, digest)
end

function ensure_config_fresh()
    local d = storage()
    local version = d:get(pointer)
    if version == nil or version == current then return true end
    local ok, err = pcall(apply,d,version)
    if not ok then ngx.log(ngx.ERR,'WAF refresh failed, retaining previous version: ',err) end
    return ok
end

-- A list-only change must not publish pending configuration/rule drafts.
function notify_lists_changed()
    if not ensure_config_fresh() then return false end
    local before = snapshot_waf_state()
    local ok, published = pcall(function()
        load_ips(); load_hosts()
        return notify_config_changed()
    end)
    if not ok or not published then restore_waf_state(before); return false end
    return true
end

function M.init()
    local d = storage()
    local ver = d:get(pointer)
    if ver and (ngx.shared.nova_waf_publish or d:get(slot(ver))) then
        -- A missing image in the dedicated store is an error, not permission to promote a draft.
        apply(d,ver)
        return
    end
    assert(reload_waf_transaction())
    assert(notify_config_changed())
end
return M
