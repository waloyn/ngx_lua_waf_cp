-- Bounded reads: never load an entire temporary file before checking its size.
local _M = {}
function _M.readBody(limit)
    limit = math.max(1, math.floor(tonumber(limit) or 1048576))
    local length = tonumber(ngx.var.content_length)
    if length and length > limit then return nil, 'body too large' end
    ngx.req.read_body()
    local body = ngx.req.get_body_data()
    if not body then
        local path = ngx.req.get_body_file()
        if path then
            local f, err = io.open(path, 'rb')
            if not f then return nil, 'body read failed: ' .. tostring(err) end
            body = f:read(limit + 1)
            f:close()
            if not body then return nil, 'body read failed' end
        end
    end
    body = body or ''
    if #body > limit then return nil, 'body too large' end
    return body
end
return _M
