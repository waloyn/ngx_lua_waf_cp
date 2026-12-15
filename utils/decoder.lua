-- Bounded, content-aware normalization. Multipart file content is scanned separately.
local _M = {}
local NAMED = { lt='<', gt='>', amp='&', quot='"', apos="'", nbsp=' ' }
local ENTITY = [[&(?:#x([0-9a-fA-F]+)|#(\d+)|([a-zA-Z][a-zA-Z0-9]{1,9}));]]
local function utf8(code)
    if code < 128 then return string.char(code) end
    if code < 2048 then return string.char(192+math.floor(code/64),128+code%64) end
    if code < 65536 then return string.char(224+math.floor(code/4096),128+math.floor(code%4096/64),128+code%64) end
    return string.char(240+math.floor(code/262144),128+math.floor(code%262144/4096),128+math.floor(code%4096/64),128+code%64)
end
local function entity_once(s)
    local result, _, err = ngx.re.gsub(s, ENTITY, function(m)
        if m[3] and m[3] ~= '' then return NAMED[m[3]:lower()] or m[0] end
        local code = m[1] and m[1] ~= '' and tonumber(m[1],16) or tonumber(m[2])
        if not code or code > 0x10ffff or (code >= 0xd800 and code <= 0xdfff) then return m[0] end
        return utf8(code)
    end, 'jo')
    return result, err
end
local function recursive(input, count, transform)
    if type(input) ~= 'string' then return nil, 'invalid input' end
    count = tonumber(count) or 10
    if count < 1 or count > 32 or count ~= math.floor(count) then return nil, 'invalid decode limit' end
    local cur = input
    for _ = 1, count do
        local next_value, err = transform(cur)
        if not next_value then return nil, err end
        if next_value == cur then return cur end -- Lua strings compare by bytes, including NUL.
        cur = next_value
    end
    -- Confirmation is not an extra transformation budget.
    local next_value = transform(cur)
    if next_value == cur then return cur end
    return nil, 'encoding nesting too deep'
end
function _M.url_unescape_recursive(s,n) return recursive(s,n,ngx.unescape_uri) end
function _M.html_entity_unescape_recursive(s,n) return recursive(s,n,entity_once) end
function _M.unescape(s,n)
    return recursive(s,n,function(cur) return entity_once(ngx.unescape_uri(cur)) end)
end

-- Parse MIME parameters, respecting quoted values/escapes and rejecting duplicates.
-- A parameter name inside a quoted value is never interpreted as a parameter.
local function parameters(s)
    if type(s) ~= 'string' or #s > 8192 or s:find('[\r\n%z]') then return nil end
    local main, rest = s:match('^%s*([^;]+)(.*)$')
    if not main then return nil end
    local out, pos = {}, 1
    while pos <= #rest do
        local _, e, name = rest:find('^;%s*([%w!#$&^_.+*%-]+)%s*=%s*',pos)
        if not e then return nil end
        pos = e+1
        local value
        if rest:sub(pos,pos) == '"' then
            pos=pos+1
            local chars, closed = {}, false
            while pos <= #rest do
                local c=rest:sub(pos,pos);pos=pos+1
                if c == '"' then closed=true;break end
                if c == '\\' then c=rest:sub(pos,pos);pos=pos+1;if c=='' then return nil end end
                chars[#chars+1]=c
            end
            if not closed then return nil end
            value=table.concat(chars)
            local whitespace=rest:match('^%s*',pos) or '';pos=pos+#whitespace
        else
            local start=pos
            while pos<=#rest and rest:sub(pos,pos)~=';' do pos=pos+1 end
            value=rest:sub(start,pos-1):match('^%s*(.-)%s*$')
            if value == '' or value:find('[%s"]') then return nil end
        end
        name=name:lower()
        if out[name] ~= nil then return nil end
        out[name]=value
    end
    return main:match('^%s*(.-)%s*$'):lower(),out
end
_M.parameters = parameters

-- Returns visible metadata/fields, complete bounded file bodies, error.
function _M.multipart(body, content_type, file_limit)
    if type(body) ~= 'string' then return nil,nil,'invalid body' end
    local media = type(content_type)=='string' and content_type:match('^%s*([^;]+)') or ''
    if not media or media:lower():match('^%s*(.-)%s*$') ~= 'multipart/form-data' then return body,{} end
    local _, params=parameters(content_type)
    local boundary=params and params.boundary
    if not boundary or #boundary<1 or #boundary>70 or boundary:find('[%c]') then return nil,nil,'invalid multipart boundary' end
    local delim='--'..boundary
    if body:sub(1,#delim)~=delim then return nil,nil,'multipart preamble unsupported' end
    local visible,files,pos,parts={}, {},1,0
    file_limit=math.max(1,tonumber(file_limit) or 262144)
    while true do
        if body:sub(pos,pos+#delim-1) ~= delim then return nil,nil,'invalid multipart delimiter' end
        pos=pos+#delim
        if body:sub(pos,pos+1)=='--' then
            local tail=body:sub(pos+2)
            if tail~='' and tail~='\r\n' then return nil,nil,'multipart epilogue unsupported' end
            break
        end
        if body:sub(pos,pos+1)~='\r\n' then return nil,nil,'invalid multipart delimiter' end
        pos=pos+2;parts=parts+1
        if parts>256 then return nil,nil,'too many multipart parts' end
        local at=body:find('\r\n\r\n',pos,true)
        if not at or at-pos>8192 then return nil,nil,'invalid multipart headers' end
        local head=body:sub(pos,at-1)
        local headers={}
        for line in (head..'\r\n'):gmatch('(.-)\r\n') do
            local k,v=line:match('^([%w%-]+):%s*(.-)%s*$')
            if not k or headers[k:lower()] then return nil,nil,'invalid or duplicate part header' end
            headers[k:lower()]=v
        end
        local disposition,p=parameters(headers['content-disposition'])
        if disposition~='form-data' or not p or not p.name then return nil,nil,'invalid content disposition' end
        local start=at+4
        local next_at=body:find('\r\n'..delim,start,true)
        while next_at do
            local suffix=body:sub(next_at+2+#delim,next_at+3+#delim)
            if suffix=='--' or suffix=='\r\n' then break end
            next_at=body:find('\r\n'..delim,next_at+2,true)
        end
        if not next_at then return nil,nil,'missing final multipart delimiter' end
        local content=body:sub(start,next_at-1)
        visible[#visible+1]=head..'\r\n\r\n'
        if p.filename~=nil or p['filename*']~=nil then
            -- Canonical metadata prevents whitespace/casing in MIME parameters hiding extensions.
            if p.filename~=nil then visible[#visible+1]='filename="'..p.filename..'"\r\n' end
            if p['filename*']~=nil then visible[#visible+1]='filename*='..p['filename*']..'\r\n' end
            if #content>file_limit then return nil,nil,'file scan limit exceeded' end
            files[#files+1]=content
        else
            visible[#visible+1]=content
        end
        visible[#visible+1]='\r\n'
        pos=next_at+2
    end
    return table.concat(visible),files
end

-- Backward-compatible metadata view; callers must also scan multipart()'s files.
function _M.strip_multipart_files(body, content_type)
    return _M.multipart(body,content_type)
end

function _M.json_values(body)
    local cjson=require 'cjson.safe'
    local root,err=cjson.decode(body)
    if root==nil then return nil,err or 'invalid JSON' end
    local values,n={},0
    local function visit(v,depth)
        n=n+1
        if n>2048 or depth>16 then return false end
        if type(v)=='string' then values[#values+1]=v
        elseif type(v)=='table' then
            for k,item in pairs(v) do
                if type(k)=='string' then n=n+1;values[#values+1]=k end
                if not visit(item,depth+1) then return false end
            end
        end
        return n<=2048
    end
    if not visit(root,0) then return nil,'JSON complexity limit exceeded' end
    return values
end
return _M
