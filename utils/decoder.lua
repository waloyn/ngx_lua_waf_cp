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

function _M.media_type(content_type)
    if type(content_type) ~= 'string' then return '' end
    local media = content_type:match('^%s*([^;]*)')
    return media:match('^(.-)%s*$'):lower()
end

-- 仅识别容器，不展开压缩数据或执行文档内容。偏移量以文件起点为零。
local function le16(s, offset)
    local a,b = s:byte(offset+1, offset+2)
    return a + b*256
end
local function le32(s, offset)
    return le16(s, offset) + le16(s, offset+2)*65536
end

local function compoundDocument(s)
    if #s < 1536 or s:sub(1,8) ~= '\208\207\017\224\161\177\026\225' then return false end
    local version, shift = le16(s,26), le16(s,30)
    if not ((version == 3 and shift == 9) or (version == 4 and shift == 12)) then return false end
    local sector = 2^shift
    local directory = (le32(s,48)+1)*sector
    return le16(s,28) == 65534 and le16(s,32) == 6 and #s % sector == 0
        and le32(s,44) > 0 and directory+sector <= #s and s:byte(directory+67) == 5
end

local officeParts = {
    ['xl/workbook.xml'] = 'xlsx', ['word/document.xml'] = 'docx', ['ppt/presentation.xml'] = 'pptx',
}
local function officePackage(s)
    if #s < 98 or s:sub(1,4) ~= 'PK\003\004' then return end
    -- 只遍历有界中央目录，不在压缩内容中搜索文件名。非标准或 ZIP64 包回到普通检测。
    local last = #s-22
    if s:sub(last+1,last+4) ~= 'PK\005\006' or le16(s,last+20) ~= 0 then return end
    local count, pos = le16(s,last+10), le32(s,last+16)
    if count < 2 or count > 4096 or pos+le32(s,last+12) ~= last then return end
    local directory = pos
    local manifest, kind
    for _=1,count do
        if pos+46 > last or s:sub(pos+1,pos+4) ~= 'PK\001\002' then return end
        local size = le16(s,pos+28)
        local offset = le32(s,pos+42)
        if offset+30+size > directory or s:sub(offset+1,offset+4) ~= 'PK\003\004' then return end
        if le16(s,offset+26) ~= size or offset+30+size+le16(s,offset+28)+le32(s,pos+20) > directory then return end
        if size <= 32 then
            local name = s:sub(pos+47,pos+46+size)
            if name ~= s:sub(offset+31,offset+30+size) then return end
            if name == '[Content_Types].xml' then manifest = true end
            kind = officeParts[name] or kind
        end
        pos = pos+46+size+le16(s,pos+30)+le16(s,pos+32)
    end
    if pos == last and manifest then return kind end
end

local binaryMedia = {
    ['application/octet-stream'] = 'auto',
    ['application/vnd.ms-excel'] = 'ole', ['application/msword'] = 'ole',
    ['application/vnd.ms-powerpoint'] = 'ole',
    ['application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'] = 'xlsx',
    ['application/vnd.openxmlformats-officedocument.wordprocessingml.document'] = 'docx',
    ['application/vnd.openxmlformats-officedocument.presentationml.presentation'] = 'pptx',
    ['application/pdf'] = 'pdf',
}

function _M.is_binary_upload(body, media)
    local expected = binaryMedia[media]
    if not expected or #body == 0 then return false end
    local kind
    local first = body:byte(1)
    if first == 208 and compoundDocument(body) then
        kind = 'ole'
    elseif first == 80 then
        kind = officePackage(body)
    elseif first == 37 and body:find('^%%PDF%-[12]%.%d[\r\n]') then
        local xref = tonumber(body:match('startxref%s+(%d+)%s+%%%%EOF%s*$', math.max(1,#body-1023)))
        if xref and xref > 0 and xref < #body then
            local entry = body:sub(xref+1,xref+64)
            if entry:find('^xref%s') or entry:find('^%d+%s+%d+%s+obj%s') then kind = 'pdf' end
        end
    end
    return kind ~= nil and (expected == 'auto' or expected == kind)
end

_M.FILE_LIMIT_ERROR = 'file scan limit exceeded'

-- Returns visible metadata/fields, complete bounded file bodies, error.
function _M.multipart(body, content_type, file_limit)
    if type(body) ~= 'string' then return nil,nil,'invalid body' end
    if _M.media_type(content_type) ~= 'multipart/form-data' then return body,{} end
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
        visible[#visible+1]=head..'\r\n\r\n'
        if p.filename~=nil or p['filename*']~=nil then
            if next_at-start>file_limit then return nil,nil,_M.FILE_LIMIT_ERROR end
            -- Canonical metadata prevents whitespace/casing in MIME parameters hiding extensions.
            if p.filename~=nil then visible[#visible+1]='filename="'..p.filename..'"\r\n' end
            if p['filename*']~=nil then visible[#visible+1]='filename*='..p['filename*']..'\r\n' end
            files[#files+1]=body:sub(start,next_at-1)
        else
            visible[#visible+1]=body:sub(start,next_at-1)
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

_M.JSON_LIMIT_ERROR = 'JSON complexity limit exceeded'
function _M.json_values(body)
    local cjson=require 'cjson.safe'
    local root,err=cjson.decode(body)
    if root==nil then
        if err and err:find('too many nested', 1, true) then return nil,_M.JSON_LIMIT_ERROR end
        return nil,err or 'invalid JSON'
    end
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
    if not visit(root,0) then return nil,_M.JSON_LIMIT_ERROR end
    return values
end
return _M
