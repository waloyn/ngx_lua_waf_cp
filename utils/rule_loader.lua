-- Pure-data Lua literal reader. No loadstring, require, evaluation or bytecode.
-- Supported forms: return { ... } / local _M = { ... }; return _M.
local _M = {}
local POS = {uri=true,body=true,cookie=true,['user-agent']=true,headers=true}
local function parse(code)
    if type(code)~='string' or #code==0 or #code>262144 then error('invalid rule size',0) end
    local pos,tokens=1,0
    local function long_string()
        local eq=code:sub(pos):match('^%[(=*)%[')
        if eq==nil then return nil end
        local start=pos+#eq+2
        local close=']'..eq..']'
        local stop=code:find(close,start,true)
        if not stop then error('unterminated long string',0) end
        pos=stop+#close
        local value=code:sub(start,stop-1):gsub('\r\n','\n')
        if value:sub(1,1)=='\n' then value=value:sub(2) end
        return value
    end
    local escapes={a='\a',b='\b',f='\f',n='\n',r='\r',t='\t',v='\v',['\\']='\\',['"']='"',["'"]="'"}
    local function next_token()
        while pos<=#code do
            local ws=code:sub(pos):match('^%s+')
            if ws then pos=pos+#ws
            elseif code:sub(pos,pos+1)=='--' then
                pos=pos+2
                if code:sub(pos):match('^%[(=*)%[')~=nil then long_string()
                else local stop=code:find('\n',pos,true);pos=stop and stop+1 or #code+1 end
            else break end
        end
        tokens=tokens+1
        if tokens>20000 then error('rule token limit exceeded',0) end
        if pos>#code then return 'eof' end
        local c=code:sub(pos,pos)
        if c=='[' then local s=long_string();if s~=nil then return 'string',s end end
        if c=='"' or c=="'" then
            pos=pos+1;local chars={}
            while pos<=#code do
                local x=code:sub(pos,pos);pos=pos+1
                if x==c then return 'string',table.concat(chars) end
                if x=='\n' or x=='\r' then error('newline in string',0) end
                if x=='\\' then
                    x=code:sub(pos,pos);pos=pos+1
                    if x:match('%d') then
                        local digits=x
                        for _=1,2 do local d=code:sub(pos,pos);if not d:match('%d') then break end;digits=digits..d;pos=pos+1 end
                        local n=tonumber(digits);if n>255 then error('invalid escape',0) end;x=string.char(n)
                    elseif escapes[x] then x=escapes[x]
                    else error('unsupported string escape',0) end
                end
                chars[#chars+1]=x
            end
            error('unterminated string',0)
        end
        local id=code:sub(pos):match('^[%a_][%w_]*')
        if id then pos=pos+#id;return 'id',id end
        local num=code:sub(pos):match('^%-?%d+%.?%d*')
        if num then pos=pos+#num;return 'number',tonumber(num) end
        if c:find('[{}=,;%[%]]') then pos=pos+1;return c end
        error('non-data token at byte '..pos,0)
    end
    local kind,value=next_token()
    local function take(expected)
        if kind~=expected then error('expected '..expected..', got '..kind,0) end
        local v=value;kind,value=next_token();return v
    end
    local read_value
    read_value=function(depth)
        if depth>8 then error('rule nesting limit exceeded',0) end
        if kind=='string' then return take('string') end
        if kind=='number' then return take('number') end
        if kind=='id' and (value=='true' or value=='false') then return take('id')=='true' end
        take('{');local out,index={},1
        while kind~='}' do
            local key,item
            if kind=='id' then key=take('id');take('=');item=read_value(depth+1)
            elseif kind=='[' then take('[');key=take('string');take(']');take('=');item=read_value(depth+1)
            else key=index;index=index+1;item=read_value(depth+1) end
            if out[key]~=nil then error('duplicate table key',0) end
            out[key]=item
            if kind==',' or kind==';' then take(kind)
            elseif kind~='}' then error('expected table separator',0) end
        end
        take('}');return out
    end
    local result
    if kind=='id' and value=='local' then
        take('id');local name=take('id');take('=');result=read_value(0)
        if kind==';' then take(';') end
        if take('id')~='return' or take('id')~=name then error('expected return of literal table',0) end
    else
        if take('id')~='return' then error('expected return',0) end
        result=read_value(0)
    end
    if kind==';' then take(';') end
    if kind~='eof' then error('executable rule code is forbidden',0) end
    return result
end

function _M.parse(code)
    local ok,result=pcall(parse,code)
    if not ok then return nil,result end
    if type(result)~='table' or type(result.rules)~='table' or type(result.position)~='string' then
        return nil,'rule must contain position and rules'
    end
    local positions=0
    for part in result.position:gmatch('[^,]+') do
        part=part:match('^%s*(.-)%s*$'):lower()
        if not POS[part] then return nil,'unknown rule position' end
        positions=positions+1
    end
    if positions==0 or #result.rules>512 then return nil,'invalid rule limits' end
    for k in pairs(result.rules) do
        if type(k)~='number' or k<1 or k>#result.rules or k~=math.floor(k) then return nil,'rules must be a dense array' end
    end
    for _,item in ipairs(result.rules) do
        if type(item)~='table' or type(item.pattern)~='string' or #item.pattern==0 or #item.pattern>8192
            or type(item.name)~='string' or #item.name>256 then return nil,'invalid rule item' end
        if item.action ~= nil and item.action ~= 'audit' and item.action ~= 'score' then
            return nil,'invalid rule action'
        end
        local confidence = item.confidence == nil and 1 or tonumber(item.confidence)
        if not confidence or confidence < 1 or confidence > 3 or confidence ~= math.floor(confidence) then
            return nil,'invalid confidence'
        end
        item.confidence = confidence
        item.pattern=item.pattern:match('^%s*(.-)%s*$')
        if item.pattern == '' then return nil,'empty rule pattern' end
        local _,err=ngx.re.match('',item.pattern,'isjo')
        if err then return nil,'invalid regex: '..err end
    end
    for _,field in ipairs({'name','desc','level'}) do
        if result[field]~=nil and type(result[field])~='string' then return nil,'invalid '..field end
    end
    return result
end

function _M.read(path)
    local f,err=io.open(path,'rb')
    if not f then return nil,err end
    local code=f:read(262145);f:close()
    return _M.parse(code)
end
return _M
