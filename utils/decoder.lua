-- 请求载荷解码工具：递归 URL 解码 + 递归 HTML 实体解码
-- 设计目标：让规则匹配能穿透多层编码绕过（如 %252e、&#x2e;、&amp;）
-- 调用方：waf.lua attack 阶段对 uri/header/body 做归一化

local _M = {}

-- 常见命名实体（最小集，覆盖攻击 payload 常用）
local NAMED_ENTITIES = {
    lt = '<', gt = '>', amp = '&', quot = '"', apos = "'", nbsp = ' ',
}

-- 码点 -> UTF-8 字节序列
local function codepointToUtf8(code)
    if code < 0x80 then
        return string.char(code)
    elseif code < 0x800 then
        return string.char(0xC0 + math.floor(code / 0x40), 0x80 + (code % 0x40))
    elseif code < 0x10000 then
        return string.char(
            0xE0 + math.floor(code / 0x1000),
            0x80 + math.floor((code % 0x1000) / 0x40),
            0x80 + (code % 0x40))
    else
        return string.char(
            0xF0 + math.floor(code / 0x40000),
            0x80 + math.floor((code % 0x40000) / 0x1000),
            0x80 + math.floor((code % 0x1000) / 0x40),
            0x80 + (code % 0x40))
    end
end

-- 字符串内容是否相同。
-- 不能用 `a == b`：含 \x00 或非法 UTF-8 字节时（二进制文件、%00 解码结果）Lua 字符串内部表示
-- 与新建字符串不同，即使内容一致也判为不等，会让“已收敛”的输入被误判为“仍在变化”，
-- 耗尽轮次后返回 nil，从而把正常请求当作恶意嵌套编码拦截。
local function sameContent(a, b)
    local la = #a
    if la ~= #b then
        return false
    end
    if la == 0 then
        return true
    end
    local i = 1
    while i <= la do
        -- 分段比较，避免整串拷贝；每段 256 字节
        local j = i + 255
        if j > la then j = la end
        if a:sub(i, j) ~= b:sub(i, j) then
            return false
        end
        i = j + 1
    end
    return true
end

-- 递归 URL 解码：每轮调用 ngx.unescape_uri 直至稳定或达到上限
-- @return decoded 或 nil（达到上限表示嵌套过深，疑似恶意）
function _M.url_unescape_recursive(input, max_attempts)
    local cur = input
    local prev = ""
    local attempts = 0
    while not sameContent(cur, prev) and attempts < max_attempts do
        prev = cur
        cur = ngx.unescape_uri(cur)
        attempts = attempts + 1
    end
    if attempts >= max_attempts then
        return nil
    end
    return cur
end

local ENTITY_PATTERN = [[&(?:#x([0-9a-fA-F]+)|#(\d+)|([a-zA-Z][a-zA-Z0-9]{1,9}));]]

-- 单轮 HTML 实体解码
local function html_entity_unescape_once(cur)
    local replaced, _, err = ngx.re.gsub(cur, ENTITY_PATTERN, function(m)
        local code
        if m[1] and m[1] ~= "" then
            code = tonumber(m[1], 16)
        elseif m[2] and m[2] ~= "" then
            code = tonumber(m[2])
        elseif m[3] and m[3] ~= "" then
            return NAMED_ENTITIES[m[3]:lower()] or m[0]
        end
        if not code or code < 0 or code > 0x10FFFF then
            return m[0]
        end
        if code <= 255 then
            return string.char(code)
        end
        local ok, ch = pcall(codepointToUtf8, code)
        return ok and ch or m[0]
    end, "jo")
    if not replaced then
        ngx.log(ngx.ERR, "html entity decode error: ", err)
        return nil
    end
    return replaced
end

-- 递归 HTML 实体解码：支持 &#NNN; / &#xNN; / 常见命名实体
-- @return decoded 或 nil
function _M.html_entity_unescape_recursive(input, max_attempts)
    local cur = input
    local prev = ""
    local attempts = 0
    while not sameContent(cur, prev) and attempts < max_attempts do
        prev = cur
        local replaced = html_entity_unescape_once(cur)
        if not replaced then
            return nil
        end
        cur = replaced
        attempts = attempts + 1
    end
    if attempts >= max_attempts then
        return nil
    end
    return cur
end

-- 不动点交替归一化：在同一循环内交替执行 URL 解码与 HTML 实体解码，防止 &#x25;3c 等混合编码绕过
-- @return 归一化字符串，或 nil（解码轮次达到上限视为恶意嵌套）
function _M.unescape(input, max_attempts)
    if type(input) ~= "string" or input == "" then
        return input or ""
    end
    max_attempts = tonumber(max_attempts) or 10
    local cur = input
    local prev = ""
    local attempts = 0
    while not sameContent(cur, prev) and attempts < max_attempts do
        prev = cur
        local u = ngx.unescape_uri(cur)
        local h = html_entity_unescape_once(u)
        if not h then
            return nil
        end
        cur = h
        attempts = attempts + 1
    end
    if attempts >= max_attempts then
        return nil
    end
    return cur
end

-- multipart/form-data 去掉文件内容，仅保留表单字段、文件名与各段头部。
-- 二进制文件体（xls/zip/图片）里的随机字节几乎必然命中 \x00、'-# 等载荷特征，
-- 造成整类上传请求误报；文件名与 Content-Type 仍参与匹配，覆盖 webshell 上传检测。
-- @param body 原始 body
-- @param content_type Content-Type 头
-- @return 可扫描文本（非 multipart 时原样返回，不产生拷贝）
local FILE_OMITTED = "\r\n" .. "[file content omitted]"

function _M.strip_multipart_files(body, content_type)
    if type(body) ~= "string" or #body == 0 then
        return body
    end
    if type(content_type) ~= "string" or not content_type:lower():find("multipart/form-data", 1, true) then
        return body
    end
    local boundary = content_type:match('boundary%s*=%s*"([^"]+)"')
        or content_type:match("boundary%s*=%s*([^;,%s]+)")
    if not boundary or boundary == "" then
        return body
    end

    local delim = "--" .. boundary
    local part_sep = "\r\n" .. delim
    local len = #body
    local parts = {}
    local pos = 1
    while pos <= len do
        local head = body:find(delim, pos, true)
        if not head then
            parts[#parts + 1] = body:sub(pos)
            break
        end
        if head > pos then
            parts[#parts + 1] = body:sub(pos, head - 1)
        end

        -- 段头与正文之间固定为空行；无空行的残段原样保留
        local body_at = body:find("\r\n\r\n", head, true)
        if not body_at then
            parts[#parts + 1] = body:sub(head)
            break
        end

        -- 下一个段分隔符必须从当前段头之后找，否则会命中当前段自身的 delim
        local content_start = body_at + 4
        local next_delim
        if content_start <= len + 1 then
            next_delim = body:find(part_sep, content_start, true)
        end
        local content_end = next_delim and (next_delim - 1) or len

        -- 只有带 filename 的段是文件体；普通表单字段的正文必须保留（规则要扫描字段值）
        local part_head = body:sub(head, content_start - 1)
        if part_head:find("filename%s*=") then
            parts[#parts + 1] = part_head .. FILE_OMITTED
        else
            parts[#parts + 1] = body:sub(head, content_end)
        end
        pos = next_delim and (next_delim + 2) or (len + 1)
    end
    return table.concat(parts)
end

return _M
