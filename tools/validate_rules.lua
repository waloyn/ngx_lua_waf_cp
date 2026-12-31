-- WAF 规则离线校验工具
-- 使用线上纯数据加载器校验全部规则及其处置策略。
-- 用法：perl -x E:/WebSite/openresty/resty tools/validate_rules.lua [waf根目录]
-- 退出码：0 全部通过；1 存在错误
-- 背景：2026-11-03 审查发现 upload.lua 10 条规则因 Lua 长字符串截断导致正则编译失败、
--       被引擎静默忽略（ngx.re.match 编译失败只返回 nil）。luac -p 无法发现这类问题，故加此校验。
local BASE = "E:/WebSite/openresty/waf/"
if type(arg) == "table" and type(arg[1]) == "string" and arg[1] ~= "" then
    BASE = arg[1]
end
if BASE:sub(-1) ~= "/" then BASE = BASE .. "/" end

-- Windows 控制台默认使用 ANSI 代码页（简体中文为 936）。UTF-8 中文直接写入会乱码，
-- 且末字节可能被当成双字节字符的首字节而吞掉后面的换行，所以输出到控制台时转换编码；
-- 重定向到文件或管道时保持 UTF-8。
local function make_say()
    local stdout = io.stdout
    local function plain(s)
        stdout:write(s, "\n")
        stdout:flush()
    end

    if package.config:sub(1, 1) ~= "\\" then
        return plain
    end

    local ok, ffi = pcall(require, "ffi")
    if not ok then
        return plain
    end

    local kernel32 = ffi.load("kernel32")
    ffi.cdef[[
        void *GetStdHandle(unsigned int nStdHandle);
        int GetConsoleMode(void *hConsoleHandle, unsigned int *lpMode);
        unsigned int GetConsoleOutputCP(void);
        int MultiByteToWideChar(unsigned int CodePage, unsigned long dwFlags,
            const char *lpMultiByteStr, int cbMultiByte,
            uint16_t *lpWideCharStr, int cchWideChar);
        int WideCharToMultiByte(unsigned int CodePage, unsigned long dwFlags,
            const uint16_t *lpWideCharStr, int cchWideChar,
            char *lpMultiByteStr, int cbMultiByte,
            const char *lpDefaultChar, int *lpUsedDefaultChar);
    ]]

    local handle = kernel32.GetStdHandle(-11) -- STD_OUTPUT_HANDLE
    local mode = ffi.new("unsigned int[1]")
    if kernel32.GetConsoleMode(handle, mode) == 0 then
        return plain -- 输出已重定向
    end

    local cp = kernel32.GetConsoleOutputCP()
    if cp == 0 or cp == 65001 then
        return plain -- 控制台已经使用 UTF-8
    end

    local function to_console_cp(s)
        local n = kernel32.MultiByteToWideChar(65001, 0, s, #s, nil, 0)
        if n <= 0 then return s end
        local w = ffi.new("uint16_t[?]", n)
        if kernel32.MultiByteToWideChar(65001, 0, s, #s, w, n) <= 0 then
            return s
        end
        local m = kernel32.WideCharToMultiByte(cp, 0, w, n, nil, 0, nil, nil)
        if m <= 0 then return s end
        local b = ffi.new("char[?]", m)
        if kernel32.WideCharToMultiByte(cp, 0, w, n, b, m, nil, nil) <= 0 then
            return s
        end
        return ffi.string(b, m)
    end

    return function(s)
        stdout:write(to_console_cp(s), "\n")
        stdout:flush()
    end
end

local say = make_say()

if type(ngx) ~= "table" or type(ngx.re) ~= "table" or type(ngx.re.match) ~= "function" then
    say("错误：需要在 OpenResty resty 环境中运行（ngx.re 不可用）")
    os.exit(1)
end

package.path = BASE .. 'utils/?.lua;' .. package.path
local loader = require 'rule_loader'

local function list_rule_files(dir)
    local files = {}
    local is_windows = package.config:sub(1, 1) == "\\"
    local cmd = is_windows and ('dir "' .. dir:gsub("/", "\\") .. '" /b /a-d') or ('ls -1 "' .. dir .. '"')
    local iter = io.popen(cmd)
    if iter then
        for f in iter:lines() do
            f = f:gsub("[\r\n]+", "")
            if f:match("%.lua$") then table.insert(files, f) end
        end
        iter:close()
    end
    table.sort(files)
    return files
end

local errors, total = 0, 0
local files = list_rule_files(BASE .. 'rules/')
if #files == 0 then
    say('错误：未找到规则文件')
    os.exit(1)
end
for _, file in ipairs(files) do
    local mod, err = loader.read(BASE .. 'rules/' .. file)
    if mod then
        total = total + #mod.rules
        say(string.format('[ OK ] %s: %d 条规则', file, #mod.rules))
    else
        errors = errors + 1
        say(string.format('[FAIL] %s: %s', file, err))
    end
end
say(string.format('\n合计 %d 条规则：错误 %d', total, errors))
if errors > 0 then
    os.exit(1)
end
