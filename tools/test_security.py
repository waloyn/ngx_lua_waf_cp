#!/usr/bin/env python3
"""Offline security regressions: LuaJIT 2.1 + system PCRE2, not native OpenResty.
Run: python3 -m venv /tmp/waf-tests; /tmp/waf-tests/bin/pip install lupa
     /tmp/waf-tests/bin/python tools/test_security.py
Windows: set PCRE2_LIB to the path of pcre2-8.dll.
No business files are changed. Test writes use a TemporaryDirectory.
"""
import ctypes as C
import ctypes.util
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import re
import struct
import tempfile
import zipfile
from lupa.luajit21 import LuaRuntime

ROOT = Path(__file__).resolve().parents[1]
os.environ['WAF_ROOT'] = str(ROOT) + '/'
L = LuaRuntime(unpack_returned_tuples=True, encoding=None)
def execute(code): return L.execute(code.encode('utf-8'))
def table(value):
    if isinstance(value, dict): return L.table_from({str(k).encode(): table(v) for k,v in value.items()})
    if isinstance(value, list): return L.table_from([table(v) for v in value])
    if isinstance(value, str): return value.encode()
    if value is None: return L.globals().NULL
    return value
# Windows has no pcre2-8 in the system library path; PCRE2_LIB may point at a pcre2-8.dll directly.
p = C.CDLL(os.environ.get('PCRE2_LIB') or ctypes.util.find_library('pcre2-8'))
p.pcre2_compile_8.argtypes = [C.c_char_p,C.c_size_t,C.c_uint32,C.POINTER(C.c_int),C.POINTER(C.c_size_t),C.c_void_p]
p.pcre2_compile_8.restype = C.c_void_p
p.pcre2_match_data_create_from_pattern_8.argtypes = [C.c_void_p,C.c_void_p]
p.pcre2_match_data_create_from_pattern_8.restype = C.c_void_p
p.pcre2_match_8.argtypes = [C.c_void_p,C.c_char_p,C.c_size_t,C.c_size_t,C.c_uint32,C.c_void_p,C.c_void_p]
p.pcre2_match_8.restype = C.c_int
p.pcre2_code_free_8.argtypes = [C.c_void_p]
p.pcre2_match_data_free_8.argtypes = [C.c_void_p]
compiled = {}
def match(s, pattern, options=b''):
    code = compiled.get(pattern)
    if not code:
        err=C.c_int(); offset=C.c_size_t()
        code=p.pcre2_compile_8(pattern,len(pattern),8|32,C.byref(err),C.byref(offset),None)
        if not code: return None, b'PCRE2 compile error '+str(err.value).encode()
        compiled[pattern]=code
    data=p.pcre2_match_data_create_from_pattern_8(code,None)
    result=p.pcre2_match_8(code,s,len(s),0,0,data,None)
    p.pcre2_match_data_free_8(data)
    return (L.table(),None) if result>=0 else (None,None if result==-1 else b'PCRE2 match error')
def gsub(s, pattern, callback, options=b''):
    def replace(m):
        t=L.table();t[0]=m.group(0)
        for i,v in enumerate(m.groups(),1): t[i]=v
        return callback(t)
    out,n=re.subn(pattern,replace,s)
    return out,n,None

def json_decode(s):
    try: return table(json.loads(s)),None
    except (ValueError,UnicodeError,RecursionError) as e: return None,str(e).encode()
L.globals().ROOT = str(ROOT).encode()+b'/'
L.globals().py_match = match
L.globals().py_gsub = gsub
def _to_py(v):
    if isinstance(v, dict) or isinstance(v, list):
        return v
    if hasattr(v, 'items'):
        keys = list(v.keys())
        if keys and all(isinstance(k, int) for k in keys) and sorted(keys) == list(range(1, len(keys) + 1)):
            return [_to_py(v[k]) for k in keys]
        return {(k.decode('utf-8') if isinstance(k, bytes) else k): _to_py(val) for k, val in v.items()}
    if isinstance(v, bytes):
        return v.decode('utf-8', 'replace')
    return v
def py_encode(v):
    try: return json.dumps(_to_py(v)).encode()
    except (TypeError, ValueError): return None
L.globals().py_encode = py_encode
L.globals().py_decode = lambda s: re.sub(rb'%([0-9a-fA-F]{2})',lambda m:bytes([int(m.group(1),16)]),s).replace(b'+',b' ')
L.globals().py_md5 = lambda s: hashlib.md5(s).hexdigest().encode()
L.globals().py_hmac = lambda key,s: hmac.digest(key,s,'sha1')
L.globals().py_json = json_decode
L.globals().py_random = lambda n: os.urandom(int(n))
L.globals().py_kdf = lambda options: hashlib.pbkdf2_hmac('sha256',options[b'pass'],options[b'salt'],int(options[b'pbkdf2_iter']),32)
execute('''
package.path=ROOT..'?.lua;'..ROOT..'utils/?.lua;'..ROOT..'tools/?.lua;'..package.path
clock=1000;NULL={}
function dict_new()
 local d={s={},ttl={},fail=false}
 function d:get(k) if self.ttl[k] and clock>=self.ttl[k] then self.s[k]=nil;self.ttl[k]=nil end;return self.s[k] end
 function d:set(k,v,t) if self.fail then return nil,'no memory' end;self.s[k]=v;self.ttl[k]=t and t>0 and clock+t or nil;return true end
 function d:add(k,v,t) if self:get(k)~=nil then return nil,'exists' end;return self:set(k,v,t) end
 function d:incr(k,n,init,t) if self.fail then return nil,'no memory' end;local v=self:get(k);if v==nil then if init==nil then return nil,'not found' end;v=init;self:set(k,v,t) end;self.s[k]=v+n;return v+n end
 function d:expire(k,t) if self:get(k)==nil then return nil,'not found' end;self.ttl[k]=clock+t;return true end
 function d:delete(k) self.s[k]=nil;self.ttl[k]=nil end
 function d:get_keys() local t={};for k in pairs(self.s) do t[#t+1]=k end;return t end
 d.safe_set=d.set;d.safe_add=d.add
 return d
end
function hourly() return 'hourly_'..require('stat_history').bucket()..':' end
function reset()
 clock=1000;headers={};method='GET';body='';post={};encoded=nil;page=nil
 ngx.shared={nova_waf=dict_new(),nova_waf_keys=dict_new(),nova_waf_count=dict_new(),nova_waf_publish=dict_new(),nova_waf_history=dict_new(),dict_locks=dict_new(),sessions=dict_new()}
 ngx.var={remote_addr='203.0.113.9',request_uri='/',uri='/',host='app.example',server_name='app.example',scheme='http',request_id='test',server_protocol='HTTP/1.1'}
 WAF_CONFIG={statistics='off',mode='protection',cc_defence='on',cc_limit=100,cc_seconds=30,cc_challenge='off',behavior_defence='off',trust_proxy='off',possibly_count=1}
 CURRENT_PATH=ROOT;WHITE_IP_SET={};BLACK_IP_SET={};WHITE_HOST_SET={};WHITE_CIDRS={};BLACK_CIDRS={};RULE_FILES={}
end
ngx={req={get_headers=function()return headers end,get_method=function()return method end,read_body=function()end,
 get_body_data=function()return body end,get_body_file=function()return body_file end,get_post_args=function()return post end,
 get_uri_args=function()return query or {} end},
 re={match=function(...)return py_match(...)end,gsub=function(...)return py_gsub(...)end},
 now=function()return clock end,time=function()return clock end,md5=function(s)return py_md5(s)end,hmac_sha1=function(...)return py_hmac(...)end,
 worker={pid=function()return 1 end},config={prefix=function()return ROOT end},get_phase=function()return 'init' end,
 log=function()end,header={},say=function(s)page=s end,exit=function(c)error({exit=c},0)end,redirect=function(u,c)error({redirect=u,status=c},0)end,
 timer={at=function()return true end},today=function()return '2026-12-15' end,localtime=function()return '2026-12-15 12:00:00' end,HTTP_FORBIDDEN=403,HTTP_NOT_FOUND=404}
ngx.unescape_uri=function(s)return py_decode(s)end
ngx.re.find=function(s,p,o)local m,e=ngx.re.match(s,p,o);if m then return 1,1 end;return nil,nil,e end
package.preload['cjson.safe']=function()return {null=NULL,encode=function(v)if not v.seq then encoded=v end;return py_encode(v) end,decode=function(s)return py_json(s)end}end
package.preload['resty.openssl.kdf']=function()return {PBKDF2=1,derive=function(o)return py_kdf(o)end}end
package.preload['resty.random']=function()return {bytes=function(n,strong) assert(type(n)=='number');return py_random(n) end}end
reset()
require('localFile').ensureDirExists=function()return true end
''')
MINI_PROGRAM_REQUEST = r'''
local W=require'waf'
local function mini_request()
    WAF_CONFIG.statistics='on';WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto'
    WAF_CONFIG.behavior_sample=0;WAF_CONFIG.behavior_challenge_score=9
    WAF_CONFIG.behavior_official_attempt_score=9
    ngx.var.remote_addr='125.125.100.120';ngx.var.host='pos.etggc.com'
    ngx.var.request_method=method;ngx.var.server_protocol='HTTP/1.1'
    ngx.var.uri='/saleAideServerNew/api/busOppotunities/ValidActivityList'
    ngx.var.args='pageNum=1&pageSize=6&order=1'
    ngx.var.request_uri=ngx.var.uri..'?'..ngx.var.args
    headers={
        referer='https://servicewechat.com/wx12cf10d21ff3c506/1/page-frame.html',
        connection='keep-alive',['content-type']='application/json',charset='utf-8',
        ['user-agent']='Mozilla/5.0 (Linux; Android 11; FIO-BD00 Build/PTACFIO-BD00; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/146.0.7680.178 Mobile Safari/537.36 XWEB/1460265 MMWEBSDK/20250205 MMWEBID/2961 wxwork/5.0.16.87754 MicroMessenger/8.0.28.48(0x28001c30) MiniProgramEnv/android Luggage/3.2.1.c3e3571c NetType/WIFI Language/zh_CN ABI/arm64',
        host='pos.etggc.com',['accept-encoding']='gzip,compress,br,deflate',appid='wx12cf10d21ff3c506',
    }
    return W:new()
end
'''
passed=0
failed=[]
def test(name, code):
    global passed
    try:
        execute('reset();body_file=nil;query={};'+code)
        passed+=1;print('[PASS]',name)
    except Exception as e:
        failed.append(name);print('[FAIL]',name,str(e))

test('P0 rejects dictionary-key session confusion', "local a=require'auth';ngx.shared.sessions:set('login_fail:203.0.113.9',1,300);ngx.var.cookie_session_id='login_fail:203.0.113.9';assert(not a.validateSession());ngx.var.cookie_session_id=string.rep('a',64);ngx.shared.sessions:set('session:'..ngx.var.cookie_session_id,1,300);assert(not a.validateSession())")
test('P0 default password disabled',"assert(require'auth'.authenticate('admin','admin')==nil)")
salt=b'0123456789abcdef'; rounds=100000; password=b'a-secure-test-password'
hash_value=f'pbkdf2-sha256${rounds}${salt.hex()}${hashlib.pbkdf2_hmac("sha256",password,salt,rounds).hex()}'.encode()
L.globals().TEST_HASH=hash_value
test('P0 valid hash login, CSRF, logout and memory failure',"WAF_CONFIG.admin_password_hash=TEST_HASH;local a=require'auth';local id,csrf=a.authenticate('admin','a-secure-test-password');assert(id and #id==64);ngx.var.cookie_session_id=id;assert(a.validateSession());headers['x-csrf-token']=csrf;assert(a.validateCsrf());headers['x-csrf-token']='bad';assert(not a.validateCsrf());a.logout(id);assert(not a.validateSession());ngx.shared.sessions.fail=true;assert(a.authenticate('admin','a-secure-test-password')==nil)")
test('P0 login failure cannot read protected config',"local r=require'router';method='POST';body='{\"username\":\"admin\",\"password\":\"wrong\"}';ngx.var.uri='/api/login';pcall(r.handle);assert(encoded.code==401);ngx.var.cookie_session_id='login_fail:'..ngx.var.remote_addr;method='GET';ngx.var.uri='/api/read-file';query={file='waf.conf'};pcall(r.handle);assert(encoded.code==401)")
test('P1 low-rate CC never accumulates across windows',"local w=require'waf':new();for i=1,600 do clock=1000+i;assert(not w:isCCAttack(false)) end")
test('P1 burst CC expires at window boundary',"local w=require'waf':new();for i=1,100 do assert(not w:isCCAttack(false)) end;assert(w:isCCAttack(false));clock=1030;assert(not w:isCCAttack(false))")
test('P1 CC 计数失败时继续规则检测且不累计违规',r'''
local W=require'waf'
local messages={}
local oldlog=ngx.log
ngx.log=function(level,...) if level==ngx.WARN then messages[#messages+1]=table.concat({...}) end end
local w=W:new()
local checked=false
w.attack=function() checked=true end
w.isBigRequest=function() return false end
w.recordCCViolation=function() error('计数失败不应累计违规') end
ngx.var.uri='/api/items'
ngx.var.request_uri='/api/items?private=hidden'
ngx.shared.nova_waf.fail=true
local ok,err=pcall(w.process,w)
ngx.log=oldlog
assert(ok and checked and not page, tostring(err))
local log=table.concat(messages)
for _,field in ipairs({'CC counter unavailable','no memory','key=ccw:203.0.113.9','request_id=test','limit=100','seconds=30','host=app.example','method=GET','/api/items'}) do
    assert(log:find(field,1,true),field)
end
assert(not log:find('hidden',1,true))
ngx.shared.nova_waf.fail=false
w.cache.cacheFixedIncr=function() return 'bad' end
assert(not w:isCCAttack(true))
method='POST'
assert(not w:isCCAttack(true))
''')
test('P1 CC 第 101 次请求返回 429 并节流记录超限现场',r'''
local W=require'waf'
local oldlog=ngx.log
local logs={}
ngx.log=function(level,...) if level==ngx.WARN then logs[#logs+1]=table.concat({...}) end end
local function request()
    local w=W:new()
    w.attack=function() end
    w.isBigRequest=function() return false end
    w.recordRequest=function() end
    w.count={addReqCount=function() end,addReqDenyCount=function() end,addAttackCount=function() end}
    return pcall(w.process,w)
end
ngx.shared.nova_waf:set('ccw:203.0.113.9',99,30)
local pass=request()
local ok,e=request()
local again,e2=request()
ngx.log=oldlog
assert(pass and not ok and e.exit==429 and not again and e2.exit==429)
assert(#logs==1 and logs[1]:find('count=101 limit=100 seconds=30',1,true))
assert(logs[1]:find('request_id=test',1,true) and logs[1]:find('key=ccw:203.0.113.9',1,true))
''')
test('P1 challenge-passed CC uses independent fixed window',"local w=require'waf':new();for i=1,600 do assert(not w:isCCAttack(true)) end;assert(w:isCCAttack(true));clock=1030;assert(not w:isCCAttack(true))")
test('P1 challenge-passed cookie does not amplify POST CC quota',"method='POST';local w=require'waf':new();for i=1,100 do assert(not w:isCCAttack(true)) end;assert(w:isCCAttack(true))")

test('P1 微信浏览器静态资源与显式子资源不触发行为拦截',r'''
local W=require'waf'
local cases={
    {'/getstock/assets/index-rVEkdcaA.js','script','GET'},
    {'/getstock/assets/index-rVEkdcaA.js',nil,'GET'},
    {'/getstock/assets/index.JS?v=1',nil,'GET'},
    {'/getstock/assets/app.css','style','GET'},
    {'/getstock/assets/logo.png','image','GET'},
    {'/getstock/assets/app.woff2','font','GET'},
    {'/getstock/resource','script','GET'},
    {'/getstock/resource','image','GET'},
    {'/getstock/api/data','empty','GET'},
    {'/getstock/api/data','empty','POST'},
}
for _,mode in ipairs({'protection','monitor'}) do
    for _,c in ipairs(cases) do
        reset()
        WAF_CONFIG.mode=mode;WAF_CONFIG.statistics='on'
        WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0
        ngx.var.remote_addr='61.242.135.84';ngx.var.host='wechat.etggc.com'
        ngx.var.server_protocol='HTTP/2.0';ngx.var.request_uri=c[1];ngx.var.uri=c[1]:match('^[^?]+')
        method=c[3];ngx.var.request_method=method
        headers={
            ['user-agent']='Mozilla/5.0 (iPhone; CPU iPhone OS 27_2_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 MicroMessenger/8.0.81(0x18005134) NetType/WIFI Language/zh_CN',
            accept='*/*',['accept-language']='zh-CN,zh-Hans;q=0.9',
            ['accept-encoding']='gzip, deflate, br, zstd',host='wechat.etggc.com',
            origin='https://wechat.etggc.com',referer='https://wechat.etggc.com/getstock/',
            ['sec-fetch-site']='same-origin',['sec-fetch-mode']='cors',['sec-fetch-dest']=c[2],
            priority='u=1, i',
        }
        local w=W:new()
        local verdict,score,reasons=w:behaviorVerdict()
        assert(verdict==nil and score==0 and #reasons==0,c[1])
        w:process()
        assert(page==nil and (encoded==nil or encoded.attack_type~='Behavior Detection'),c[1])
        assert((ngx.shared.nova_waf_count:get('count_reqDenyCount') or 0)==0,c[1])
        assert((ngx.shared.nova_waf_count:get('count_attack_behavior_total') or 0)==0,c[1])
        assert(ngx.shared.nova_waf_count:get('count_reqCount')==1,c[1])
    end
end
''')
test('P1 小程序 API 身份校验与页面导航行为检测仍生效',r'''
local W=require'waf'
for _,m in ipairs({'GET','POST'}) do
    reset();method=m
    WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0
    ngx.var.uri='/api/orders';ngx.var.request_uri=ngx.var.uri
    headers={['user-agent']='Mozilla/5.0 MicroMessenger/8.0.81',accept='application/json'}
    local verdict,score,reasons=W:new():behaviorVerdict()
    assert(verdict=='challenge' and score==0 and reasons[1]=='official-ua-mismatch')
    local ok,e=pcall(function()W:new():process()end)
    assert(not ok and e.exit==403)
end
for _,dest in ipairs({'document','iframe','frame'}) do
    reset()
    WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0
    ngx.var.uri='/getstock/';ngx.var.request_uri=ngx.var.uri
    headers={['user-agent']='Mozilla/5.0 MicroMessenger/8.0.81',accept='text/html',
        ['sec-fetch-mode']='navigate',['sec-fetch-dest']=dest}
    local verdict,score=W:new():behaviorVerdict()
    assert(verdict=='challenge' and score>0,dest)
end
''')
test('P1 微信静态资源仍受 CC 限流保护',r'''
WAF_CONFIG.statistics='on';WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto'
WAF_CONFIG.cc_limit=1
ngx.var.request_method='GET'
ngx.var.uri='/getstock/assets/app.js';ngx.var.request_uri=ngx.var.uri
headers={['user-agent']='Mozilla/5.0 MicroMessenger/8.0.81',accept='*/*',['sec-fetch-dest']='script'}
local W=require'waf'
W:new():process()
local ok,e=pcall(function()W:new():process()end)
assert(not ok and e.exit==429 and encoded.attack_type=='CC Attack')
assert(ngx.shared.nova_waf_count:get('count_reqDenyCount')==1)
assert((ngx.shared.nova_waf_count:get('count_attack_behavior_total') or 0)==0)
''')
test('P1 微信静态资源查询中的 SQL 注入仍被规则拦截',r'''
WAF_CONFIG.statistics='on';WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto'
ngx.var.request_method='GET'
ngx.var.uri='/getstock/assets/app.js';ngx.var.args='q=UNION%20SELECT'
ngx.var.request_uri=ngx.var.uri..'?'..ngx.var.args
headers={['user-agent']='Mozilla/5.0 MicroMessenger/8.0.81',accept='*/*',['sec-fetch-dest']='script'}
local raw=assert(require'rule_loader'.read(ROOT..'rules/sqli.lua'))
RULE_FILES.sqli={name=raw.name,positions={'uri'},rules=raw.rules}
local ok,e=pcall(function()require'waf':new():process()end)
assert(not ok and e.exit==403 and encoded.attack_type:find('Sql Injection',1,true))
assert(ngx.shared.nova_waf_count:get('count_reqDenyCount')==1)
assert((ngx.shared.nova_waf_count:get('count_attack_behavior_total') or 0)==0)
''')
test('P1 IPv6 representations share normalized CC and block keys',"local W=require'waf';ngx.var.remote_addr='2001:db8::1';local w1=W:new();for i=1,60 do assert(not w1:isCCAttack(false)) end;ngx.var.remote_addr='2001:0db8:0:0:0:0:0:1';local w2=W:new();for i=1,40 do assert(not w2:isCCAttack(false)) end;assert(w2:isCCAttack(false));ngx.var.remote_addr='2001:DB8::1';local w3=W:new();w3:blockIp(1);assert(w1:isBlockedIp() and w2:isBlockedIp())")
test('P1 alipay host client qualifies only with its mandatory headers',"WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0;local W=require'waf';ngx.var.uri='/x';headers={['user-agent']='Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 Chrome/126 AlipayClient/10.5.60',['referer']='https://render.alipay.com/x',accept='application/json',['accept-language']='zh-CN'};local _,_,o1=W:new():behaviorScore();headers.accept=nil;local _,_,o2=W:new():behaviorScore();assert(o1==true and o2~=true)")
test('P1 mini-program exemption needs appid, accept-encoding and no fetch metadata',"WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0;local W=require'waf';ngx.var.uri='/x';headers={['user-agent']='Mozilla/5.0 (Linux; Android 12; PLR-AL00 Build/HUAWEIPLR-AL00; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/146.0.7680.178 Mobile Safari/537.36 XWEB/1460265 MMWEBSDK/20250205 MMWEBID/3489 wxwork/5.0.16.87754 MicroMessenger/8.0.28.48(0x28001c30) MiniProgramEnv/android Luggage/3.2.1.c3e3571c NetType/WIFI Language/zh_CN ABI/arm64',['referer']='https://servicewechat.com/test-mini-program/1/page-frame.html',appid='test-mini-program',['accept-encoding']='gzip,compress,br,deflate',accept='application/json',['accept-language']='zh-CN'};local Q;Q=function() local _,_,o=W:new():behaviorScore();return o==true end;headers.appid=nil;assert(not Q());headers.appid='wx1';headers['accept-encoding']=nil;assert(not Q());headers['accept-encoding']='gzip';headers['sec-fetch-mode']='cors';assert(not Q())")
test('P1 mini-program exemption requires an anchored official referer',"WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0;local W=require'waf';ngx.var.uri='/x';headers={['user-agent']='Mozilla/5.0 (Linux; Android 12; PLR-AL00 Build/HUAWEIPLR-AL00; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/146.0.7680.178 Mobile Safari/537.36 XWEB/1460265 MMWEBSDK/20250205 MMWEBID/3489 wxwork/5.0.16.87754 MicroMessenger/8.0.28.48(0x28001c30) MiniProgramEnv/android Luggage/3.2.1.c3e3571c NetType/WIFI Language/zh_CN ABI/arm64',['referer']='https://servicewechat.com/test-mini-program/1/page-frame.html',appid='test-mini-program',['accept-encoding']='gzip,compress,br,deflate',accept='application/json',['accept-language']='zh-CN'};local Q;Q=function() local _,_,o=W:new():behaviorScore();return o==true end;local R;R=function(v) headers['referer']=v;return Q() end;assert(R('https://servicewechat.com/wx1/page-frame.html'));assert(R('https://www.mp.weixin.qq.com/s/x'));assert(not R('https://servicewechat.com.evil.test/page-frame.html'));assert(not R('https://servicewechat.com@evil.test/x'));assert(not R('http://servicewechat.com/wx1/page-frame.html'));assert(not R('https://evil.test/?u=https://servicewechat.com/x'))")
test('P1 forging mini-program UA cannot lower the challenge threshold',"WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0;local W=require'waf';ngx.var.uri='/x';headers={['user-agent']='Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 Chrome/146 wxwork/5.0.16 MicroMessenger/8.0.28 MiniProgramEnv/android',['accept-encoding']='gzip,br',['accept-language']='zh-CN',['sec-ch-ua']='Chromium';appid='wx1'};local Q;Q=function() local _,_,o=W:new():behaviorScore();return o==true end;assert(not Q());assert(W:new():behaviorVerdict()~=nil)")
test('P1 小程序生产报文在阈值9下兼容可选协商头和并发请求',MINI_PROGRAM_REQUEST+r'''
for _,mode in ipairs({'protection','monitor'}) do
    for _,m in ipairs({'GET','POST'}) do
        for _,optional in ipairs({{}, {accept='application/json'}, {['accept-language']='zh-CN'},
            {accept='application/json',['accept-language']='zh-CN'}, {accept='',['accept-language']=''}}) do
            reset();method=m;mini_request();WAF_CONFIG.mode=mode
            WAF_CONFIG.behavior_block_score=1
            for k,v in pairs(optional) do headers[k]=v end
            ngx.shared.nova_waf:set('beh:125.125.100.120','999.980|20.0|6',180)
            for i=1,12 do
                local w=W:new()
                local score,reasons,official=w:behaviorScore()
                assert(score==0 and #reasons==0 and official==true)
                assert(w:behaviorVerdict()==nil)
                w:process()
                assert(page==nil and (encoded==nil or encoded.attack_type~='Behavior Detection'))
                clock=clock+0.02
            end
            assert((ngx.shared.nova_waf_count:get('count_reqDenyCount') or 0)==0)
            assert((ngx.shared.nova_waf_count:get('count_attack_behavior_total') or 0)==0)
        end
    end
end
''')
test('P1 小程序可选协商头不放宽必要宿主特征校验',MINI_PROGRAM_REQUEST+r'''
local invalid={
    {'referer',false}, {'referer','https://servicewechat.com.evil.test/x'},
    {'referer','https://servicewechat.com@evil.test/x'}, {'referer','http://servicewechat.com/x'},
    {'referer','https://evil.test/?u=https://servicewechat.com/x'},
    {'appid',false}, {'appid',''}, {'accept-encoding',false}, {'accept-encoding',''},
    {'user-agent','Mozilla/5.0 Chrome/146'},
    {'sec-fetch-mode','cors'}, {'sec-fetch-dest','empty'}, {'sec-fetch-site','same-origin'},
}
for _,c in ipairs(invalid) do
    reset();mini_request();headers[c[1]]=c[2] or nil
    local _,_,official=W:new():behaviorScore()
    assert(official~=true,c[1]..'='..tostring(c[2]))
    if c[1]~='user-agent' and not c[1]:find('sec-fetch-',1,true) then
        headers.accept='application/json'
        assert(W:new():behaviorVerdict()=='challenge')
        local ok,e=pcall(function()W:new():process()end)
        assert(not ok and e.exit==403)
    end
end
''')
test('P1 非导航 API 不累计导航时序分且真实导航仍触发阈值9',MINI_PROGRAM_REQUEST+r'''
mini_request();headers.referer='https://pos.etggc.com/'
ngx.shared.nova_waf:set('beh:125.125.100.120','999.980|20.0|6',180)
for i=1,12 do
    local verdict,score,reasons=W:new():behaviorVerdict()
    assert(verdict==nil and score==8)
    for _,reason in ipairs(reasons) do
        assert(reason~='rapid-repeat' and reason~='regular-timing' and reason~='cold-navigation')
    end
    clock=clock+0.02
end
reset();mini_request()
headers={['user-agent']='Mozilla/5.0 Chrome/146',accept='text/html',
    ['sec-fetch-mode']='navigate',['sec-fetch-dest']='document'}
ngx.var.uri='/page';ngx.var.request_uri='/page'
ngx.shared.nova_waf:set('beh:125.125.100.120','999.980|20.0|2',180)
local verdict,score,reasons=W:new():behaviorVerdict()
local rapid,regular=false,false
for _,reason in ipairs(reasons) do
    rapid=rapid or reason=='rapid-repeat';regular=regular or reason=='regular-timing'
end
assert(verdict=='challenge' and score==9 and rapid and regular)
''')
test('P1 小程序行为兼容不绕过 CC 和 SQL 注入拦截',MINI_PROGRAM_REQUEST+r'''
mini_request();WAF_CONFIG.cc_limit=1
W:new():process()
local ok,e=pcall(function()W:new():process()end)
assert(not ok and e.exit==429 and encoded.attack_type=='CC Attack')
assert(ngx.shared.nova_waf_count:get('count_reqDenyCount')==1)
reset();mini_request()
ngx.var.args='q=UNION%20SELECT';ngx.var.request_uri=ngx.var.uri..'?'..ngx.var.args
local raw=assert(require'rule_loader'.read(ROOT..'rules/sqli.lua'))
RULE_FILES.sqli={name=raw.name,positions={'uri'},rules=raw.rules}
ok,e=pcall(function()W:new():process()end)
assert(not ok and e.exit==403 and encoded.attack_type:find('Sql Injection',1,true))
assert(ngx.shared.nova_waf_count:get('count_reqDenyCount')==1)
assert((ngx.shared.nova_waf_count:get('count_attack_behavior_total') or 0)==0)
''')
test('P1 complete mini-program client is exempt from behavior scoring',"WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0;local W=require'waf';ngx.var.uri='/saleAideServerNew/api/memberDetail/memberDetailHandleMiniP';headers={['user-agent']='Mozilla/5.0 (Linux; Android 12; PLR-AL00 Build/HUAWEIPLR-AL00; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/146.0.7680.178 Mobile Safari/537.36 XWEB/1460265 MMWEBSDK/20250205 MMWEBID/3489 wxwork/5.0.16.87754 MicroMessenger/8.0.28.48(0x28001c30) MiniProgramEnv/android Luggage/3.2.1.c3e3571c NetType/WIFI Language/zh_CN ABI/arm64',['referer']='https://servicewechat.com/test-mini-program/1/page-frame.html',appid='test-mini-program',['accept-encoding']='gzip,compress,br,deflate',accept='application/json',['accept-language']='zh-CN'};local s,r,official=W:new():behaviorScore();assert(official==true and s==0 and #r==0);for i=1,3 do assert(W:new():behaviorVerdict()==nil) end;reset();WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=0;local W=require'waf';ngx.var.uri='/saleAideServerNew/api/memberDetail/memberDetailHandleMiniP';headers={['user-agent']='Mozilla/5.0 (Linux; Android 12; PLR-AL00 Build/HUAWEIPLR-AL00; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/146.0.7680.178 Mobile Safari/537.36 XWEB/1460265 MMWEBSDK/20250205 MMWEBID/3489 wxwork/5.0.16.87754 MicroMessenger/8.0.28.48(0x28001c30) MiniProgramEnv/android Luggage/3.2.1.c3e3571c NetType/WIFI Language/zh_CN ABI/arm64',['referer']='https://servicewechat.com/test-mini-program/1/page-frame.html',appid='test-mini-program',['accept-encoding']='gzip,compress,br,deflate',accept='text/html,application/xhtml+xml',['accept-language']='zh_CN'};assert(W:new():behaviorVerdict()==nil)")
test('P1 behavior detection catches curl and Go clients without blocking JSON API or XHR',"WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=2;local W=require'waf';headers={['user-agent']='curl/8.5.0',accept='*/*'};ngx.var.uri='/';for i=1,2 do assert(W:new():behaviorVerdict()==nil) end;local v=W:new():behaviorVerdict();assert(v=='challenge');local ok,e=pcall(function()W:new():process()end);assert(not ok and e.exit==403);local keys=ngx.shared.nova_waf:get_keys();for _,k in ipairs(keys) do assert(not k:find('^chal:')) end;reset();WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=1;headers={['user-agent']='Go-http-client/1.1'};ngx.var.uri='/page';assert(W:new():behaviorVerdict()==nil);assert(W:new():behaviorVerdict()=='challenge');reset();WAF_CONFIG.behavior_defence='on';WAF_CONFIG.cc_challenge='auto';WAF_CONFIG.behavior_sample=1;headers={['user-agent']='curl/8.5.0',accept='application/json'};ngx.var.uri='/api/orders';for i=1,5 do assert(W:new():behaviorVerdict()==nil) end;headers={['user-agent']='curl/8.5.0',accept='*/*',['sec-fetch-dest']='empty'};for i=1,5 do assert(W:new():behaviorVerdict()==nil) end;headers={['user-agent']='curl/8.5.0',accept='*/*'};ngx.var.uri='/app.js';for i=1,5 do assert(W:new():behaviorVerdict()==nil) end")
test('P1 sustained CC violations auto-block across windows without single-window false block',"WAF_CONFIG.cc_block_count=3;WAF_CONFIG.cc_limit=2;WAF_CONFIG.cc_seconds=30;local W=require'waf';for i=1,10 do local w=W:new();pcall(function()w:handleCC('cc','rate')end) end;assert(not W:new():isBlockedIp());clock=1031;pcall(function()W:new():handleCC('cc','rate')end);assert(not W:new():isBlockedIp());clock=1062;pcall(function()W:new():handleCC('cc','rate')end);assert(W:new():isBlockedIp())")
test('P1 proxy_ips cache updates when configuration changes',"local i=require'ip';WAF_CONFIG.trust_proxy='on';WAF_CONFIG.proxy_ips='10.0.0.0/8';ngx.var.remote_addr='10.0.0.1';ngx.var.http_x_forwarded_for='198.51.100.5';assert(i.getClientIP()=='198.51.100.5');WAF_CONFIG.proxy_ips='172.16.0.0/12';assert(i.getClientIP()=='10.0.0.1')")
test('P1 quoted filename text remains ordinary form field',r'''local d=require'decoder';local b='--B\r\nContent-Disposition: form-data; name="filename=x"\r\n\r\n<script>alert(1)</script>\r\n--B--\r\n';local visible,files=d.multipart(b,'multipart/form-data; boundary=B');assert(visible and visible:find('<script>',1,true) and #files==0)''')
test('P1 multipart quoted parameters and separate file scan',r'''local d=require'decoder';local b='--B\r\nContent-Disposition: form-data; name="f"; FILENAME="image;safe.jpg"\r\nContent-Type: image/jpeg\r\n\r\n<?php eval(1); ?>\r\n--B--\r\n';local visible,files=d.multipart(b,'multipart/form-data; BOUNDARY="B"');assert(visible and #files==1 and files[1]:find('<?php',1,true));local raw=assert(require'rule_loader'.read(ROOT..'rules/upload.lua'));RULE_FILES.upload={name=raw.name,positions={'body'},rules=raw.rules};body=b;method='POST';ngx.var.content_type='multipart/form-data; boundary=B';local ok,e=pcall(function()require'waf':new():attack()end);assert(not ok and e.exit==403)''')
test('P1 multipart filename whitespace cannot hide extension',r'''local b='--B\r\nContent-Disposition: form-data; name="f"; filename = "evil.php"\r\n\r\nplain\r\n--B--\r\n';local raw=assert(require'rule_loader'.read(ROOT..'rules/upload.lua'));RULE_FILES.upload={name=raw.name,positions={'body'},rules=raw.rules};body=b;method='POST';ngx.var.content_type='multipart/form-data; boundary=B';local ok,e=pcall(function()require'waf':new():attack()end);assert(not ok and e.exit==403)''')
test('P1 malformed/duplicate multipart fails closed',r'''local d=require'decoder';local b='--B\r\nContent-Disposition: form-data; name="f"; filename="a"; filename="b"\r\n\r\nx\r\n--B--\r\n';assert(d.multipart(b,'multipart/form-data; boundary=B')==nil);assert(d.multipart('bad','multipart/form-data; boundary=B')==nil)''')
test('P1 oversized file is not silently truncated',r'''local d=require'decoder';local b='--B\r\nContent-Disposition: form-data; name="f"; filename="a"\r\n\r\n12345\r\n--B--\r\n';assert(d.multipart(b,'multipart/form-data; boundary=B',4)==nil)''')
test('P1 JSON Unicode escapes reach XSS detection',r'''body='{"value":"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"}';method='POST';ngx.var.content_type='application/json';local raw=assert(require'rule_loader'.read(ROOT..'rules/xss.lua'));RULE_FILES.xss={name=raw.name,positions={'body'},rules=raw.rules};local ok,e=pcall(function()require'waf':new():attack()end);assert(not ok and e.exit==403)''')
test('P1 JSON complexity is bounded',"local s=string.rep('[',18)..'0'..string.rep(']',18);assert(require'decoder'.json_values(s)==nil);assert(require'decoder'.json_values('{bad')==nil)")
test('P1 untrusted CDN and private peers cannot forge IP',"local i=require'ip';WAF_CONFIG.cdn_mode='on';WAF_CONFIG.cdn_header='CF-Connecting-IP';ngx.var.http_cf_connecting_ip='127.0.0.1';assert(i.getClientIP()=='203.0.113.9');WAF_CONFIG.cdn_ips='203.0.113.0/24';assert(i.getClientIP()=='127.0.0.1');ngx.var.remote_addr='10.0.0.1';assert(i.getClientIP()=='10.0.0.1')")
test('P1 provider selection rejects foreign CDN header',"local i=require'ip';WAF_CONFIG.cdn_mode='on';WAF_CONFIG.cdn_ips='203.0.113.0/24';WAF_CONFIG.cdn_header='CF-Connecting-IP';ngx.var.http_ali_cdn_real_ip='127.0.0.1';assert(i.getClientIP()=='203.0.113.9')")
test('P1 XFF strips trusted peers from right',"local i=require'ip';WAF_CONFIG.trust_proxy='on';WAF_CONFIG.proxy_ips='10.0.0.0/8';ngx.var.remote_addr='10.0.0.1';ngx.var.http_x_forwarded_for='127.0.0.1, 198.51.100.9, 10.0.0.2';assert(i.getClientIP()=='198.51.100.9');ngx.var.remote_addr='203.0.113.9';assert(i.getClientIP()=='203.0.113.9')")
test('P1 IPv6 validation and CIDR are strict and supported',"local i=require'ip';assert(i.isValidIPv6('2001:db8::1') and i.isValidIPv6('::ffff:192.0.2.1') and not i.isValidIPv6('1:2:3:4:5:6:7:8:9') and not i.isValidIPv6('1::2::3'));local r=i.parseCidrRange('2001:db8::/32');assert(r and i.isIpInCidrs('2001:db8::abcd',{r}) and not i.isIpInCidrs('2001:db9::1',{r}))")
test('P1 Host never bypasses WAF',"WHITE_HOST_SET['trusted.example']=true;headers.host='trusted.example';local w=require'waf':new();assert(not w:isWhiteHost() and w.host=='app.example')")
test('P1 invalid rule policies fail validation',r'''
local loader=require'rule_loader'
for _,option in ipairs({'action="audti"','confidence=1.5','confidence="unknown"','confidence=0','confidence=4'}) do
    assert(not loader.parse('return {position="body",rules={{pattern="word",name="example",'..option..'}}}'),option)
end
assert(not loader.parse('return {position="uri",rules={{pattern="   ",name="empty"}}}'))
''')
test('P1 rule loader rejects executable code, loops, bytecode',"local r=require'rule_loader';assert(r.parse('if os then REVIEW_MARKER=true end return {rules={}}')==nil);assert(r.parse('while true do end')==nil);assert(r.parse(string.dump(function()return {} end))==nil);assert(REVIEW_MARKER==nil)")
test('P1 rule loader rejects invalid schema and regex',"local r=require'rule_loader';assert(r.parse('return {position=\"bad\",rules={}}')==nil);assert(r.parse('return {position=\"uri\",rules={{pattern=\"[\",name=\"bad\"}}}')==nil)")
test('P1 logger cache has bounded host cardinality',"package.loaded.logger=nil;WAF_CONFIG.log_max_hosts=4;local l=require'logger';local unique={};for i=1,1000 do unique[l:new('host'..i)]=true end;local n=0;for _ in pairs(unique)do n=n+1 end;assert(n<=5);local instance=l:new('x');assert(next(instance.batches)==nil);assert(instance:log(string.rep('x',65537))==false)")
test('P1 logs redact credentials but keep bodies for review',"headers={cookie='session-secret',authorization='Bearer secret',['x-api-key']='secret',accept='text/html'};ngx.var.args='q=1&token=abc';body='username=bob&password=secret';local w=require'waf':new();w:recordRequest('XSS','');assert(encoded.request_data=='username=bob&password=***(6B)' and encoded.query_string=='q=1&token=***(3B)' and encoded.headers.cookie==nil and encoded.headers.authorization==nil and encoded.headers['x-api-key']==nil)")
test('P1 JSON body is redacted and bounded in logs',r'''body='{"user":"bob","password":"s3cr3t","nested":{"access_token":"abcdef"}}';local w=require'waf':new();w:recordRequest('XSS','');assert(encoded.request_data:find('bob',1,true) and encoded.request_data:find('s3cr3t',1,true)==nil and encoded.request_data:find('abcdef',1,true)==nil and encoded.request_data:find('password',1,true))''')
test('P1 JSON audit body respects log_body_limit',r'''WAF_CONFIG.log_body_limit=20;body='{"user":"'..string.rep('a',100)..'","password":"secret"}';local w=require'waf':new();w:recordRequest('XSS','');assert(#encoded.request_data<100 and encoded.request_data:find('secret',1,true)==nil)''')
test('P1 audit body is truncated and binary-safe',r'''body='a\0b'..string.rep('x',50);WAF_CONFIG.log_body_limit=10;local w=require'waf':new();w:recordRequest('XSS','');assert(encoded.request_data:find('\\x00',1,true) and encoded.request_data:find('body truncated',1,true) and #encoded.request_data<200)''')
test('P1 form, multipart, XML and oversized-JSON redaction resist bypasses',r'''body='note=password&password=hunter2&PASSWORD=s3cr3t';local w=require'waf':new();w:recordRequest('XSS','');assert(encoded.request_data:find('hunter2',1,true)==nil and encoded.request_data:find('s3cr3t',1,true)==nil);reset();ngx.var.content_type='multipart/form-data; boundary=B';body='--B\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter2\r\n--B--\r\n';local w2=require'waf':new();w2:recordRequest('XSS','');assert(encoded.request_data:find('hunter2',1,true)==nil);reset();body='<password>hunter2</password><user>bob</user>';local w3=require'waf':new();w3:recordRequest('XSS','');assert(encoded.request_data:find('hunter2',1,true)==nil and encoded.request_data:find('bob',1,true));reset();WAF_CONFIG.log_body_limit=100;body='{"password":"secret","pad":"'..string.rep('y',70000)..'"}';local w4=require'waf':new();w4:recordRequest('XSS','');assert(encoded.request_data:find('secret',1,true)==nil and encoded.request_data:find('password',1,true))''')
test('P1 empty JSON body is not treated as malformed JSON',"body='';ngx.var.content_type='application/json';local ok,e=pcall(function()require'waf':new():attack()end);assert(ok)")
test('P1 audit modes, reasons and metadata isolation',r'''
local W=require'waf'
for _,mode in ipairs({'monitor','protection','off'}) do
    reset();WAF_CONFIG.mode=mode;WAF_CONFIG.statistics='on';WAF_CONFIG.business_audit='on'
    WAF_CONFIG.audit_log_interval=0
    ngx.var.uri='/site/WP-Admin/index.php';ngx.var.request_uri=ngx.var.uri
    ngx.var.http_user_agent='Example';ngx.var.args='customer=private'
    method='POST';ngx.var.request_method=method;body='customer=private';headers={['x-customer']='private'}
    W:new():process()
    local counts=ngx.shared.nova_waf_count
    if mode=='off' then
        assert(not encoded and not counts:get('count_suspicious_requests'))
    else
        assert(encoded.audit_only and encoded.audit_kind=='suspicious' and encoded.audit_reason=='探测路径：wp-admin')
        assert(encoded.user_agent=='Example' and not encoded.headers and not encoded.query_string and not encoded.request_data)
        assert(counts:get('count_suspicious_requests')==1 and not counts:get('count_reqDenyCount'))
        assert(not counts:get('count_attack_vuln_total') and not counts:get('count_attack_cc_total'))
        WAF_CONFIG.suspicious_audit='off';encoded=nil;W:new():process()
        assert(not encoded and counts:get('count_suspicious_requests')==1)
    end
end
''')
test('P1 audit distinguishes ordinary writes, navigation, preflight and sparse clients',r'''
local W=require'waf'
WAF_CONFIG.mode='monitor';WAF_CONFIG.audit_log_interval=0
for _,m in ipairs({'POST','PUT','PATCH','DELETE'}) do
    method=m;body='customer=private';ngx.var.uri='/orders';ngx.var.http_user_agent='Example'
    WAF_CONFIG.business_audit='off';encoded=nil;W:new():process();assert(not encoded,m)
    WAF_CONFIG.business_audit='on';W:new():process()
    assert(encoded.audit_kind=='business' and encoded.audit_only and encoded.http_method==m)
    assert(not encoded.headers and not encoded.user_agent and not encoded.request_data and not encoded.query_string)
end
encoded=nil;method='OPTIONS';W:new():process();assert(not encoded)
method='GET';headers={accept='text/html',['user-agent']='Mozilla/5.0'}
for _,uri in ipairs({'/index.html','/admin','/swagger','/console','/administrator','/.github','/wp-admin-guide'}) do
    ngx.var.uri=uri;W:new():process();assert(not encoded,uri)
end
headers={};ngx.var.uri='/main.js';W:new():process();assert(not encoded)
ngx.var.uri='/';method='HEAD';W:new():process()
assert(encoded.audit_reason:find('非浏览器',1,true) and encoded.audit_kind=='suspicious')
''')
test('P1 audit counts requests before IP and category throttling',r'''
local W=require'waf'
WAF_CONFIG.statistics='on';WAF_CONFIG.business_audit='on';WAF_CONFIG.audit_log_interval=10
local function request(m)
    method=m;ngx.var.request_method=m;encoded=nil;W:new():process();return encoded and encoded.audit_kind
end
assert(request('GET')=='suspicious' and request('POST')=='business')
clock=1009;assert(not request('GET') and not request('POST'))
ngx.var.remote_addr='203.0.113.10';assert(request('GET')=='suspicious')
ngx.var.remote_addr='203.0.113.9';clock=1010;assert(request('GET')=='suspicious')
assert(ngx.shared.nova_waf_count:get('count_suspicious_requests')==4)
assert(ngx.shared.nova_waf_count:get(hourly()..'suspicious_requests')==4)
''')
test('P1 throttled monitor security events never become audits',r'''
local W=require'waf'
for _,event in ipairs({'CC Attack','Behavior Detection'}) do
    reset();WAF_CONFIG.statistics='on';WAF_CONFIG.mode='monitor';WAF_CONFIG.audit_log_interval=0
    if event=='CC Attack' then ngx.shared.nova_waf:set('ccw:203.0.113.9',100,30)
    else WAF_CONFIG.behavior_defence='on';WAF_CONFIG.behavior_sample=0;WAF_CONFIG.cc_challenge='auto' end
    W:new():process();assert(encoded.attack_type==event)
    encoded=nil;W:new():process()
    assert(not encoded and not ngx.shared.nova_waf_count:get('count_suspicious_requests'))
end
''')
test('P1 one audit record per request, no duplicate',"body='UNION SELECT';method='POST';local raw=assert(require'rule_loader'.read(ROOT..'rules/sqli.lua'));RULE_FILES.sqli={name=raw.name,positions={'body'},rules=raw.rules};local w=require'waf':new();local records={};local record=w.recordRequest;w.recordRequest=function(self,r,b) records[#records+1]=r;return record(self,r,b) end;local ok,e=pcall(function()w:attack()end);assert(not ok and e.exit==403);assert(#records==1 and records[1]:find('Sql Injection',1,true))")
test('P2 Content-Length and chunked reads are bounded',"local r=require'request';ngx.var.content_length='5';body='12345';assert(r.readBody(4)==nil);ngx.var.content_length=nil;assert(r.readBody(4)==nil);assert(r.readBody(5)=='12345')")
test('P2 challenge denial is counted before terminating exit',"WAF_CONFIG.cc_challenge='js';headers.accept='text/html';local w=require'waf':new();local denied,attacks=0,0;local ok,e=pcall(function()w.count={addChallengeCount=function()end,addReqDenyCount=function()denied=denied+1 end,addAttackCount=function()attacks=attacks+1 end};w:handleCC('cc','limit')end);assert(not ok and e.exit==403 and denied==1 and attacks==1)")
test('P2 non-navigation CC denial is counted once',"local w=require'waf':new();local denied=0;w.count={addReqDenyCount=function()denied=denied+1 end,addAttackCount=function()end};local ok,e=pcall(function()w:handleCC('cc','limit')end);assert(not ok and e.exit==429 and denied==1)")
test('P2 重复访问同一 IP 不会耗尽默认动态键配额',r'''
WAF_CONFIG.statistics='on'
local c=require'count':new()
local counts=ngx.shared.nova_waf_count
for i=1,204800 do c:addReqCount('203.0.113.9') end
assert(counts:get('__dyn_count_ip_')==1)
assert(counts:get('count_reqCount')==204800)
assert(counts:get('count_ip_203.0.113.9')==204800)
assert(counts:get(hourly()..'ip_203.0.113.9')==204800)
assert(not counts:get('count_ip_overflow') and not counts:get(hourly()..'ip_overflow'))
''')
test('P2 各动态统计维度按实际存储前缀识别已有键',r'''
WAF_CONFIG.statistics='on';WAF_CONFIG.max_dynamic_keys=16
ngx.var.http_referer='https://ref.example/path'
local c=require'count':new()
local counts=ngx.shared.nova_waf_count
for i=1,64 do
    c:addReqCount('203.0.113.9')
    c:addAttackCount('SQL Injection','203.0.113.9','app.example','/')
    c:addAttackCount('CC Attack','203.0.113.9','app.example','/')
end
for _,item in ipairs({
    {'host_','app.example',64}, {'referer_','ref.example',64}, {'ip_','203.0.113.9',64},
    {'vuln_ip_','203.0.113.9',64}, {'cc_ip_','203.0.113.9',64},
    {'attacker_ip_','203.0.113.9',128}, {'attack_host_','app.example',128},
}) do
    local prefix,value,total=unpack(item)
    assert(counts:get('__dyn_count_'..prefix)==1,prefix)
    assert(counts:get('count_'..prefix..value)==total,prefix)
    assert(counts:get(hourly()..prefix..value)==total,prefix)
    assert(not counts:get('count_'..prefix..'overflow'),prefix)
    assert(not counts:get(hourly()..prefix..'overflow'),prefix)
end
''')
test('P2 动态键配额满后仅新 IP 进入 overflow，已有 IP 继续计数',r'''
WAF_CONFIG.statistics='on';WAF_CONFIG.max_dynamic_keys=16
local c=require'count':new()
local counts=ngx.shared.nova_waf_count
for i=1,16 do c:addReqCount('203.0.113.'..i) end
assert(counts:get('__dyn_count_ip_')==16 and not counts:get('count_ip_overflow'))
c:addReqCount('203.0.113.17')
assert(not counts:get('count_ip_203.0.113.17'))
assert(counts:get('count_ip_overflow')==1 and counts:get(hourly()..'ip_overflow')==1)
-- 小时键清理后仍应通过总计键识别已记录的 IP，不重复占用配额。
counts:delete(hourly()..'ip_203.0.113.1')
require'count':new():addReqCount('203.0.113.1')
assert(counts:get('count_ip_203.0.113.1')==2 and counts:get(hourly()..'ip_203.0.113.1')==1)
assert(counts:get('__dyn_count_ip_')==16)
assert(counts:get('count_ip_overflow')==1 and counts:get(hourly()..'ip_overflow')==1)
''')
test('P2 classification ignores URI and distinguishes NoSQL',"local c=require'count';local _,key,_,cc=c.classifyAttack('XSS - Script Tag Injection','/account');assert(key=='xss' and not cc);_,key=c.classifyAttack('NoSQL Injection','/');assert(key=='nosql')")
test('P2 active session is refreshed before response exit',"WAF_CONFIG.admin_password_hash=TEST_HASH;local a=require'auth';local id=a.authenticate('admin','a-secure-test-password');ngx.var.cookie_session_id=id;clock=4500;ngx.var.uri='/api/read-file';query={file='waf.conf'};pcall(require'router'.handle);assert(encoded.code==200);clock=5000;assert(a.validateSession())")
test('P2 decoding boundary and binary string equality',r'''local d=require'decoder';assert(d.unescape('hello',1)=='hello');assert(d.unescape('%3c',1)=='<');assert(d.unescape('%253c',1)==nil);assert(d.unescape('a\0\255',1)=='a\0\255');assert(d.unescape('hello',0)==nil)''')
test('P2 monitor detects without denial or exit',"WAF_CONFIG.mode='monitor';WAF_CONFIG.statistics='on';WAF_CONFIG.cc_defence='off';body='UNION SELECT';method='POST';local r=assert(require'rule_loader'.read(ROOT..'rules/sqli.lua'));RULE_FILES.sqli={name=r.name,positions={'body'},rules=r.rules};require'waf':new():process();assert((ngx.shared.nova_waf_count:get('count_attack_vuln_total') or 0)>0);assert((ngx.shared.nova_waf_count:get('count_reqDenyCount') or 0)==0)")
test('P2 failed body read does not silently become empty',"body=nil;body_file='/tmp/nonexistent-waf-body-file';local b,e=require'request'.readBody(4);assert(b==nil and e)")
# Init in the isolated VM; directory creation is stubbed, but configuration/rules use real files.
execute("dofile(ROOT..'init.lua')")
L.globals().RULE_NAMES = table(sorted(p.stem for p in (ROOT/'rules').glob('*.lua')))
ALL_RULES = r'''
local W=require'waf'
WAF_CONFIG.statistics='on';WAF_CONFIG.possibly_count=2;WAF_CONFIG.audit_log_interval=0
load_rules()
assert(#RULE_NAMES>0)
for _,key in ipairs(RULE_NAMES) do assert(RULE_FILES[key] and #RULE_FILES[key].rules>0,key) end
local counts=ngx.shared.nova_waf_count
local function request(uri,data,media,h,verb)
    encoded=nil;page=nil;body=data or '';headers=h or {accept='application/json'}
    method=verb or (data and 'POST' or 'GET');ngx.var.request_method=method
    ngx.var.request_uri=uri;ngx.var.uri=uri:match('^[^?]+');ngx.var.args=uri:match('%?(.*)')
    ngx.var.http_user_agent=headers['user-agent'];ngx.var.content_type=media
    local w=W:new();local ok,err=pcall(w.process,w)
    if not ok then
        if type(err)~='table' or not err.exit then error(err) end
        return err.exit
    end
    return 200
end
'''
# Build small container fixtures without requiring external document libraries or private workbooks.
def office_container(part):
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, 'w') as bundle:
        for name, text in [('[Content_Types].xml', '<Types/>'), (part, '<document/>')]:
            bundle.writestr(zipfile.ZipInfo(name), text)
    return stream.getvalue()


def compound_container():
    data = bytearray(1536)
    data[:8] = bytes.fromhex('d0cf11e0a1b11ae1')
    struct.pack_into('<5H', data, 24, 62, 3, 65534, 9, 6)
    struct.pack_into('<II', data, 44, 1, 0)
    struct.pack_into('<I', data, 76, 1)
    data[512:532] = 'Root Entry'.encode('utf-16le')
    struct.pack_into('<HBB', data, 576, 22, 5, 1)
    struct.pack_into('<II', data, 1024, 0xfffffffe, 0xfffffffd)
    return bytes(data)


pdf_header = b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n'
pdf = pdf_header + b'xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 1 >>\nstartxref\n%d\n%%%%EOF\n' % len(pdf_header)
L.globals().DOCUMENTS = table([
    ['xls', 'application/vnd.ms-excel', compound_container()],
    ['xlsx', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', office_container('xl/workbook.xml')],
    ['docx', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', office_container('word/document.xml')],
    ['pptx', 'application/vnd.openxmlformats-officedocument.presentationml.presentation', office_container('ppt/presentation.xml')],
    ['pdf', 'application/pdf', pdf],
])
test('P1 binary documents share raw and multipart file handling',ALL_RULES+r'''
local multipart='multipart/form-data; boundary=B'
for _,doc in ipairs(DOCUMENTS) do
    local ext,media,bytes=unpack(doc)
    local form='--B\r\nContent-Disposition: form-data; name="file"; filename="report.'..ext..'"\r\nContent-Type: '..media..'\r\n\r\n'..bytes..'\r\n--B--\r\n'
    WAF_CONFIG.file_scan_max_size=#bytes
    assert(request('/upload',bytes,media)==200 and not encoded,ext)
    assert(request('/upload',bytes,'APPLICATION/OCTET-STREAM ; name=report',nil,'PUT')==200 and not encoded,ext)
    assert(request('/upload',form,multipart)==200 and not encoded,ext)
    WAF_CONFIG.file_scan_max_size=#bytes-1
    assert(request('/upload',bytes,media,nil,'PATCH')==413 and encoded.attack_type=='File scan limit',ext)
    assert(encoded.request_data:find('upload body omitted',1,true))
    assert(request('/upload',form,multipart)==413,ext)
    WAF_CONFIG.mode='monitor'
    assert(request('/upload',bytes,'application/octet-stream')==200 and encoded.attack_type=='File scan limit',ext)
    assert(request('/upload',form,multipart)==200 and encoded.attack_type=='File scan limit',ext)
    WAF_CONFIG.mode='protection'
end
assert(not counts:get('count_attack_vuln_total') and not counts:get('count_rule_hits'))
''')
test('P1 binary classification keeps text and request metadata checks',ALL_RULES+r'''
local decoder=require'decoder'
for _,doc in ipairs(DOCUMENTS) do
    local ext,media,bytes=unpack(doc)
    assert(not decoder.is_binary_upload(bytes:sub(1,12),media),ext)
    assert(not decoder.is_binary_upload(bytes,'application/json'),ext)
    assert(not decoder.is_binary_upload('normal text',media),ext)
end
assert(not decoder.is_binary_upload(DOCUMENTS[2][3],DOCUMENTS[3][2]))
assert(request('/import.xls','<script>test</script>','application/vnd.ms-excel')==403)
assert(encoded.rule_match.family=='XSS' and encoded.rule_match.position=='body')
local bytes=DOCUMENTS[1][3]
assert(request('/config.json',bytes,'application/octet-stream')==403)
assert(encoded.rule_match.position=='uri' and encoded.request_data:find('upload body omitted',1,true))
assert(request('/upload',bytes,'application/vnd.ms-excel',{['user-agent']='-'})==403)
assert(encoded.rule_match.position=='user-agent')
''')
test('P1 raw document bytes reach upload rules without text decoding',ALL_RULES+r'''
local header={['content-disposition']='attachment; filename = "report.php"'}
assert(request('/upload',DOCUMENTS[1][3],'application/octet-stream',header)==403)
assert(encoded.rule_match.family=='File Upload' and encoded.rule_match.position=='body')
local bytes=DOCUMENTS[1][3]
local marker='raw%20marker'
RULE_FILES.upload.rules[#RULE_FILES.upload.rules+1]={pattern=marker,name='Test document marker',confidence=2}
assert(request('/upload',bytes:sub(1,-#marker-1)..marker,'application/vnd.ms-excel')==403)
assert(encoded.rule_match.position=='file' and encoded.rule_match.family=='File Upload')
assert(not encoded.request_data:find(marker,1,true))
''')
test('P1 all rules accept common application data without scoring',ALL_RULES+r'''
for _,uri in ipairs({'/home/index','/api/home/banner','/tmp/report.pdf','/releases/v1.1',
    '/api/order_list','/v3/api-docs-preview','/swagger-ui-guide','/static/config.jsonp'}) do
    assert(request(uri)==200 and not encoded,uri)
end
for _,endpoint in ipairs({'health','healthcheck','info'}) do
    assert(request('/actuator/'..endpoint,nil,nil,{})==200 and not encoded,endpoint)
end
local data='{"version":"1.0.1","stats":"daily","info":{"order_list":["save","monitor"]},"last_update":"today","user_view":"summary"}'
assert(request('/orders',data,'application/json')==200 and not encoded)
assert(request('/notify','email=dev_team@company.internal','application/x-www-form-urlencoded')==200 and not encoded)
assert(not counts:get('count_rule_hits') and not counts:get('count_attack_vuln_total'))
''')
test('P1 legitimate corpus through full request processing',ALL_RULES+r'''
local corpus=require'test_payloads'
for _,key in ipairs(RULE_NAMES) do
    for _,sample in ipairs(corpus[key].legitimate) do
        local payload=sample.payload
        local uri,data,media,h='/',nil,nil,{accept='application/json'}
        if sample.pos=='uri' then uri=payload:sub(1,1)=='/' and payload or '/?'..payload
        elseif sample.pos=='body' then
            data=payload
            if payload:sub(1,1)=='{' then media='application/json' end
        else h[sample.pos]=payload end
        local status=request(uri,data,media,h)
        assert(status==200 and (not encoded or encoded.audit_only),key..': '..sample.note..' '..(encoded and encoded.attack_type or status))
    end
end
assert(not counts:get('count_rule_hits') and not counts:get('count_reqDenyCount'))
''')
test('P1 repeated observations never accumulate IP score or attack counts',ALL_RULES+r'''
local cases={
    {'/orders',nil,nil,{['user-agent']='okhttp/4.12',accept='application/json'},'Bot'},
    {'/auth?redirect_uri=https%3A%2F%2Fapp.example%2Fdone',nil,nil,nil,'SSRF'},
    {'/exports/data.zip',nil,nil,nil,'Backup File'},
    {'/form','__VIEWSTATE=example','application/x-www-form-urlencoded',nil,'Deserialization'},
    {'/docs','--B\r\nContent-Disposition: form-data; name="file"; filename="invoice.xml"\r\n\r\n<invoice/>\r\n--B--\r\n','multipart/form-data; boundary=B',nil,'File Upload'},
}
for _,mode in ipairs({'protection','monitor'}) do
    WAF_CONFIG.mode=mode
    for _,c in ipairs(cases) do
        for i=1,3 do
            assert(request(c[1],c[2],c[3],c[4])==200,c[1])
            assert(encoded and encoded.audit_kind=='suspicious' and encoded.action=='audit' and not encoded.request_data,c[1])
            assert(encoded.rule_match.family==c[5] and encoded.audit_reason:find(c[5],1,true),c[1])
        end
    end
end
assert(counts:get('count_suspicious_requests')==#cases*6)
assert(not counts:get('count_attack_vuln_total') and not counts:get('count_rule_hits'))
local w=W:new();assert(not w:isBlockedIp() and not w.cache:cacheGet(w.key_possibly))
WAF_CONFIG.suspicious_audit='off';WAF_CONFIG.business_audit='on'
assert(request('/form','__VIEWSTATE=example','application/x-www-form-urlencoded')==200 and not encoded)
''')
test('P1 observed and scored matches resolve once per request',ALL_RULES+r'''
local uri='/config.json?file=report.log'
local h={['user-agent']='axios/1.7',accept='application/json'}
WAF_CONFIG.mode='monitor'
assert(request(uri,nil,nil,h)==200 and encoded.action=='monitor')
assert(encoded.rule_hits==2 and encoded.rule_match.family=='Backup File' and encoded.rule_match.confidence==3)
assert(encoded.rule_match.position=='uri' and encoded.other_rules[1].family=='Sensitive File Exposure')
assert(counts:get('count_attack_vuln_total')==1 and counts:get('count_rule_hits')==2)
assert(not counts:get('count_suspicious_requests') and not counts:get('count_reqDenyCount'))
WAF_CONFIG.mode='protection'
assert(request(uri,nil,nil,h)==403 and encoded.action=='block')
assert(counts:get('count_attack_vuln_total')==2 and counts:get('count_reqDenyCount')==1)
assert(counts:get(hourly()..'rule_hits')==4)
local oldFiles=require'localFile'.getFiles
require'localFile'.getFiles=function() return {} end
local stats=require'api'.getStats('hour')
require'localFile'.getFiles=oldFiles
assert(stats.rule_hits==4 and stats.vuln_requests==2 and stats.blocked_requests==1)
''')
test('P1 later scoring rule wins over observation in same family',ALL_RULES+r'''
WAF_CONFIG.possibly_count=3
local uri='/files/data.zip?name=note.php~'
assert(request(uri)==200 and encoded.action=='allow' and encoded.rule_match.confidence==2)
assert(request(uri)==403 and encoded.action=='block' and encoded.rule_hits==1)
assert(not counts:get('count_suspicious_requests') and counts:get('count_rule_hits')==2)
''')
test('P2 failed list reload retains old state',"BLACK_IP_SET['203.0.113.9']=true;CURRENT_PATH='/tmp/nonexistent-waf-directory/';assert(not notify_lists_changed());assert(BLACK_IP_SET['203.0.113.9'])")
test('P2 failed configuration transaction rolls back',"local before=WAF_CONFIG;CURRENT_PATH='/tmp/nonexistent-waf-directory/';local ok=reload_waf_transaction();assert(not ok and WAF_CONFIG==before)")
test('P2 config reload broadcasts without executing a shell',"local original=os.execute;os.execute=function()error('shell must not run')end;local ok,err=require'api'.reloadConfig();os.execute=original;assert(ok,err);assert(ngx.shared.nova_waf_publish:get('__waf_config_version'))")
test('P2 exit archive snapshots without deleting hourly keys and retains keys on write failure',"local lf=require'localFile';local oldw=lf.writeFile;local saved={};lf.writeFile=function(path,fn,val)saved[#saved+1]=val;return true end;local c=require'count':new();WAF_CONFIG.statistics='on';local t=os.date('*t',ngx.time());c:Incr('reqCount');c:Incr('reqCount');c:onExitNginx();assert(#saved==1 and saved[1]:find('count_reqCount',1,true) and c.cache:cacheGet(hourly()..'reqCount')~=nil);local n=#saved;c:onExitNginx();assert(#saved==n+1 and saved[#saved]:find('count_reqCount',1,true));lf.writeFile=function()return false end;assert(c:onExitNginx()==false and c.cache:cacheGet(hourly()..'reqCount')~=nil);lf.writeFile=oldw")
test('P2 config validation rejects unsafe values and saves are prevalidated',"assert(not validate_config_content('mode = \"bad\"'));assert(not validate_config_content('mode = \"protection\"\\nblock_time = -1'));assert(not validate_config_content('mode = \"protection\"\\ncc_block_count = -1'));assert(not validate_config_content('mode = \"protection\"\\nattack_log_interval = -1'));assert(validate_config_content('mode = \"protection\"\\nblock_time = 60\\ncc_block_count = 5\\nattack_log_interval = 60\\n'))")
with tempfile.TemporaryDirectory(prefix='waf-test-') as folder:
    L.globals().TEMP = folder.encode()+b'/'
    test('P2 audit configuration validates intervals and switches',r'''
    local mode='mode = "protection"\n'
    for _,s in ipairs({'business_audit=maybe','suspicious_audit=1','audit_log_interval=-1',
        'audit_log_interval=1.5','audit_log_interval=86401'}) do assert(not validate_config_content(mode..s)) end
    assert(validate_config_content(mode..'business_audit=on\nsuspicious_audit=off\naudit_log_interval=0'))
    assert(validate_config_content(mode..'audit_log_interval=86400'))
    ''')
    day = execute('return os.date("%Y-%m-%d",ngx.time())').decode()
    (Path(folder)/day).mkdir()
    test('P2 audit log filters before limit and stats exclude legacy and current audit records',r'''
    local api=require'api';local day=os.date('%Y-%m-%d',ngx.time())
    WAF_CONFIG.log_path=TEMP;WAF_CONFIG.statistics='on'
    local file=assert(io.open(TEMP..day..'/app.example.log','wb'))
    local function save(item,time)
        item.request_time=day..' '..time;file:write(py_encode(item),'\n')
    end
    local W=require'waf';ngx.var.request_method=method;W:new():process();save(encoded,'00:01:00');W:new():process()
    WAF_CONFIG.business_audit='on';method='POST';ngx.var.request_method=method;W:new():process();save(encoded,'00:02:00')
    save({attack_type='Request Audited'},'00:03:00');file:close()
    local stats=api.getStats('day')
    assert(stats.suspicious_requests==2 and stats.total_requests==3 and stats.blocked_requests==0)
    assert(stats.vuln_requests==0 and stats.cc_requests==0 and #stats.recent_attacks==0)
    file=assert(io.open(TEMP..day..'/app.example.log','ab'))
    save({attack_type='Behavior Challenge'},'00:04:00');save({attack_type='CC Attack'},'00:05:00');file:close()
    local function first(kind)
        local rows=api.getLogs('app.example',day,1,kind);assert(#rows==1,kind)
        return require'cjson.safe'.decode(rows[1])
    end
    local row=first('suspicious');assert(row.category_name=='可疑访问' and row.is_attack==false and row.audit_reason)
    assert(first('business').category_name=='业务写入' and first('audit').category_name=='审计留档')
    assert(first('behavior').attack_type=='Behavior Challenge' and first('attack').attack_type=='CC Attack')
    assert(#api.getLogs('app.example',day,10,'audit')==3 and #api.getLogs('app.example',day,10)==5)
    ''')
    test('P2 atomic file replacement and lock contention',"local s=require'file_store';assert(s.withLock(TEMP..'config',function()return s.write(TEMP..'config','one')end));assert(s.withLock(TEMP..'config',function()return s.write(TEMP..'config','two')end));local f=assert(io.open(TEMP..'config'));assert(f:read('*a')=='two');f:close();ngx.shared.dict_locks:add('file:'..TEMP..'config',true,30);assert(not s.withLock(TEMP..'config',function()error('must not enter')end))")

print('\nExisting rule benchmark (PCRE2 adapter):',flush=True)
execute('arg={ROOT}')
execute((ROOT/'tools/test_rule_hit_rate.lua').read_text())
# Existing challenge suite uses its own intentionally non-cryptographic test doubles.
T=LuaRuntime(unpack_returned_tuples=True)
T.globals().arg=T.table_from([str(ROOT)])
# Challenge suite uses its own non-cryptographic stubs; supply deterministic bytes only for this offline runtime.
T.execute("math.randomseed(1); package.preload['resty.random']=function() return {bytes=function(n) local t={} for i=1,n do t[i]=string.char(math.random(0,255)) end return table.concat(t) end} end")
print('\nExisting challenge suite:',flush=True)
T.execute((ROOT/'tools/test_challenge.lua').read_text())
for code in compiled.values(): p.pcre2_code_free_8(code)
print(f'\nSecurity regressions: {passed} passed, {len(failed)} failed')
if failed: raise SystemExit(1)
