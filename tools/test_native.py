#!/usr/bin/env python3
"""Real Nginx/ngx_lua integration checks using an isolated temporary copy.
Example:
 python3 tools/test_native.py --nginx /usr/sbin/nginx \
   --openssl-lib /tmp/waf-openssl/lib --random-lua /tmp/waf-random.lua
Requires nginx with ngx_http_lua + ndk, cjson, lua-resty-core and lua-resty-openssl.
No production configuration or repository business files are written.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
def port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]
def call(base,path,method='GET',data=None,headers=None):
    request_headers={'User-Agent':'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/126.0 Safari/537.36'}
    request_headers.update(headers or {})
    req=urllib.request.Request(base+path,data=data,method=method,headers=request_headers)
    try:
        with urllib.request.urlopen(req,timeout=15) as r:return r.status,r.read(),dict(r.headers)
    except urllib.error.HTTPError as r:return r.code,r.read(),dict(r.headers)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('--nginx',default='/usr/sbin/nginx')
    parser.add_argument('--openssl-lib',required=True)
    parser.add_argument('--random-lua')
    parser.add_argument('--modules',default='/usr/lib/nginx/modules')
    args=parser.parse_args()
    checks=0
    with tempfile.TemporaryDirectory(prefix='waf-native-') as directory:
        base=Path(directory);waf=base/'waf';waf.mkdir()
        for name in ['utils','rules','conf.d']:
            shutil.copytree(ROOT/name,waf/name)
        for name in ['init.lua','waf.lua','header.lua','exit.lua']:
            shutil.copy(ROOT/name,waf/name)
        if args.random_lua:
            (base/'lib/resty').mkdir(parents=True)
            shutil.copy(args.random_lua,base/'lib/resty/random.lua')
        conf=(waf/'conf.d/waf.conf').read_text()
        salt=b'0123456789abcdef';password='a-secure-native-password';rounds=100000
        digest=hashlib.pbkdf2_hmac('sha256',password.encode(),salt,rounds).hex()
        conf=conf.replace('admin_password_hash = ""',f'admin_password_hash = "pbkdf2-sha256${rounds}${salt.hex()}${digest}"')
        conf=conf.replace('e:/website/openresty/logs/waf',str(base/'logs'))
        conf=conf.replace('cc_limit = 100','cc_limit = 10000')
        conf=conf.replace('behavior_defence = "on"','behavior_defence = "off"')
        (waf/'conf.d/waf.conf').write_text(conf)
        (waf/'conf.d/whiteIp').write_text('')
        (waf/'conf.d/blackIp').write_text('')
        (waf/'conf.d/whitehost').write_text('trusted.example\n')
        web_port,admin_port=port(),port()
        while admin_port==web_port:admin_port=port()
        config=f'''
load_module {args.modules}/ndk_http_module.so;
load_module {args.modules}/ngx_http_lua_module.so;
worker_processes 2;
error_log {base}/error.log notice;
pid {base}/nginx.pid;
env WAF_ROOT;
events {{ worker_connections 128; }}
http {{
    access_log off;
    lua_package_path "{waf}/?.lua;{waf}/utils/?.lua;{base}/lib/?.lua;{args.openssl_lib}/?.lua;;";
    lua_shared_dict nova_waf 10m;
    lua_shared_dict nova_waf_keys 64k;
    lua_shared_dict nova_waf_count 2m;
    lua_shared_dict nova_waf_history 32m;
    lua_shared_dict nova_waf_publish 16m;
    lua_shared_dict dict_locks 1m;
    lua_shared_dict sessions 1m;
    init_by_lua_file {waf}/init.lua;
    access_by_lua_file {waf}/waf.lua;
    header_filter_by_lua_file {waf}/header.lua;
    exit_worker_by_lua_file {waf}/exit.lua;
    client_max_body_size 2m;
    client_body_buffer_size 1k;
    client_body_temp_path {base}/body;
    server {{
        listen 127.0.0.1:{web_port}; server_name app.example;
        location / {{ content_by_lua_block {{
            ngx.header['X-Waf-Worker']=ngx.worker.pid(); ngx.header['X-Waf-CC']=WAF_CONFIG.cc_limit;
            ngx.say('upstream-ok');
        }} }}
    }}
    server {{
        listen 127.0.0.1:{admin_port}; server_name localhost;
        access_by_lua_block {{ return }}
        # Test-only, loopback fixture endpoints; never include in production.
        location = /_test/reset {{ content_by_lua_block {{
            ngx.shared.nova_waf:flush_all(); ngx.shared.nova_waf_count:flush_all();
            ngx.shared.sessions:flush_all(); ngx.say('reset');
        }} }}
        location = /_test/deny {{ content_by_lua_block {{ ngx.say(ngx.shared.nova_waf_count:get('count_reqDenyCount') or 0) }} }}
        location = /_test/cc {{ content_by_lua_block {{
            ngx.shared.nova_waf:set('ccw:127.0.0.1',10001,30);ngx.say('set');
        }} }}
        location = /_test/failreload {{ content_by_lua_block {{
            local before=WAF_CONFIG;local old=CURRENT_PATH;CURRENT_PATH='/tmp/no-such-waf-config/';
            local ok=reload_waf_transaction();CURRENT_PATH=old;
            ngx.say(tostring(not ok and WAF_CONFIG==before));
        }} }}
        location /api/ {{ content_by_lua_block {{ require('utils.router').handle() }} }}
    }}
}}
'''
        (base/'nginx.conf').write_text(config)
        env=os.environ.copy();env['WAF_ROOT']=str(waf)+'/'
        command=[args.nginx,'-p',str(base)+'/', '-c','nginx.conf']
        subprocess.run(command+['-t'],env=env,check=True)
        subprocess.run(command,env=env,check=True)
        web=f'http://127.0.0.1:{web_port}';admin=f'http://127.0.0.1:{admin_port}'
        def check(name,condition):
            nonlocal checks
            assert condition,name
            checks+=1;print('[PASS]',name,flush=True)
        def reset():assert call(admin,'/_test/reset')[0]==200
        try:
            for _ in range(50):
                try:
                    if call(web,'/')[0]==200:break
                except OSError:time.sleep(.1)
            reset()
            check('normal upstream request',call(web,'/')[0]==200)
            status,_,_=call(admin,'/api/login','POST',json.dumps({'username':'admin','password':'wrong'}).encode(),{'Content-Type':'application/json'})
            check('failed login',status==401)
            status,_,_=call(admin,'/api/read-file?file=waf.conf',headers={'Cookie':'session_id=login_fail:127.0.0.1'})
            check('failed-login counter cannot authenticate',status==401)
            status,body,head=call(admin,'/api/login','POST',json.dumps({'username':'admin','password':password}).encode(),{'Content-Type':'application/json'})
            check('real OpenSSL PBKDF2 authentication',status==200)
            csrf=json.loads(body)['data']['csrf_token'];cookie=head['Set-Cookie'].split(';')[0]
            auth={'Cookie':cookie,'X-CSRF-Token':csrf,'Content-Type':'application/json'}
            status,body,_=call(admin,'/api/read-file?file=waf.conf',headers={'Cookie':cookie})
            check('authenticated GET',status==200)
            revision=json.loads(body)['data']['revision']
            check('write requires CSRF',call(admin,'/api/reload-config','POST',b'{}',{'Cookie':cookie})[0]==403)
            code,body,_=call(admin,'/api/reload-config','POST',b'{}',auth)
            check('configuration version broadcast',code==200 and json.loads(body)['data']['success'])
            updated=conf.replace('cc_limit = 10000','cc_limit = 9999')
            code,body,_=call(admin,'/api/save-file','POST',json.dumps({'file':'waf.conf','content':updated,'revision':revision}).encode(),auth)
            check('atomic configuration save',code==200 and json.loads(body)['data']['success'])
            code,body,_=call(admin,'/api/reload-config','POST',b'{}',auth)
            check('updated configuration broadcast',code==200 and json.loads(body)['data']['success'])
            with ThreadPoolExecutor(max_workers=8) as pool:
                responses=list(pool.map(lambda _:call(web,'/'),range(64)))
            pids={h['X-Waf-Worker'] for code,_,h in responses if code==200}
            check('both workers apply new configuration',len(pids)==2 and all(code==200 and h.get('X-Waf-CC')=='9999' for code,_,h in responses))
            check('failed reload retains state',call(admin,'/_test/failreload')[1].strip()==b'true')
            reset()
            body=b'{"value":"\\u003cscript\\u003ealert(1)\\u003c/script\\u003e"}'
            check('JSON escaped XSS blocked',call(web,'/submit','POST',body,{'Content-Type':'application/json'})[0]==403)
            check('rule denial counted once',call(admin,'/_test/deny')[1].strip()==b'1')
            reset()
            multipart=b'--B\r\nContent-Disposition: form-data; name="filename=x"\r\n\r\n<script>alert(1)</script>\r\n--B--\r\n'
            check('multipart ordinary-field spoof blocked',call(web,'/upload','POST',multipart,{'Content-Type':'multipart/form-data; boundary=B'})[0]==403)
            reset()
            multipart=b'--B\r\nContent-Disposition: form-data; name="f"; filename="image.jpg"\r\nContent-Type: image/jpeg\r\n\r\n<?php eval(1); ?>\r\n--B--\r\n'
            check('image-name PHP file body blocked',call(web,'/upload','POST',multipart,{'Content-Type':'multipart/form-data; boundary=B'})[0]==403)
            reset()
            check('whitehost does not bypass XSS',call(web,'/?q=%3Cscript%3Ealert(1)%3C/script%3E',headers={'Host':'trusted.example'})[0]==403)
            reset()
            check('on-disk ordinary body accepted',call(web,'/submit','POST',b'a'*4096,{'Content-Type':'text/plain'})[0]==200)
            reset()
            check('body scan limit rejects oversized temp file',call(web,'/submit','POST',b'a'*(1048576+1),{'Content-Type':'text/plain'})[0] in (403,413))
            reset();call(admin,'/_test/cc')
            check('real challenge response',call(web,'/',headers={'Accept':'text/html'})[0]==403)
            check('challenge denial counted before ngx.exit',call(admin,'/_test/deny')[1].strip()==b'1')
            reset();call(admin,'/_test/cc')
            check('API CC response',call(web,'/api/data')[0]==429)
            check('CC denial counted once',call(admin,'/_test/deny')[1].strip()==b'1')
        except BaseException:
            print((base/'error.log').read_text(),flush=True)
            raise
        finally:
            subprocess.run(command+['-s','quit'],env=env,check=False)
            for _ in range(50):
                if not (base/'nginx.pid').exists():break
                time.sleep(.1)
        print(f'Native Nginx/ngx_lua: {checks} checks passed')
if __name__=='__main__':main()
