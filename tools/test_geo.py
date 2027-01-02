#!/usr/bin/env python3
"""区域定向回归：LuaJIT + 隔离 ngx/MMDB 适配，不是原生 OpenResty。
运行 python tools/test_geo.py [--real-db]。需要 lupa；附加实际数据库检查需 maxminddb。
仅写临时目录，不读取业务配置。
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import unittest
from urllib.parse import unquote_to_bytes

from lupa.luajit21 import LuaRuntime

ROOT = Path(__file__).resolve().parents[1]
REAL_DB = False


class Store:
    def __init__(self):
        self.values = {}
        self.clock = 1000

    def get(self, name, key):
        value, expiry = self.values.get((name, key), (None, 0))
        if expiry and self.clock >= expiry:
            self.values.pop((name, key), None)
            return None
        return value

    def set(self, name, key, value, ttl=0):
        self.values[name, key] = value, self.clock + ttl if ttl else 0
        return True

    def delete(self, name, key):
        self.values.pop((name, key), None)

    def incr(self, name, key, amount, initial, ttl):
        value = self.get(name, key)
        if value is None:
            if initial is None:
                return None, 'not found'
            self.set(name, key, initial, ttl or 0)
            value = initial
        expiry = self.values[name, key][1]
        updated = value + amount
        self.values[name, key] = updated, expiry
        return updated


def runtime(path, store):
    lua = LuaRuntime(unpack_returned_tuples=True)

    def to_lua(value):
        if isinstance(value, dict):
            return lua.table_from({key: to_lua(val) for key, val in value.items()})
        if isinstance(value, list):
            return lua.table_from([to_lua(val) for val in value])
        return value

    def to_python(value):
        if hasattr(value, 'items'):
            entries = dict(value.items())
            if entries and set(entries) == set(range(1, len(entries) + 1)):
                return [to_python(entries[i]) for i in range(1, len(entries) + 1)]
            return {key: to_python(val) for key, val in entries.items()}
        return value

    def regex_match(text, pattern, options=''):
        match = re.search(pattern, text, re.I | re.S)
        if not match:
            return None
        return to_lua({0: match.group(0), **dict(enumerate(match.groups(), 1))})

    def regex_sub(text, pattern, callback, options=''):
        def replace(match):
            return callback(to_lua({0: match.group(0), **dict(enumerate(match.groups(), 1))}))
        result, count = re.subn(pattern, replace, text)
        return result, count, None

    globals_ = lua.globals()
    bindings = {
        'ROOT': ROOT.as_posix() + '/', 'FIXTURE': path.as_posix() + '/',
        'py_get': store.get, 'py_set': store.set, 'py_delete': store.delete, 'py_incr': store.incr,
        'py_keys': lambda name: to_lua([key for (group, key) in list(store.values) if group == name and store.get(name, key) is not None]),
        'py_time': lambda: store.clock, 'py_random': os.urandom,
        'py_encode': lambda value: json.dumps(to_python(value), ensure_ascii=False),
        'py_decode': lambda text: to_lua(json.loads(text)),
        'py_match': regex_match, 'py_sub': regex_sub,
        'py_md5': lambda text: hashlib.md5(text.encode()).hexdigest(),
        'py_unescape': lambda text: unquote_to_bytes(text.replace('+', ' ')).decode(),
    }
    for name, value in bindings.items():
        globals_[name] = value
    lua.execute(SETUP)
    return lua


SETUP = r'''
package.path=ROOT..'?.lua;'..ROOT..'utils/?.lua;'..package.path
function dictionary(name)
    local d={}
    function d:get(key) return py_get(name,key) end
    function d:set(key,value,ttl) return py_set(name,key,value,ttl or 0) end
    function d:add(key,value,ttl)
        if self:get(key)~=nil then return nil,'exists' end
        return self:set(key,value,ttl)
    end
    function d:incr(key,amount,initial,ttl) return py_incr(name,key,amount,initial,ttl) end
    function d:expire(key,ttl)
        local value=self:get(key)
        if value==nil then return nil,'not found' end
        return self:set(key,value,ttl)
    end
    function d:delete(key) py_delete(name,key) end
    function d:get_keys() return py_keys(name) end
    return d
end
phase='init';headers={};logs={};method='GET';raw_body='';body_reads=0
ngx={INFO=1,WARN=2,ERR=3,HTTP_FORBIDDEN=403,HTTP_NOT_FOUND=404,
    config={prefix=function()return FIXTURE end},worker={pid=function()return 1 end},
    shared={},ctx={},var={},header={},get_phase=function()return phase end,
    time=function()return py_time() end,now=function()return py_time() end,
    today=function()return os.date('%Y-%m-%d',py_time())end,
    localtime=function()return os.date('%Y-%m-%d %H:%M:%S',py_time())end,
    log=function()end,say=function(text)page=text end,
    exit=function(status)error({exit=status},0)end,
    unescape_uri=py_unescape,md5=py_md5,
    re={match=py_match,gsub=py_sub},timer={at=function()return true end},
    req={get_headers=function()return headers end,get_method=function()return method end,
        read_body=function()body_reads=body_reads+1 end,get_body_data=function()return raw_body end,
        get_body_file=function()return nil end,get_uri_args=function()return query or {} end}}
for _,name in ipairs({'nova_waf','nova_waf_count','nova_waf_history','nova_waf_publish','dict_locks','nova_waf_keys','sessions'})do
    ngx.shared[name]=dictionary(name)
end
package.preload['cjson.safe']=function()return {encode=py_encode,decode=py_decode}end
package.preload['resty.random']=function()return {bytes=function(n)return py_random(n)end}end
package.preload['resty.maxminddb']=function()
    local initialized=false
    return {initted=function()return initialized end,
        init=function()
            if database_failure then return nil,'invalid database' end
            initialized=true;return true
        end,
        lookup=function(address)
            lookups=(lookups or 0)+1
            if lookup_failure=='throw' then error('broken lookup') end
            if lookup_failure then return nil,'lookup failed' end
            if address=='192.0.2.1' then return nil,'not found' end
            local code=address=='8.8.8.8' and 'US' or 'CN'
            return {country={iso_code=code,names={['zh-CN']=code=='CN' and '中国' or '美国'}}}
        end}
end
dofile(ROOT..'init.lua')
ngx.re.find=function(text,pattern,options)
    if py_match(text,pattern,options) then return 1,1 end
    return nil
end
local W=require'waf'
phase='access'
function configure(mode,countries,unknown,private)
    WAF_CONFIG._geo_policy=assert(require'geo'.compile({geo_policy=mode,
        geo_countries=countries or '',geo_unknown_action=unknown,geo_private_action=private}))
end
function request(address,uri)
    ngx.ctx={};ngx.header={};ngx.status=200;page=nil
    ngx.var={remote_addr=address or '1.1.1.1',uri=uri or '/',request_uri=(uri or '/')..'?token=secret',
        args='token=secret',server_name='app.example',host='app.example',request_id='geo-test',
        scheme='http',server_protocol='HTTP/1.1',http_user_agent='Mozilla/5.0',request_method=method}
    headers.accept='text/html'
    local ok,err=pcall(function()W:new():process()end)
    if not ok then
        if type(err)=='table' and err.exit then return err.exit end
        error(err)
    end
    return 200
end
-- 只替换日志落盘，保留真实事件构造和 JSON 编码。
ngx.timer.at=function(delay,callback,...)
    if delay==0 then callback(false,...) end
    return true
end
local logger=require'logger'
logger.new=function()return {log=function(_,message)logs[#logs+1]=py_decode(message)end}end
'''


class RegionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='waf-geo-')
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name)
        (self.path / 'conf.d').mkdir()
        (self.path / 'rules').mkdir()
        (self.path / 'rules' / 'fixture.lua').write_text(
            "return {position='uri',rules={{name='fixture',pattern='^/fixture-only$'}}}", encoding='utf-8')
        for name in ('whiteIp', 'blackIp', 'whitehost'):
            (self.path / 'conf.d' / name).touch()
        (self.path / 'conf.d/GeoLite2-Country.mmdb').write_bytes(b'isolated MMDB adapter fixture')
        shutil.copyfile(ROOT / 'conf.d/403.html', self.path / 'conf.d/403.html')
        self.config = 'mode=protection\nstatistics=on\ncc_defence=off\ncc_challenge=off\nbehavior_defence=off\nsuspicious_audit=off\n'
        (self.path / 'logs').mkdir()
        (self.path / 'logs/.keep').touch()
        self.config += 'log_path=' + (self.path / 'logs').as_posix() + '\n'
        self.save_config('geo_policy=off\n')
        previous = os.environ.get('WAF_ROOT')
        os.environ['WAF_ROOT'] = self.path.as_posix() + '/'
        def restore():
            if previous is None:
                os.environ.pop('WAF_ROOT', None)
            else:
                os.environ['WAF_ROOT'] = previous
        self.addCleanup(restore)
        self.store = Store()
        self.lua = runtime(self.path, self.store)
        daily = self.path / 'logs' / self.lua.eval('ngx.today()')
        daily.mkdir()
        (daily / '.keep').touch()

    def save_config(self, extra):
        (self.path / 'conf.d/waf.conf').write_text(self.config + extra, encoding='utf-8')

    def run_lua(self, code):
        self.lua.execute(code)

    def test_country_policies_and_modes(self):
        self.run_lua('''
        for _,mode in ipairs({'protection','monitor'})do
            WAF_CONFIG.mode=mode
            configure('deny','CN');assert(request('1.1.1.1')==403)
            configure('deny','US');assert(request('1.1.1.1')==200)
            configure('allow','CN');assert(request('1.1.1.1')==200)
            configure('allow','US');assert(request('1.1.1.1')==403)
        end
        configure('deny','CN');WAF_CONFIG.mode='off';assert(request('1.1.1.1')==200)
        WAF_CONFIG.mode='protection';configure('off','');assert(request('1.1.1.1')==200)
        ''')

    def test_denial_short_circuits_without_attack_penalties(self):
        self.run_lua('''
        configure('deny','CN');WAF_CONFIG.cc_defence='on';WAF_CONFIG.behavior_defence='on'
        WAF_CONFIG.cc_limit=1;WAF_CONFIG.cc_challenge='auto';method='POST';raw_body='secret-body'
        assert(request('1.1.1.1')==403 and body_reads==0)
        local event=logs[1]
        assert(event.event_kind=='region' and event.action=='block' and event.status==403)
        assert(event.geo.country_code=='CN' and event.geo.reason=='country_denied')
        assert(not event.headers and not event.request_data and not event.query_string)
        assert(not py_encode(event):find('secret',1,true))
        local dict=ngx.shared.nova_waf_count
        assert(dict:get('count_reqDenyCount')==1 and dict:get('count_geo_denied_requests')==1)
        assert(not dict:get('count_attack_vuln_total') and not dict:get('count_attack_cc_total'))
        local w=require'waf':new()
        assert(not w:isBlockedIp() and not w.cache:cacheGet(w.key_possibly))
        for _,key in ipairs(ngx.shared.nova_waf:get_keys())do
            assert(not key:find('cc:',1,true) and not key:find('behc:',1,true) and not key:find('chal:',1,true))
        end
        ''')

    def test_allowed_source_still_runs_cc_and_rules(self):
        self.run_lua('''
        configure('allow','CN');WAF_CONFIG.cc_defence='on';WAF_CONFIG.cc_limit=1
        assert(request('1.1.1.1')==200);assert(request('1.1.1.1')==429)
        WAF_CONFIG.cc_defence='off';WAF_CONFIG.possibly_count=1
        RULE_FILES={sqli={name='Sql Injection',level='high',positions={'uri'},
            rules={{pattern='evil',name='test',confidence=3,action='score'}}}}
        assert(request('1.1.1.1','/evil')==403)
        assert(logs[#logs].attack_type:find('Sql Injection',1,true))
        assert(not ngx.shared.nova_waf_count:get('count_geo_denied_requests'))
        ''')

    def test_white_black_and_dynamic_ban_priority(self):
        self.run_lua('''
        configure('deny','CN')
        WHITE_IP_SET['1.1.1.1']=true;BLACK_IP_SET['1.1.1.1']=true
        assert(request('1.1.1.1')==200 and #logs==0)
        WHITE_IP_SET['1.1.1.1']=nil
        assert(request('1.1.1.1')==403 and #logs==0)
        BLACK_IP_SET['1.1.1.1']=nil;ngx.shared.nova_waf:set('block:1.1.1.1',1,60)
        assert(request('1.1.1.1')==403 and #logs==0)
        assert(not ngx.shared.nova_waf_count:get('count_geo_denied_requests'))
        ''')

    def test_cookie_and_verification_cannot_bypass_region(self):
        self.run_lua('''
        configure('deny','CN');WAF_CONFIG.cc_challenge='auto'
        local W=require'waf';local old=W.hasPassedChallenge
        W.hasPassedChallenge=function()error('region denial must precede pass-cookie validation')end
        assert(request('1.1.1.1')==403)
        W.hasPassedChallenge=old
        assert(request('1.1.1.1','/_waf_challenge/verify')==403 and body_reads==0)
        WAF_CONFIG.mode='monitor'
        assert(request('1.1.1.1','/_waf_challenge/verify')==403)
        configure('allow','CN');assert(request('1.1.1.1','/_waf_challenge/verify')==404)
        assert(ngx.shared.nova_waf_count:get('count_reqCount')==3)
        assert(ngx.shared.nova_waf_count:get('count_geo_denied_requests')==3)
        ''')

    def test_trusted_proxy_and_cdn_only(self):
        self.run_lua('''
        configure('allow','CN')
        headers['x-forwarded-for']='1.1.1.1';headers['cf-ipcountry']='CN'
        assert(request('8.8.8.8')==403)
        WAF_CONFIG.trust_proxy='on';WAF_CONFIG.proxy_ips='8.8.8.8/32'
        assert(request('8.8.8.8')==200)
        WAF_CONFIG.proxy_ips='9.9.9.9/32';assert(request('8.8.8.8')==403)
        WAF_CONFIG.cdn_mode='on';WAF_CONFIG.cdn_header='CF-Connecting-IP'
        WAF_CONFIG.cdn_ips='8.8.8.8/32';headers['CF-Connecting-IP']='1.1.1.1'
        assert(request('8.8.8.8')==200)
        WAF_CONFIG.cdn_ips='9.9.9.9/32';assert(request('8.8.8.8')==403)
        ''')

    def test_log_throttle_counts_and_attack_statistics(self):
        self.run_lua('''
        configure('deny','CN')
        for i=1,3 do assert(request('1.1.1.1')==403)end
        assert(#logs==1 and ngx.shared.nova_waf_count:get('count_geo_denied_requests')==3)
        local api=require'api'
        for _,period in ipairs({'hour','day','process'})do
            local stats=api.getStats(period)
            assert(stats.total_requests==3 and stats.blocked_requests==3 and stats.geo_denied_requests==3)
            assert(stats.vuln_requests==0 and stats.cc_requests==0 and stats.attacker_ips_count==0)
            assert(stats.security_summary.total_attacks==0)
            assert(#stats.recent_attacks==0 and #stats.attack_types_list==0)
        end
        WAF_CONFIG.statistics='off'
        assert(request('1.1.1.1')==403)
        assert(ngx.shared.nova_waf_count:get('count_geo_denied_requests')==3)
        ''')

    def test_attack_summary_includes_monitor_detections_not_region_denials(self):
        self.run_lua('''
        local c=require'count':new()
        c:Incr('reqCount',nil,10);c:Incr('reqDenyCount',nil,4);c:Incr('geo_denied_requests',nil,3)
        c:Incr('attack_vuln_total',nil,2);c:Incr('attack_cc_total',nil,1)
        for _,period in ipairs({'hour','day','process'})do
            local stats=require'api'.getStats(period)
            assert(stats.security_summary.total_attacks==3)
            assert(stats.geo_denied_requests==3 and stats.blocked_requests==4)
        end
        ''')

    def test_save_validation_errors_are_safe_and_distinct_from_io_errors(self):
        before = (self.path / 'conf.d/waf.conf').read_bytes()
        self.run_lua('''
        local router=require'router'
        ngx.var.uri='/api/save-file';ngx.var.scheme='http'
        ngx.var.cookie_session_id=string.rep('a',64)
        ngx.shared.sessions:set('session:'..ngx.var.cookie_session_id,'v1|admin|'..string.rep('b',64),3600)
        headers['x-csrf-token']=string.rep('b',64);method='POST'
        local function save(content,expected)
            local api=require'api'
            raw_body=py_encode({file='waf.conf',content=content,revision=api.revision(api.readFile('waf.conf'))})
            local ok,err=pcall(router.handle)
            assert(not ok and err.exit==expected)
            return py_decode(page).data.message
        end
        assert(save('mode=protection\\ngeo_countries=ZZ',400):find('geo_countries',1,true))
        local message=save('mode=protection\\nprivate-sensitive-line',400)
        assert(not message:find('private-sensitive-line',1,true))
        local store=require'file_store';local old=store.write
        store.write=function()return false,'private filesystem path' end
        message=save('mode=protection\\ngeo_countries=cn, US,cn',500)
        store.write=old
        assert(not message:find('private filesystem path',1,true))
        ''')
        self.assertEqual(before, (self.path / 'conf.d/waf.conf').read_bytes())

    def test_lookup_cache_faults_and_private_no_lookup(self):
        self.run_lua('''
        local ip=require'ip'
        assert(ip.geoReady());local before=lookups
        ngx.ctx={};local one=ip.getGeoIP('8.8.8.8')
        assert(one.status=='ok' and ip.getIPLocation('8.8.8.8')=='美国')
        assert(lookups==before+1)
        ngx.ctx={};assert(ip.getGeoIP('8.8.8.8').status=='ok' and lookups==before+2)
        ip.getGeoIP('10.0.0.1');assert(lookups==before+2)
        configure('allow','CN','allow')
        for _,fault in ipairs({'error','throw'})do
            lookup_failure=fault
            assert(request('1.1.1.1')==403)
        end
        ''')

    def test_config_validation_and_preflight_rollback(self):
        self.run_lua('''
        local prefix='mode=protection\\n'
        for _,entry in ipairs({'geo_policy=bad','geo_policy=deny','geo_policy=allow\\ngeo_countries=',
            'geo_countries=ZZ','geo_countries=CN,,US','geo_countries=CN,','geo_countries=C N',
            'geo_unknown_action=off','geo_private_action=off','geo_countries='..string.rep('C',1025)})do
            assert(not validate_config_content(prefix..entry),entry)
        end
        assert(validate_config_content(prefix..'geo_policy=deny\\ngeo_countries=cn, US,cn'))
        local policy=assert(require'geo'.compile({geo_policy='deny',geo_countries='cn, US,cn'}))
        assert(policy.countries.CN and policy.countries.US)
        ''')
        self.save_config('geo_policy=deny\ngeo_countries=CN\n')
        self.run_lua('''
        local before=WAF_CONFIG
        database_failure=true
        assert(not reload_waf_transaction() and WAF_CONFIG==before)
        database_failure=false
        assert(reload_waf_transaction() and WAF_CONFIG._geo_policy.countries.CN)
        ''')

    def test_missing_dependency_and_database_recovery(self):
        self.run_lua('''
        local original=package.preload['resty.maxminddb']
        package.preload['resty.maxminddb']=function()error('dependency unavailable')end
        local ip=require'ip';local ready,err=ip.geoReady()
        assert(not ready and err=='dependency_missing')
        configure('allow','CN','allow');assert(request('1.1.1.1')==403)
        package.preload['resty.maxminddb']=original
        assert(ip.geoReady(true));assert(request('1.1.1.1')==200)
        ''')

    def test_missing_database_rejects_activation(self):
        database = self.path / 'conf.d/GeoLite2-Country.mmdb'
        hidden = database.with_suffix('.absent')
        database.rename(hidden)
        self.save_config('geo_policy=deny\ngeo_countries=CN\n')
        self.run_lua('''
        local before=WAF_CONFIG
        assert(not reload_waf_transaction() and WAF_CONFIG==before)
        local ready,err=require'ip'.geoReady()
        assert(not ready and err=='database_missing')
        ''')
        hidden.rename(database)
        self.run_lua('assert(reload_waf_transaction());assert(request("1.1.1.1")==403)')

    def test_two_worker_reload_and_failed_worker_retries(self):
        second = runtime(self.path, self.store)
        self.save_config('geo_policy=deny\ngeo_countries=CN\n')
        self.run_lua("assert(require'api'.reloadConfig());assert(WAF_CONFIG._geo_policy.version==1)")
        second.execute("assert(request('1.1.1.1')==403);assert(WAF_CONFIG._geo_policy.version==1)")
        self.save_config('geo_policy=allow\ngeo_countries=CN\n')
        self.run_lua("assert(require'api'.reloadConfig());assert(WAF_CONFIG._geo_policy.version==2)")
        second.execute('''
        lookup_failure='error'
        assert(request('1.1.1.1')==403 and WAF_CONFIG._geo_policy.version==1)
        lookup_failure=nil
        assert(request('1.1.1.1')==200 and WAF_CONFIG._geo_policy.version==2)
        ''')

    def test_region_log_filter_and_historical_aggregation(self):
        day = self.lua.eval('ngx.today()')
        log_dir = self.path / day
        log_dir.mkdir()
        records = [
            {'event_kind': 'region', 'attack_type': 'Region Control', 'action': 'block', 'geo': {'country_code': 'CN'}, 'ip_location': '中国'},
            {'attack_type': 'CC Attack'},
            {'attack_type': 'Request Audited', 'audit_only': True, 'audit_kind': 'business'},
        ]
        for i, record in enumerate(records):
            record.update(request_time=f'{day} 00:0{i}:00', ip='1.1.1.1')
        (log_dir / 'app.example.log').write_text('\n'.join(json.dumps(record) for record in records), encoding='utf-8')
        self.lua.globals().LOG_PATH = self.path.as_posix()
        self.run_lua('''
        WAF_CONFIG.log_path=LOG_PATH
        local api=require'api'
        local rows=api.getLogs('app.example',ngx.today(),1,'region')
        assert(#rows==1)
        local row=py_decode(rows[1]);assert(row.category_name=='区域访问控制' and row.is_attack==false)
        assert(row.ip_location=='中国' and row.action=='block')
        assert(#api.getLogs('app.example',ngx.today(),10,'attack')==1)
        assert(#api.getLogs('app.example',ngx.today(),10,'audit')==1)
        local stats=api.getStats('day')
        assert(stats.vuln_requests==0 and stats.cc_requests==0 and #stats.recent_attacks==0)
        assert(stats.coverage.sampled and stats.coverage.sample_count==0)
        ''')

    def test_status_endpoint_requires_authentication(self):
        self.run_lua('''
        local router=require'router'
        ngx.var.uri='/api/geo-status'
        local ok,err=pcall(router.handle)
        assert(not ok and err.exit==401)
        ngx.var.cookie_session_id=string.rep('a',64)
        ngx.shared.sessions:set('session:'..ngx.var.cookie_session_id,'v1|admin|'..string.rep('b',64),3600)
        ok,err=pcall(router.handle)
        assert(not ok and err.exit==200)
        local data=py_decode(page).data
        assert(data.ready and data.active_policy=='off' and #data.country_codes==249)
        assert(not data.admin_password_hash and not data.path)
        ''')

    def test_actual_country_database(self):
        if not REAL_DB:
            self.skipTest('使用 --real-db 检查实际 MMDB；需 Python maxminddb')
        import maxminddb
        shutil.copyfile(ROOT / 'conf.d/GeoLite2-Country.mmdb', self.path / 'conf.d/GeoLite2-Country.mmdb')
        with maxminddb.open_database(str(ROOT / 'conf.d/GeoLite2-Country.mmdb')) as database:
            self.lua.globals().EXPECTED_EPOCH = database.metadata().build_epoch
            def lookup(address):
                record = database.get(address)
                if record is None:
                    return None, 'not found'
                def convert(value):
                    if isinstance(value, dict):
                        return self.lua.table_from({key: convert(val) for key, val in value.items()})
                    if isinstance(value, list):
                        return self.lua.table_from([convert(val) for val in value])
                    return value
                return convert(record)
            self.lua.globals().py_real_lookup = lookup
            self.run_lua('''
            local db=require'resty.maxminddb';db.lookup=py_real_lookup
            local ip=require'ip';assert(ip.geoReady(true))
            assert(require'api'.getGeoStatus().database.build_epoch==EXPECTED_EPOCH)
            for _,address in ipairs({'8.8.8.8','2001:4860:4860::8888'})do
                ngx.ctx={};assert(ip.getGeoIP(address).country_code=='US')
                configure('deny','US');assert(request(address)==403)
                configure('allow','US');assert(request(address)==200)
            end
            ''')

    def test_unknown_private_and_ipv6(self):
        self.run_lua('''
        local ip=require'ip'
        for _,address in ipairs({'127.0.0.2','10.0.0.1','172.16.0.1','192.168.1.1','100.64.0.1',
            '169.254.1.1','::1','FC00:1234::1','fd12:3456::1','fe80:1234::1','::ffff:192.168.1.1',
            '0:0:0:0:0:ffff:c0a8:0101'})do
            assert(ip.isPrivateIP(address),address)
            configure('allow','CN','allow','deny');assert(request(address)==403,address)
            configure('allow','CN','allow','allow');assert(request(address)==200,address)
        end
        for _,address in ipairs({'8.8.8.8','128.0.0.1','172.32.0.1','192.169.0.1','2001:4860::8888','::ffff:8.8.8.8'})do
            assert(not ip.isPrivateIP(address),address)
        end
        configure('allow','CN','deny');assert(request('192.0.2.1')==403)
        assert(logs[#logs].geo.reason=='unknown')
        configure('allow','CN','allow');assert(request('192.0.2.1')==200)
        configure('deny','CN');assert(request('2001:4860::8888')==403)
        ''')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--real-db', action='store_true')
    args, remaining = parser.parse_known_args()
    REAL_DB = args.real_db
    unittest.main(argv=[__file__, *remaining], verbosity=2)
