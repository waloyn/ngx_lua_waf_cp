#!/usr/bin/env python3
"""Functional regressions for ordinary traffic, publications, archives and logging.
Run from the repository with python -B tools/test_runtime.py (requires lupa).
"""
import json
import unittest

import test_geo as geo


class RuntimeTests(unittest.TestCase):
    def setUp(self):
        self.fixture = geo.RegionTests('test_country_policies_and_modes')
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.path = self.fixture.path
        self.store = self.fixture.store
        self.vm = self.fixture.lua
        self.run_lua = self.vm.execute
        self.run_lua("c=require'count':new();api=require'api';d=ngx.shared.nova_waf_count")

    def test_orders_budget_is_not_an_attack(self):
        self.run_lua("method='POST';headers['content-type']='application/json';WAF_CONFIG.block_count=3")
        for rows, expected in [(292, 200), (293, 413), (293, 413), (293, 413), (1, 200)]:
            self.vm.globals().raw_body = json.dumps([dict(id=i, name='pear', qty=2) for i in range(rows)])
            self.assertEqual(self.vm.eval('request')('1.1.1.1', '/orders'), expected)
        self.run_lua('''
        local s=api.getStats('day')
        assert(s.total_requests==5 and s.blocked_requests==3 and s.json_limit_requests==3)
        assert(s.security_summary.total_attacks==0 and not d:get('count_attack_vuln_total'))
        assert(logs[1].audit_kind=='capacity' and logs[1].status==413 and not logs[1].request_data)
        WAF_CONFIG.mode='monitor';raw_body=string.rep('[',17)..'1'..string.rep(']',17)
        assert(request()==200 and d:get('count_json_limit_requests')==4)
        assert(logs[4].action=='monitor' and not logs[4].status)
        ''')

    def test_body_budget_excludes_headers_and_covers_undeclared_body(self):
        self.run_lua('''
        local W=require'waf';local limit=5*1024*1024
        WAF_CONFIG.body_max_size=limit;WAF_CONFIG.scan_max_size=limit
        headers['content-type']='application/octet-stream';headers['x-client']=string.rep('x',1024)
        ngx.var.content_length=tostring(limit);ngx.var.request_uri='/orders/upload'
        raw_body=string.rep('a',limit)
        local exact=W:new();assert(not exact:isBigRequest() and #exact:_getRawBody()==limit)
        ngx.var.content_length=tostring(limit+1);assert(W:new():isBigRequest()==limit+1)
        ngx.var.content_length=nil;raw_body=raw_body..'a'
        assert(W:new():_getRawBody()==nil)
        ''')

    def test_dashboard_has_no_file_or_shell_dependency(self):
        self.run_lua('''
        c:addReqCount('1.1.1.1');c:addReqDenyCount()
        io.open=function()error('unexpected disk access')end
        io.popen=function()error('unexpected directory scan')end
        os.execute=io.popen
        for _,p in ipairs({'hour','day','week','month','process'}) do
            local s=api.getStats(p)
            assert(s.total_requests==1 and s.blocked_requests==1 and s.security_summary.total_attacks==0)
        end
        ''')

    def test_single_challenge_and_behavior_counts(self):
        self.run_lua('''
        for _,kind in ipairs({'issued','passed','failed'})do c:addChallengeCount(kind,'js') end
        c:addAttackCount('Behavior Detection','1.1.1.1','example.test','/index?private=yes')
        local s=api.getStats('process')
        assert(s.challenge.issued==1 and s.challenge.passed==1 and s.challenge.failed==1)
        assert(s.challenge_by_type['issued:js']==1)
        assert(s.behavior_requests==1 and s.cc_requests==1 and s.security_summary.total_attacks==1)
        assert(#s.recent_attacks==1 and s.recent_attacks[1].request_uri=='/index')
        ''')

    def test_quota_disabled_and_overflow(self):
        self.run_lua('''
        WAF_CONFIG.statistics='off';WAF_CONFIG.max_dynamic_keys=16;ngx.var.host='example.test'
        for i=1,20 do c:addReqCount('1.1.1.1') end
        assert(not d:get('__dyn_count_ip_') and not d:get('__dyn_count_host_'))
        WAF_CONFIG.statistics='on'
        for i=1,45 do c:addReqCount('192.0.2.'..i) end
        local s=api.getStats('process')
        assert(#s.top_ips==16 and s.other.ip==29 and s.total_requests==45)
        for _,entry in ipairs(s.top_ips) do assert(entry.ip~='overflow') end
        ''')
        self.store.clock += 86300
        self.run_lua("c:addReqCount('192.0.2.1')")
        self.store.clock += 110
        self.run_lua('''
        for i=1,16 do c:addReqCount('192.0.2.'..(i+50)) end
        assert(#api.getStats('process').top_ips==16)
        ''')

    def test_version_is_one_immutable_image(self):
        other = geo.runtime(self.path, self.store)
        self.fixture.save_config('cc_limit=101\n')
        self.run_lua('''
        assert(api.reloadConfig())
        local base=api.readFile('waf.conf');local rev=api.revision(base)
        assert(api.saveFile('waf.conf', (base:gsub('101','202')),rev))
        local ok,_,status=api.saveFile('waf.conf', base..'cc_seconds=44',rev)
        assert(not ok and status==409 and api.readFile('waf.conf'):find('202'))
        ''')
        (self.path / 'rules/fixture.lua').write_text('not a valid rule', encoding='utf8')
        other.execute("assert(ensure_config_fresh() and WAF_CONFIG.cc_limit=='101' and RULE_FILES.fixture)")
        self.assertEqual(self.vm.eval("require'publication'.status().digest"),
                         other.eval("require'publication'.status().digest"))
        self.run_lua("assert(not api.reloadConfig() and WAF_CONFIG.cc_limit=='101')")
        self.run_lua("assert(api.addToBlackList('192.0.2.1'))")
        other.execute("assert(ensure_config_fresh() and WAF_CONFIG.cc_limit=='101' and BLACK_IP_SET['192.0.2.1'])")

    def test_failed_pointer_swap_keeps_previous_image(self):
        self.fixture.save_config('cc_limit=755\n')
        self.run_lua('''
        local pub,storage=require'publication',ngx.shared.nova_waf_publish
        local old,version=WAF_CONFIG,pub.status()
        storage.safe_set=function(self,k,v)
            if k=='__waf_config_version' then return nil,'no memory' end
            return self:set(k,v)
        end
        assert(not api.reloadConfig() and WAF_CONFIG==old)
        assert(pub.status().published==version.published and pub.status().digest==version.digest)
        storage.safe_set=nil
        ''')
        fresh = geo.runtime(self.path, self.store)
        fresh.execute("assert(WAF_CONFIG.cc_limit~='755')")
        self.run_lua('assert(api.reloadConfig())')
        fresh.execute("assert(ensure_config_fresh() and WAF_CONFIG.cc_limit=='755')")

    def test_directory_failure_and_missing_rule_roll_back(self):
        self.run_lua('''
        local old=io.popen;io.popen=function()return nil end
        assert(not api.reloadConfig() and RULE_FILES.fixture)
        io.popen=old
        ''')
        (self.path / 'rules/fixture.lua').rename(self.path / 'rules/unused')
        self.run_lua('assert(not api.reloadConfig() and RULE_FILES.fixture)')
        self.fixture.save_config('exp_fixture=off\n')
        self.run_lua('assert(api.reloadConfig() and not next(RULE_FILES))')

    def test_list_notification_failure_and_inline_comments(self):
        self.run_lua(r'''
        local real=notify_lists_changed;notify_lists_changed=function() return false end
        local ok,msg,status=api.saveFile('blackIp','192.0.2.1 # note\n',api.revision(''))
        assert(not ok and status==503 and not BLACK_IP_SET['192.0.2.1'])
        notify_lists_changed=real
        assert(api.getBlackList()[1]=='192.0.2.1')
        local removed,_,_,n=api.removeFromBlackList('192.0.2.1')
        assert(removed and n==1 and #api.getBlackList()==0)
        ''')

    def test_snapshots_restart_and_rollover(self):
        self.run_lua('''
        c:Incr('reqCount',nil,10);assert(c:onExitNginx())
        c:Incr('reqCount',nil,3)
        for _,p in ipairs({'hour','day','week','month','process'})do assert(api.getStats(p).total_requests==13,p)end
        assert(c:onExitNginx())
        ''')
        warm = geo.runtime(self.path, self.store)
        warm.execute("assert(require'api'.getStats('day').total_requests==13)")
        cold = geo.Store()
        vm = geo.runtime(self.path, cold)
        vm.execute('''
        c=require'count':new();api=require'api';c:Incr('reqCount',nil,3)
        assert(api.getStats('hour').total_requests==16 and api.getStats('process').total_requests==3)
        assert(c:onExitNginx() and c:onExitNginx())
        ''')
        cold.clock += 3600
        vm.execute('''
        c:Incr('reqCount');assert(api.getStats('hour').total_requests==1)
        assert(api.getStats('day').total_requests==17 and api.getStats('process').total_requests==4)
        ''')
        vm2 = geo.runtime(self.path, geo.Store())
        vm2.execute("assert(require'api'.getStats('hour').total_requests==16)")

    def test_rollover_failure_interleaved_increment_and_retry(self):
        self.run_lua('''
        c:Incr('reqCount',nil,10)
        lf=require'localFile';write=lf.writeFile;lf.writeFile=function()return false end
        ''')
        self.store.clock += 3600
        self.run_lua('''
        c:Incr('reqCount');assert(api.getStats('hour').total_requests==1 and api.getStats('day').total_requests==11)
        lf.writeFile=function(...)
            local ok=write(...);c:Incr('reqCount');return ok
        end
        ''')
        self.store.clock += 2
        self.run_lua('''
        c:Incr('reqCount');lf.writeFile=write
        assert(api.getStats('hour').total_requests==3)
        assert(api.getStats('process').total_requests==13 and api.getStats('day').total_requests==13)
        ''')

    def test_unreadable_hour_does_not_prevent_later_snapshots(self):
        self.run_lua("c:Incr('reqCount');assert(c:onExitNginx())")
        damaged = next((self.path / 'logs/count').rglob('*.json'))
        damaged.write_bytes(b'{')
        cold = geo.Store()
        vm = geo.runtime(self.path, cold)
        vm.execute('''
        c=require'count':new();api=require'api';c:Incr('reqCount')
        assert(api.getStats('day').coverage.incomplete)
        ''')
        cold.clock += 3600
        vm.execute('''
        c:Incr('reqCount',nil,5)
        local d=ngx.shared.nova_waf_count;local keys=d.get_keys
        d.get_keys=function(self) local t=keys(self);table.sort(t);return t end
        assert(not c:onExitNginx())
        ''')
        self.assertEqual(damaged.read_bytes(), b'{')
        new, = set((self.path / 'logs/count').rglob('*.json')) - {damaged}
        self.assertEqual(json.loads(new.read_text(encoding='utf8'))['count_reqCount'], 5)

    def test_legacy_challenge_totals_and_process_sample_scope(self):
        self.run_lua("c:Incr('reqCount');assert(c:onExitNginx())")
        saved = next((self.path / 'logs/count').rglob('*.json'))
        saved.write_text('{"count_reqCount":3,"count_challenge_issued_js":2}\n'
                         '{"count_reqCount":4,"count_challenge_issued":1,"count_challenge_issued_js":1}', encoding='utf8')
        vm = geo.runtime(self.path, geo.Store())
        vm.execute('''
        local api=require'api';local c=require'count':new();c:Incr('reqCount')
        local day=api.getStats('day')
        assert(day.total_requests==8 and day.challenge.issued==3 and day.challenge_by_type['issued:js']==3)
        assert(api.getStats('process').total_requests==1 and api.getStats('process').challenge.issued==0)
        for i=1,101 do require'stat_history'.remember({ip='192.0.2.1',host='site.example'}) end
        local process=api.getStats('process')
        assert(process.coverage.truncated and #process.recent_attacks==100)
        assert(process.security_summary.total_attacks==0)
        ''')

    def test_close_failure_keeps_existing_archive_and_pending_data(self):
        self.run_lua('''
        c:Incr('reqCount');assert(c:onExitNginx());c:Incr('reqCount')
        local open=io.open
        io.open=function(path,mode)
            if mode=='wb' then return {write=function()return true end,close=function()return nil,'disk full'end} end
            return open(path,mode)
        end
        assert(not c:onExitNginx() and api.getStats('hour').total_requests==2)
        io.open=open
        ''')
        saved = next((self.path / 'logs/count').rglob('*.json'))
        self.assertEqual(json.loads(saved.read_text(encoding='utf8'))['count_reqCount'], 1)
        self.run_lua('assert(c:onExitNginx())')
        self.assertEqual(json.loads(saved.read_text(encoding='utf8'))['count_reqCount'], 2)

    def test_log_retry_midnight_and_drop_budget(self):
        self.run_lua(r'''
        package.loaded.logger=nil;local logger=require'logger';local l=logger:new('example.test')
        local lf=require'localFile';local attempts=0;local days={};WAF_CONFIG.log_message_limit=1024
        lf.writeFile=function(day,file,line)
            attempts=attempts+1;if attempts==1 then return false end
            days[day]=line;return true
        end
        assert(l:log(string.rep('a',1023)..'\n','2026-11-01'));logger.flushAll()
        assert(l.buffered_size==1024)
        assert(l:log('ok\n','2026-11-02'));logger.flushAll()
        assert(#days['2026-11-01']==1024 and days['2026-11-02']=='ok\n' and l.buffered_size==0)
        lf.writeFile=function()return false end
        assert(l:log('fail\n'));for i=1,3 do logger.flushAll() end
        assert(l.buffered_size==0 and d:get('log_dropped')==1)
        ''')


if __name__ == '__main__':
    unittest.main(verbosity=2)
