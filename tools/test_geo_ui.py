#!/usr/bin/env python3
"""实际后台页面 + Lua API 业务代码的区域控制回归。
运行 python -B tools/test_geo_ui.py [--browser msedge|chrome|chromium]。
需要现有测试依赖 playwright、lupa 和已安装浏览器；ngx/MMDB 使用 test_geo 的隔离适配。
不访问运行中的业务服务，不读取业务配置，不是原生 Nginx 集成测试。
"""
import argparse
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import threading
from urllib.parse import parse_qsl, urlsplit

from playwright.sync_api import sync_playwright, expect

from test_geo import ROOT, RegionTests


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--browser', default='msedge')
    parser.add_argument('--screenshot')
    args = parser.parse_args()
    fixture = RegionTests('test_country_policies_and_modes')
    fixture.setUp()
    vm = fixture.lua
    vm.execute('''
    ngx.shared.sessions:set('session:'..string.rep('a',64),'v1|admin|'..string.rep('b',64),3600)
    function api_request()
        page=nil;ngx.ctx={};ngx.status=200
        local ok,err=pcall(require'router'.handle)
        if not ok and (type(err)~='table' or not err.exit) then error(err) end
        return ngx.status,page
    end
    ''')

    class StaticHandler(SimpleHTTPRequestHandler):
        def log_message(self, *unused):
            pass

    server = ThreadingHTTPServer(('127.0.0.1', 0), partial(StaticHandler, directory=str(ROOT / 'conf.d/admin')))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    origin = f'http://127.0.0.1:{server.server_port}'
    failures = []
    geo_status_unavailable = False
    hold_geo_status = None
    held_geo_responses = []

    def api_route(route):
        nonlocal hold_geo_status
        request = route.request
        url = urlsplit(request.url)
        if url.path == '/api/geo-status' and geo_status_unavailable:
            route.fulfill(status=503, content_type='application/json', body=json.dumps({'message': '区域状态暂不可用'}))
            return
        globals_ = vm.globals()
        globals_.method = request.method
        globals_.raw_body = request.post_data or ''
        globals_.headers = vm.table_from(request.headers)
        globals_.query = vm.table_from(dict(parse_qsl(url.query, keep_blank_values=True)))
        vm.globals().ngx.var = vm.table_from({
            'uri': url.path, 'remote_addr': '127.0.0.1', 'scheme': 'http',
            'cookie_session_id': 'a' * 64,
        })
        status, body = vm.eval('api_request')()
        if url.path == '/api/geo-status' and hold_geo_status:
            if hold_geo_status == 'failure':
                status, body = 503, json.dumps({'message': '旧状态请求失败'})
            elif hold_geo_status == 'invalid_json':
                status, body = 200, 'invalid-json'
            elif hold_geo_status == 'network_failure':
                status, body = 0, ''
            held_geo_responses.append((route, status, body))
            hold_geo_status = None
            return
        route.fulfill(status=status, content_type='application/json', body=body)

    try:
        with sync_playwright() as playwright:
            launch = {} if args.browser == 'chromium' else {'channel': args.browser}
            browser = playwright.chromium.launch(headless=True, **launch)
            context = browser.new_context(viewport={'width': 1440, 'height': 1100})
            context.add_init_script("sessionStorage.setItem('csrf_token', 'b'.repeat(64));")
            context.route('**/api/**', api_route)
            page = context.new_page()
            page.on('pageerror', lambda error: failures.append(str(error)))
            page.goto(origin + '/index.html#settings')
            expect(page.get_by_role('heading', name='区域控制', exact=True)).to_be_visible()
            expect(page.get_by_text('GeoIP 可用', exact=False)).to_be_visible()
            page.get_by_role('button', name='高级配置', exact=True).click()
            source = page.get_by_role('textbox', name='waf.conf 配置原文', exact=True)
            original = source.input_value()
            source.fill(original + '\ngeo_countries=ZZ\n')
            expect(page.get_by_role('alert')).to_contain_text('geo_countries 包含无效的国家/地区代码')
            expect(page.get_by_role('button', name='预览并保存', exact=True)).to_be_disabled()
            source.fill(original + '\ngeo_countries=cn, US,cn\n')
            expect(page.get_by_role('alert')).to_have_count(0)
            expect(page.get_by_role('button', name='预览并保存', exact=True)).to_be_enabled()
            source.fill(original)
            page.get_by_role('button', name='基础设置', exact=True).click()
            print('[PASS] 高级配置拒绝 ZZ，接受大小写、空格及重复的有效国家代码')
            page.locator('#cfg-geo_policy').select_option('deny')
            expect(page.get_by_role('alert')).to_contain_text('至少选择一个')
            page.locator('#geo-search').fill('US')
            page.locator('.geo-countries input[value="US"]').check()
            page.locator('#geo-search').fill('CN')
            page.locator('.geo-countries input[value="CN"]').check()
            page.locator('#geo-search').fill('US')
            expect(page.locator('.geo-countries input[value="US"]')).to_be_checked()
            page.locator('#geo-search').fill('CN')
            page.locator('.geo-countries input[value="CN"]').uncheck()
            page.get_by_role('button', name='预览并保存', exact=True).click()
            dialog = page.get_by_role('dialog', name='配置差异预览')
            expect(dialog).to_contain_text('拒绝指定地区')
            expect(dialog).to_contain_text('US')
            dialog.get_by_role('button', name='确认保存', exact=True).click()
            expect(page.locator('.config-editor .editor-dirty')).to_have_count(0)
            saved = (fixture.path / 'conf.d/waf.conf').read_text(encoding='utf-8')
            assert re.search(r'(?m)^geo_policy\s*=\s*deny\s*$', saved)
            assert re.search(r'(?m)^geo_countries\s*=\s*US\s*$', saved)
            assert vm.eval('WAF_CONFIG._geo_policy.mode') == 'off'
            page.get_by_role('button', name='立即重载', exact=True).click()
            expect(page.get_by_text('当前工作进程策略：拒绝指定地区', exact=False)).to_be_visible()
            assert vm.eval('WAF_CONFIG._geo_policy.mode') == 'deny'
            assert vm.eval('request')('8.8.8.8') == 403
            print('[PASS] 桌面地区搜索、多选保留、空列表校验、差异确认、真实保存与重载')

            if args.screenshot:
                page.get_by_role('heading', name='区域控制', exact=True).scroll_into_view_if_needed()
                page.screenshot(path=args.screenshot, full_page=True)
            page.set_viewport_size({'width': 390, 'height': 844})
            expect(page.locator('#cfg-geo_policy')).to_be_visible()
            assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
            print('[PASS] 390px 移动端布局无横向溢出')

            # The browser initially queries today's date, before we select the fixture clock's day.
            today = page.evaluate('getTodayString()')
            browser_logs = fixture.path / 'logs' / today
            browser_logs.mkdir(exist_ok=True)
            (browser_logs / '.keep').touch()
            day = vm.eval('ngx.today()')
            folder = fixture.path / 'logs' / day
            folder.mkdir(exist_ok=True)
            event = vm.eval('py_encode(logs[#logs])')
            vm.execute('''
                method='POST';headers={['content-type']='application/json'}
                raw_body=string.rep('[',17)..'1'..string.rep(']',17)
                assert(request('1.1.1.1','/orders')==413)
            ''')
            capacity = vm.eval('py_encode(logs[#logs])')
            (folder / 'app.example.log').write_text(event + '\n' + capacity + '\n', encoding='utf-8')
            page.set_viewport_size({'width': 1440, 'height': 1100})
            page.get_by_role('link', name='安全事件', exact=True).click()
            page.get_by_label('日期', exact=True).fill(day)
            page.locator('select').filter(has=page.locator('option[value="region"]')).select_option('region')
            expect(page.get_by_role('cell', name='区域访问控制', exact=True)).to_be_visible()
            expect(page.get_by_role('cell', name='已阻断', exact=True)).to_be_visible()
            expect(page.get_by_role('button', name='加黑', exact=True)).to_have_count(0)
            page.get_by_role('button', name='详情', exact=True).click()
            expect(page.get_by_role('heading', name='区域策略', exact=True)).to_be_visible()
            expect(page.get_by_role('button', name='一键加黑', exact=True)).to_have_count(0)
            page.keyboard.press('Escape')
            print('[PASS] 独立区域事件查询、403处置、策略详情和禁止一键加黑')
            page.locator('select').filter(has=page.locator('option[value="capacity"]')).select_option('capacity')
            expect(page.get_by_role('cell', name='检查容量限制')).to_contain_text('JSON complexity limit exceeded')
            expect(page.get_by_role('cell', name='413 超限拒绝', exact=True)).to_be_visible()
            expect(page.get_by_role('button', name='加黑', exact=True)).to_have_count(0)
            print('[PASS] 容量限制独立查询，显示 413 且不提供加黑操作')

            vm.execute("lookup_failure='error'")
            page.get_by_role('link', name='系统设置', exact=True).click()
            expect(page.get_by_text('GeoIP 不可用', exact=False)).to_be_visible()
            assert not failures, failures
            print('[PASS] 数据库查询故障状态可见，无页面脚本错误')

            geo_status_unavailable = True
            page.get_by_role('link', name='安全事件', exact=True).click()
            page.get_by_role('link', name='系统设置', exact=True).click()
            expect(page.get_by_role('alert')).to_contain_text('区域状态读取失败')
            expect(page.locator('#geo-search')).to_be_enabled()
            expect(page.locator('.geo-countries input[value="US"]')).to_be_checked()
            page.get_by_role('button', name='高级配置', exact=True).click()
            source = page.get_by_role('textbox', name='waf.conf 配置原文', exact=True)
            cached_original = source.input_value()
            source.fill(cached_original + '\ngeo_countries=ZZ\n')
            expect(page.get_by_role('alert').filter(has_text='geo_countries 包含无效的国家/地区代码。')).to_be_visible()
            expect(page.get_by_role('button', name='预览并保存', exact=True)).to_be_disabled()
            source.fill(cached_original)
            page.get_by_role('button', name='基础设置', exact=True).click()
            page.locator('#cfg-cc_limit').fill('123')
            page.get_by_role('button', name='预览并保存', exact=True).click()
            page.get_by_role('dialog', name='配置差异预览').get_by_role('button', name='确认保存', exact=True).click()
            expect(page.locator('.config-editor .editor-dirty')).to_have_count(0)
            saved = (fixture.path / 'conf.d/waf.conf').read_text(encoding='utf-8')
            assert re.search(r'(?m)^cc_limit\s*=\s*123\s*$', saved)
            print('[PASS] 状态刷新失败保留国家代码和已选项，仍可保存 CC 配置，ZZ 仍禁止保存')

            page.reload()
            expect(page.get_by_role('alert')).to_contain_text('区域状态读取失败')
            expect(page.locator('#geo-search')).to_be_disabled()
            page.locator('#cfg-cc_limit').fill('124')
            page.locator('#cfg-geo_policy').select_option('off')
            page.get_by_role('button', name='预览并保存', exact=True).click()
            page.get_by_role('dialog', name='配置差异预览').get_by_role('button', name='确认保存', exact=True).click()
            expect(page.locator('.config-editor .editor-dirty')).to_have_count(0)
            saved = (fixture.path / 'conf.d/waf.conf').read_text(encoding='utf-8')
            assert re.search(r'(?m)^cc_limit\s*=\s*124\s*$', saved)
            assert re.search(r'(?m)^geo_policy\s*=\s*off\s*$', saved)
            assert re.search(r'(?m)^geo_countries\s*=\s*US\s*$', saved)
            page.get_by_role('button', name='高级配置', exact=True).click()
            source = page.get_by_role('textbox', name='waf.conf 配置原文', exact=True)
            source.fill(saved + '\ngeo_countries=CN\n')
            expect(page.get_by_role('alert').filter(has_text='请先成功读取区域状态，再校验国家/地区代码。')).to_be_visible()
            expect(page.get_by_role('button', name='预览并保存', exact=True)).to_be_disabled()
            source.fill(saved + '\ngeo_countries=ZZ\n')
            expect(page.get_by_role('button', name='预览并保存', exact=True)).to_be_disabled()
            print('[PASS] 首次状态加载失败可保存未改地区列表的配置及关闭策略，但不能改写地区代码')

            geo_status_unavailable = False
            page.get_by_role('button', name='基础设置', exact=True).click()
            page.get_by_role('button', name='重试', exact=True).click()
            expect(page.get_by_role('alert').filter(has_text='geo_countries 包含无效的国家/地区代码。')).to_be_visible()
            expect(page.get_by_role('button', name='预览并保存', exact=True)).to_be_disabled()
            page.get_by_role('button', name='高级配置', exact=True).click()
            source.fill(saved)
            assert not failures, failures
            print('[PASS] 重试恢复国家代码校验，非法代码仍被拒绝，无页面脚本错误')

            vm.execute('lookup_failure=nil')
            for old_result in ('success', 'failure', 'invalid_json', 'network_failure'):
                page.get_by_role('link', name='安全事件', exact=True).click()
                hold_geo_status = old_result
                page.get_by_role('link', name='系统设置', exact=True).click()
                # 暂存旧响应后通过真实重载发起新请求，让新版本状态先到达。
                latest_version = vm.eval('WAF_CONFIG._geo_policy.version') + 1
                page.get_by_role('button', name='重载配置', exact=True).click()
                status_panel = page.get_by_role('status').filter(has_text='GeoIP 可用')
                expect(status_panel).to_contain_text('当前工作进程策略：关闭')
                expect(status_panel).to_contain_text(f'版本 {latest_version}')
                assert len(held_geo_responses) == 1
                old_route, old_status, old_body = held_geo_responses.pop()
                old_version = json.loads(old_body)['data']['version'] if old_result == 'success' else None
                if old_version is not None:
                    assert old_version < latest_version
                if old_status:
                    old_route.fulfill(status=old_status, content_type='application/json', body=old_body)
                else:
                    old_route.abort('failed')
                page.wait_for_load_state('networkidle')
                expect(status_panel).to_contain_text('当前工作进程策略：关闭')
                expect(status_panel).to_contain_text(f'版本 {latest_version}')
                expect(page.get_by_role('alert')).to_have_count(0)
                expect(page.locator('.geo-countries input[value="US"]')).to_be_checked()
                expect(page.locator('.identity small')).to_have_text('API 连接正常')
                page.set_viewport_size({'width': 390, 'height': 844})
                expect(page.locator('.mobile-bar small')).to_have_text('API 连接正常')
                page.set_viewport_size({'width': 1440, 'height': 1100})
                print(f'[PASS] 旧 {old_result} 响应晚于重载后的新响应，不覆盖最新策略、版本、错误或连接状态')
            assert not failures, failures
            # An independent editor saves after this client read the file.
            page.get_by_role('button', name='高级配置', exact=True).click()
            draft = source.input_value() + '\ncc_seconds=44\n'
            source.fill(draft)
            target = fixture.path / 'conf.d/waf.conf'
            newer = target.read_text(encoding='utf-8') + '\ncc_limit=456\n'
            target.write_text(newer, encoding='utf-8')
            page.get_by_role('button', name='预览并保存', exact=True).click()
            dialog.get_by_role('button', name='确认保存', exact=True).click()
            conflict = page.get_by_role('textbox', name='保存冲突：waf.conf', exact=True)
            expect(conflict).to_have_value(re.compile(r'草稿已保留[\s\S]+cc_limit=456'))
            expect(source).to_have_value(draft)
            assert target.read_text(encoding='utf-8') == newer
            print('[PASS] 并发编辑返回冲突、展示差异并保留草稿和更新后的文件')
            assert not failures, failures
            context.close()
            browser.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        fixture.doCleanups()


if __name__ == '__main__':
    main()
