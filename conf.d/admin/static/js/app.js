const { createApp, markRaw } = Vue;

const VALID_PAGES = ['dashboard', 'rules', 'blackwhitelist', 'logs', 'settings'];
const PENDING_RELOAD_KEY = 'waf_pending_reload';

function getTodayString(offsetDays = 0) {
    const d = new Date();
    d.setDate(d.getDate() + offsetDays);
    const y = d.getFullYear();
    const m = String(d.getMonth() + 1).padStart(2, '0');
    const day = String(d.getDate()).padStart(2, '0');
    return `${y}-${m}-${day}`;
}

function isValidIpv4OrCidr(entry) {
    const parts = entry.split('/');
    if (parts.length > 2) return false;
    const ip = parts[0];
    const octets = ip.split('.');
    if (octets.length !== 4) return false;
    for (const o of octets) {
        if (!/^\d+$/.test(o)) return false;
        const n = Number(o);
        if (n < 0 || n > 255) return false;
    }
    if (parts.length === 2) {
        if (!/^\d+$/.test(parts[1])) return false;
        const prefix = Number(parts[1]);
        if (prefix < 0 || prefix > 32) return false;
    }
    return true;
}

function isValidIpOrCidr(entry) {
    if (isValidIpv4OrCidr(entry)) return true;
    const parts = entry.split('/');
    if (parts.length > 2 || !parts[0].includes(':') || !/^[0-9a-fA-F:.]+$/.test(parts[0])) return false;
    try {
        new URL(`http://[${parts[0]}]/`);
    } catch (error) {
        if (error instanceof TypeError) return false;
        throw error;
    }
    if (parts.length === 2) {
        if (!/^\d+$/.test(parts[1])) return false;
        const prefix = Number(parts[1]);
        if (prefix < 0 || prefix > 128) return false;
    }
    return true;
}

function isValidHost(entry) {
    // Allow hostname, wildcard prefix (*.example.com), IPv4, optional port
    return /^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)*(:\d{1,5})?$/.test(entry);
}

function aggregateTopEntries(entries, maxSlices = 8) {
    if (entries.length <= maxSlices) return entries;
    const sorted = [...entries].sort((a, b) => (Number(b[1]) || 0) - (Number(a[1]) || 0));
    const head = sorted.slice(0, maxSlices - 1);
    const tailSum = sorted.slice(maxSlices - 1).reduce((acc, item) => acc + (Number(item[1]) || 0), 0);
    if (tailSum > 0) {
        head.push(['其他', tailSum]);
    }
    return head;
}

function listEntries(text) {
    return new Set(text.split('\n').map(line => line.split('#', 1)[0].trim()).filter(Boolean));
}

const desktop = window.matchMedia('(min-width: 1024px)');
const app = createApp({
    components: { ListEditor, ConfigEditor, MetricCard, StatusBadge, ChartPanel, EventTable, OverlayPanel, ToastStack },
    data() {
        const initialHash = (window.location.hash || '').replace(/^#/, '');
        const initialPage = VALID_PAGES.includes(initialHash) ? initialHash : 'dashboard';
        const storedUser = sessionStorage.getItem('admin_username') || '管理员';

        return {
            currentPage: initialPage,
            isSidebarOpen: false,
            pendingRequests: 0,
            showGlobalLoading: false,
            loadingDelayTimer: null,
            apiHealthy: null,
            runtimeMode: '',
            desktop: desktop.matches,
            icons: {
                dashboard: 'M3 3h7v9H3zM14 3h7v5h-7zM3 16h7v5H3zM14 12h7v9h-7z',
                logs: 'M4 3h16v18H4zM8 8h8M8 12h8M8 16h5',
                rules: 'M12 2l9 4v5q0 7-9 11-9-4-9-11V6zM8 11l3 3 5-5',
                blackwhitelist: 'M3 6h3M9 6h12M3 12h3M9 12h12M3 18h3M9 18h12',
                settings: 'M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10M7 4h4v4H7zM13 10h4v4h-4zM7 16h4v4H7z'
            },
            pages: { dashboard: '安全概览', logs: '安全事件', rules: '防护规则', blackwhitelist: '黑白名单', settings: '系统设置' },
            adminUsername: storedUser,
            hasPendingReload: sessionStorage.getItem(PENDING_RELOAD_KEY) === 'true',
            pendingConfig: sessionStorage.getItem('waf_pending_config') === 'true',

            // Queue-based toast notifications
            toasts: [],
            toastSeq: 0,
            toastTimers: {},
            toastMeta: {},

            // Detail modal
            modal: {
                show: false,
                title: '',
                content: '',
                type: 'rule',
                rawObject: null
            },
            modalCopied: false,
            modalCopyTimer: null,

            // Custom confirm dialog
            confirmDialog: {
                show: false,
                title: '',
                message: '',
                confirmText: '确定',
                cancelText: '取消',
                danger: false
            },
            confirmResolver: null,

            // Per-action loading states
            reloadingConfig: false,
            savingFile: '',
            blockingIps: {},
            togglingRule: '',
            rulesError: '',
            loadingRules: false,

            // Dashboard data & view controls
            dashboardTab: 'overview',
            dashboardTabs: { overview: '态势概览', threat: '攻击分析', traffic: '流量画像' },
            statsRequest: 0,
            statsController: null,
            statsError: '',
            loadedPeriod: '',
            autoRefreshEnabled: true,
            autoRefreshInterval: 30,
            autoRefreshCountdown: 30,
            refreshTimer: null,
            statsPeriod: 'day',
            periodOptions: [
                { key: 'day', label: '今日' },
                { key: 'week', label: '近7天' },
                { key: 'month', label: '近30天' },
                { key: 'hour', label: '当前小时' },
                { key: 'process', label: '启动至今' }
            ],
            dashboardStats: {
                totalRequests: 0,
                suspiciousRequests: 0,
                ruleHits: 0,
                blockedRequests: 0,
                geoDeniedRequests: 0,
                vulnRequests: 0,
                ccRequests: 0,
                attackIpsCount: 0,
                vulnIpsCount: 0,
                ccIpsCount: 0,
                attackTypesCount: 0,
                domainCount: 1,
                blockRate: '0%',
                reportTime: '',
                attackTypesList: [],
                attackTargets: { '数据': 0, '应用': 0, '服务器': 0, '文件': 0, '其他': 0 },
                attackTargetsRadar: { labels: ['数据', '其他', '应用', '服务器', '文件'], values: [0, 0, 0, 0, 0], max: 100 },
                attackTrend: { hours: [], vuln: [], cc: [], total: [] },
                attackGeo: [],
                maliciousIps: { all: [], vuln: [], cc: [] },
                securitySummary: {},
                challengeStats: { issued: 0, passed: 0, failed: 0 },
                recentAttacks: []
            },
            trafficProfileData: {
                systemTypes: {},
                hosts: {},
                statusCodes: {},
                topIps: {}
            },
            selectedIpTab: 'all',
            isIpsExpanded: false,
            selectedAttackFilter: '',
            isAttacksExpanded: false,
            chartInstances: {},

            // Rules data
            rules: [],
            ruleFilter: {
                keyword: '',
                level: 'all',
                status: 'all'
            },

            // Black/White lists data & snapshots
            listContents: {
                blackIp: '',
                whiteIp: '',
                whitehost: ''
            },
            savedListContents: {
                blackIp: '',
                whiteIp: '',
                whitehost: ''
            },
            fileStates: { blackIp: 'loading', whiteIp: 'loading', whitehost: 'loading', 'waf.conf': 'loading' },
            fileErrors: {},
            fileRequests: {},
            fileRevisions: {},
            statsCoverage: {},
            otherCounts: {},
            logDropped: 0,

            // Logs data
            logs: [],
            logQuery: {
                host: '',
                date: getTodayString(0),
                limit: 100,
                kind: 'all'
            },
            logKeyword: '',
            logQueryId: 0,
            logsLoading: false,
            logError: '',
            appliedQuery: '',

            // Settings data
            configContent: '',
            savedConfigContent: '',
            geoStatus: null,
            geoCountryCodes: null,
            geoError: '',
            geoStatusRequest: 0,

            // Palette tokens
            chartColors: [
                '#6366f1', // Indigo
                '#0d9488', // Teal
                '#f43f5e', // Rose
                '#f59e0b', // Amber
                '#0284c7', // Sky
                '#8b5cf6', // Violet
                '#10b981', // Emerald
                '#475569', // Slate
                '#ec4899', // Pink
                '#eab308', // Yellow
                '#06b6d4', // Cyan
                '#84cc16'  // Lime
            ]
        };
    },
    computed: {
        isLoading() {
            return this.pendingRequests > 0;
        },
        adminInitial() {
            const name = (this.adminUsername || 'A').trim();
            return name.charAt(0).toUpperCase() || 'A';
        },
        pageTitle() { return this.pages[this.currentPage]; },
        writing() {
            return Boolean(this.savingFile || this.togglingRule || this.reloadingConfig || Object.keys(this.blockingIps).length);
        },
        apiTone() { return this.apiHealthy === null ? '' : this.apiHealthy ? 'positive' : 'danger-text'; },
        trendSummary() {
            const { hours, vuln, cc } = this.dashboardStats.attackTrend;
            return hours.map((hour, i) => `${hour} 漏洞 ${vuln[i]}、CC ${cc[i]}`).join('；');
        },
        typeSummary() {
            return this.dashboardStats.attackTypesList.map(item => `${item.name} ${item.value} 次`).join('；');
        },
        geoSummary() {
            return this.dashboardStats.attackGeo.slice(0, 10).map(item => `${item.name} ${item.value} 次`).join('；');
        },
        radarSummary() {
            const { labels, values } = this.dashboardStats.attackTargetsRadar;
            return labels.map((label, i) => `${label} ${values[i]}`).join('；');
        },
        trafficSummaries() {
            const summaries = {};
            for (const [key, data] of Object.entries(this.trafficProfileData)) {
                const entries = Object.entries(data);
                const rows = key === 'topIps' ? entries.sort((a,b) => b[1] - a[1]).slice(0,10) : aggregateTopEntries(entries);
                summaries[key] = rows.map(([label, count]) => `${label} ${count} 次`).join('；');
            }
            return summaries;
        },
        securityFacts() {
            const s = this.dashboardStats.securitySummary;
            return {
                '统计周期': this.statsPeriodLabel,
                '实际阻断': `${this.formatNumber(this.dashboardStats.blockedRequests)} 次`,
                '样本最近检测': s.last_attack_time || '—',
                '样本最早漏洞检测': s.first_vuln_time || '—',
                '样本最早来源': `${s.first_vuln_ip || '—'} · ${s.first_vuln_location || '—'}`,
                '样本最早类型': s.first_vuln_type || '—',
                '高频来源': `${s.top_vuln_ip || '—'} · ${s.top_vuln_location || '—'} · ${s.top_vuln_count || 0} 次 (${s.top_vuln_percent || '0%'})`,
                '漏洞高峰': `${s.peak_vuln_hour || '—'} · 累计 ${s.peak_vuln_count || 0} 次`,
                'CC 高峰': `${s.peak_cc_hour || '—'} · 累计 ${s.peak_cc_count || 0} 次`
            };
        },
        apiLabel() {
            return this.apiHealthy === null ? '正在连接' : this.apiHealthy ? 'API 连接正常' : 'API 连接异常';
        },
        modeLabel() {
            return (this.apiHealthy && { monitor: '监控模式', protection: '防护模式', off: '防护已关闭' }[this.runtimeMode]) || '防护状态未知';
        },
        statsPeriodLabel() {
            switch (this.statsPeriod) {
                case 'day': return '今日';
                case 'week': return '近7天';
                case 'month': return '近30天';
                case 'hour': return '当前小时';
                case 'process': return '启动至今';
                default: return '今日';
            }
        },
        hasAttackTypeData() {
            return Array.isArray(this.dashboardStats.attackTypesList) && this.dashboardStats.attackTypesList.length > 0;
        },
        hasAttackGeoData() {
            return Array.isArray(this.dashboardStats.attackGeo) && this.dashboardStats.attackGeo.length > 0;
        },
        displayedMaliciousIps() {
            const mal = this.dashboardStats.maliciousIps;
            const list = (mal && Array.isArray(mal[this.selectedIpTab])) ? mal[this.selectedIpTab] : [];
            if (!this.isIpsExpanded) {
                return list.slice(0, 10);
            }
            return list;
        },
        totalMaliciousIpsCount() {
            const mal = this.dashboardStats.maliciousIps;
            const list = (mal && Array.isArray(mal[this.selectedIpTab])) ? mal[this.selectedIpTab] : [];
            return list.length;
        },
        filteredRecentAttacks() {
            const list = Array.isArray(this.dashboardStats.recentAttacks) ? this.dashboardStats.recentAttacks : [];
            if (!this.selectedAttackFilter) return list;
            return list.filter(item => {
                if (!item) return false;
                return (item.category || item.category_name || item.attack_type) === this.selectedAttackFilter;
            });
        },
        displayedRecentAttacks() {
            if (!this.isAttacksExpanded) {
                return this.filteredRecentAttacks.slice(0, 10);
            }
            return this.filteredRecentAttacks;
        },
        totalRecentAttacksCount() {
            return this.filteredRecentAttacks.length;
        },
        enabledRulesCount() {
            return this.rules.filter(r => r.active).length;
        },
        filteredRules() {
            const kw = (this.ruleFilter.keyword || '').toLowerCase();
            return this.rules.filter(rule => {
                if (this.ruleFilter.level !== 'all') {
                    const lvl = (rule.level === 'high' || rule.level === 'medium') ? rule.level : 'low';
                    if (lvl !== this.ruleFilter.level) return false;
                }
                if (this.ruleFilter.status === 'enabled' && !rule.enabled) return false;
                if (this.ruleFilter.status === 'disabled' && rule.enabled) return false;
                if (kw) {
                    const haystack = `${rule.name} ${rule.file} ${rule.desc} ${rule.position}`.toLowerCase();
                    if (!haystack.includes(kw)) return false;
                }
                return true;
            });
        },
        hasAnyListDirty() {
            return this.isListDirty('blackIp') || this.isListDirty('whiteIp') || this.isListDirty('whitehost');
        },
        isConfigDirty() {
            return this.configContent !== this.savedConfigContent;
        },
        logParams() {
            return new URLSearchParams(this.logQuery).toString();
        },
        filteredLogs() {
            const kw = this.logKeyword.toLowerCase();
            if (!kw) return this.logs;
            return this.logs.filter(log => {
                const haystack = [log.ip, log.ip_location, log.host || log.headers?.host, log.attack_type, log.category_name, log.audit_reason, log.geo?.reason, log.geo?.country_code, log.request_uri, log.http_method].join(' ');
                return haystack.toLowerCase().includes(kw);
            });
        },
        modalSummary() {
            const obj = this.modal.rawObject;
            if (!obj || typeof obj !== 'object') return null;
            const raw = (obj.raw && typeof obj.raw === 'object') ? obj.raw : obj;
            const headers = (raw.headers && typeof raw.headers === 'object') ? raw.headers : {};
            return {
                time: obj.time || this.formatDate(raw.request_time) || '-',
                ip: obj.ip || raw.ip || '-',
                location: obj.location || raw.ip_location || '未知',
                audit: this.isAuditLog(raw),
                region: this.isRegionLog(raw) ? raw.geo : null,
                reason: raw.audit_reason,
                rule: raw.rule_match,
                hits: raw.rule_hits,
                disposition: this.getAttackDisposition(obj).label,
                attackType: this.isAuditLog(raw) ? (raw.category_name || '审计留档') : (obj.attack_type || obj.type || raw.category_name || raw.attack_type || '安全事件'),
                host: obj.host || headers.host || raw.host || '-',
                method: obj.method || raw.http_method || 'GET',
                uri: obj.request_uri || obj.url || obj.uri || raw.request_uri || '-',
                payload: obj.payload || obj.request_data || raw.request_data || ''
            };
        }
    },
    methods: {
        // --- Layout & Keyboard ---
        toggleSidebar() {
            this.isSidebarOpen = !this.isSidebarOpen;
        },
        closeSidebar() {
            this.isSidebarOpen = false;
        },
        updateLayout() {
            this.desktop = desktop.matches;
            if (this.desktop) this.closeSidebar();
            this.resizeCharts();
        },
        closeModal() { this.modal.show = false; },
        handleBeforeUnload(e) {
            if (this.hasAnyListDirty || this.isConfigDirty || this.writing) {
                e.preventDefault();
                e.returnValue = '';
            }
        },
        handleHashChange() {
            const hashPage = window.location.hash.slice(1) || 'dashboard';
            if (VALID_PAGES.includes(hashPage) && hashPage !== this.currentPage) {
                this.switchPage(hashPage, true);
            }
        },

        // --- Confirm Dialog ---
        openConfirm({ title, message, confirmText = '确定', cancelText = '取消', danger = false }) {
            if (this.confirmDialog.show) return Promise.resolve(false);
            return new Promise((resolve) => {
                this.confirmDialog = {
                    show: true,
                    title,
                    message,
                    confirmText,
                    cancelText,
                    danger
                };
                this.confirmResolver = resolve;
            });
        },
        resolveConfirm(accepted) {
            this.confirmDialog.show = false;
            if (this.confirmResolver) {
                const fn = this.confirmResolver;
                this.confirmResolver = null;
                fn(Boolean(accepted));
            }
        },

        // --- Pending Reload State ---
        setPendingReload(flag) {
            this.hasPendingReload = Boolean(flag);
            if (this.hasPendingReload) {
                sessionStorage.setItem(PENDING_RELOAD_KEY, 'true');
            } else {
                sessionStorage.removeItem(PENDING_RELOAD_KEY);
            }
        },

        // --- Toast Notification Queue ---
        getDefaultToastDuration(type) {
            switch (type) {
                case 'error': return 7000;
                case 'warning': return 6000;
                case 'success': return 5000;
                default: return 4500;
            }
        },
        showToast(message, type = 'info', duration) {
            const id = ++this.toastSeq;
            const ms = typeof duration === 'number' ? duration : this.getDefaultToastDuration(type);
            this.toasts.push({ id, message: String(message || ''), type });
            if (this.toasts.length > 5) {
                const oldest = this.toasts[0];
                if (oldest) this.dismissToast(oldest.id);
            }
            if (ms > 0) {
                this.toastMeta[id] = { remaining: ms, startedAt: Date.now(), paused: false };
                this.toastTimers[id] = setTimeout(() => {
                    this.dismissToast(id);
                }, ms);
            }
        },
        pauseToast(id) {
            const meta = this.toastMeta[id];
            if (!meta || meta.paused) return;
            meta.paused = true;
            if (this.toastTimers[id]) {
                clearTimeout(this.toastTimers[id]);
                delete this.toastTimers[id];
            }
            const elapsed = Date.now() - meta.startedAt;
            meta.remaining = Math.max(1500, meta.remaining - elapsed);
        },
        resumeToast(id) {
            const meta = this.toastMeta[id];
            if (!meta || !meta.paused) return;
            meta.paused = false;
            meta.startedAt = Date.now();
            this.toastTimers[id] = setTimeout(() => {
                this.dismissToast(id);
            }, meta.remaining);
        },
        dismissToast(id) {
            if (this.toastTimers[id]) {
                clearTimeout(this.toastTimers[id]);
                delete this.toastTimers[id];
            }
            delete this.toastMeta[id];
            const idx = this.toasts.findIndex(t => t.id === id);
            if (idx !== -1) {
                this.toasts.splice(idx, 1);
            }
        },
        startLoadingIndicator() {
            this.pendingRequests++;
            if (!this.showGlobalLoading && !this.loadingDelayTimer) {
                this.loadingDelayTimer = setTimeout(() => {
                    this.loadingDelayTimer = null;
                    if (this.pendingRequests > 0) {
                        this.showGlobalLoading = true;
                    }
                }, 200);
            }
        },
        stopLoadingIndicator() {
            this.pendingRequests = Math.max(0, this.pendingRequests - 1);
            if (this.pendingRequests === 0) {
                if (this.loadingDelayTimer) {
                    clearTimeout(this.loadingDelayTimer);
                    this.loadingDelayTimer = null;
                }
                this.showGlobalLoading = false;
            }
        },

        // --- Copy Modal Content ---
        async copyModalContent() {
            const text = this.modal.content || '';
            if (!text) return;
            try {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    await navigator.clipboard.writeText(text);
                } else {
                    const ta = document.createElement('textarea');
                    ta.value = text;
                    ta.style.position = 'fixed';
                    ta.style.opacity = '0';
                    document.body.appendChild(ta);
                    ta.select();
                    const copied = document.execCommand('copy');
                    ta.remove();
                    if (!copied) throw new Error('复制命令未执行');
                }
                this.modalCopied = true;
                clearTimeout(this.modalCopyTimer);
                this.modalCopyTimer = setTimeout(() => {
                    this.modalCopied = false;
                }, 2000);
                this.showToast('已复制到剪贴板', 'success', 2000);
            } catch (err) {
                this.showToast('复制失败，请手动选中复制', 'error');
            }
        },

        // --- Unified API Client ---
        async apiRequest(url, options = {}, silent = false, isCurrent) {
            try {
                if (!silent) this.startLoadingIndicator();
                const headers = {
                    'Content-Type': 'application/json',
                    ...options.headers
                };
                const method = (options.method || 'GET').toUpperCase();
                if (method === 'POST' || method === 'PUT' || method === 'DELETE') {
                    const csrfToken = sessionStorage.getItem('csrf_token');
                    if (csrfToken) {
                        headers['X-CSRF-Token'] = csrfToken;
                    }
                }
                const response = await fetch(url, {
                    ...options,
                    headers: headers
                });

                if (isCurrent && !isCurrent()) return null;
                if (response.status === 401) {
                    sessionStorage.removeItem('csrf_token');
                    window.location.href = 'login.html';
                    return null;
                }
                const envelope = await response.json();
                if (isCurrent && !isCurrent()) return null;
                const data = envelope?.data;
                this.apiHealthy = response.status < 500 && envelope?.code === response.status && data != null;
                if (!response.ok || envelope?.code !== 200 || data == null) {
                    const error = new Error(data?.message || (response.ok ? '服务响应格式错误' : `请求失败 (HTTP ${response.status})`));
                    error.status = response.status;
                    error.savedRevision = data?.saved && data.revision;
                    throw error;
                }
                if (data.success === false) throw new Error(data.message || '操作未执行，请刷新核对');
                if (method !== 'GET' && url !== '/api/logout' && data.success !== true) {
                    throw new Error('未收到保存成功的确认，请刷新核对');
                }
                return data;
            } catch (error) {
                if (isCurrent && !isCurrent()) return null;
                if (error.name === 'AbortError' || options.signal?.aborted) throw error;
                if (error instanceof TypeError || error instanceof SyntaxError) this.apiHealthy = false;
                if (error instanceof SyntaxError) error = new Error('接口未返回有效 JSON');
                if (!silent) this.showToast(error.message || '网络请求异常', 'error');
                throw error;
            } finally {
                if (!silent) this.stopLoadingIndicator();
            }
        },

        // --- Formatters ---
        formatNumber(num) {
            if (num == null) return '0';
            const n = Number(num);
            if (isNaN(n)) return num.toString();
            return n.toLocaleString('en-US');
        },
        formatDate(dateStr) {
            if (!dateStr) return '-';
            const date = new Date(dateStr);
            return isNaN(date.getTime()) ? dateStr : date.toLocaleString('zh-CN');
        },
        isRegionLog(log) {
            return Boolean(log && (log.event_kind === 'region' || log.attack_type === 'Region Control'));
        },
        isAuditLog(log) {
            return Boolean(log && !this.isRegionLog(log) && (log.audit_only === true || log.action === 'audit' || log.is_attack === false || log.attack_type === 'Request Audited'));
        },
        getAttackDisposition(attack) {
            const raw = (attack.raw && typeof attack.raw === 'object') ? attack.raw : attack;
            if (raw.audit_kind === 'capacity') {
                return raw.status === 413 ? { label: '413 超限拒绝', cls: 'bg-amber-100 text-amber-800' }
                    : { label: '超限监控', cls: 'bg-sky-100 text-sky-800' };
            }
            if (this.isAuditLog(raw) || raw.action === 'audit') {
                return { label: '审计留档', cls: 'bg-sky-100 text-sky-800' };
            }
            if (raw.action === 'monitor') return { label: '监控记录', cls: 'bg-sky-100 text-sky-800' };
            if (raw.action === 'allow') return { label: '计分放行', cls: 'bg-amber-100 text-amber-800' };
            if (raw.action === 'block') return { label: '已阻断', cls: 'bg-rose-100 text-rose-800' };
            const t = String(attack.attack_type || attack.type || attack.category || '');
            if (t.includes('人机') || raw.action === 'challenge') {
                return { label: '人机挑战', cls: 'bg-amber-100 text-amber-800' };
            }
            return { label: '未标明', cls: 'bg-slate-100 text-slate-700' };
        },

        // --- Navigation ---
        async switchPage(page, fromHash = false) {
            if (!VALID_PAGES.includes(page)) page = 'dashboard';
            if (page === this.currentPage) {
                this.closeSidebar();
                return;
            }

            if (this.writing || this.confirmDialog.show || layers.some(layer => layer.root.classList.contains('editor-layer'))) {
                if (fromHash) history.replaceState(null, '', `#${this.currentPage}`);
                if (this.writing) this.showToast('请等待当前操作完成', 'info');
                return;
            }
            if (this.modal.show) this.closeModal();
            const leavingDirtyLists = this.currentPage === 'blackwhitelist' && this.hasAnyListDirty;
            const leavingDirtySettings = this.currentPage === 'settings' && this.isConfigDirty;
            if (leavingDirtyLists || leavingDirtySettings) {
                const confirmed = await this.openConfirm({
                    title: '放弃未保存的更改？',
                    message: leavingDirtyLists
                        ? '当前黑白名单存在未保存的编辑内容，切换页面将丢失这些修改。'
                        : '当前 waf.conf 配置文件存在未保存的编辑内容，切换页面将丢失这些修改。',
                    confirmText: '放弃并切换',
                    cancelText: '留在当前页',
                    danger: true
                });
                if (!confirmed) {
                    if (fromHash && window.location.hash !== `#${this.currentPage}`) {
                        history.replaceState(null, '', `#${this.currentPage}`);
                    }
                    return;
                }
            }

            if (leavingDirtyLists) Object.assign(this.listContents, this.savedListContents);
            if (leavingDirtySettings) this.configContent = this.savedConfigContent;
            this.currentPage = page;
            this.closeSidebar();
            window.scrollTo(0, 0);
            if (!fromHash && window.location.hash !== `#${page}`) {
                window.location.hash = `#${page}`;
            }

            await this.loadPageData(page);

            if (page === 'dashboard') {
                this.$nextTick(() => {
                    this.resizeCharts();
                });
            }
        },
        switchDashboardTab(tab) {
            this.dashboardTab = tab;
            this.selectedAttackFilter = '';
            this.isAttacksExpanded = false;
            this.$nextTick(() => {
                this.renderDashboardCharts();
                this.resizeCharts();
            });
        },
        toggleAutoRefresh() {
            this.autoRefreshEnabled = !this.autoRefreshEnabled;
            if (this.autoRefreshEnabled) {
                this.autoRefreshCountdown = this.autoRefreshInterval;
            }
            this.showToast(
                this.autoRefreshEnabled ? '已恢复 30 秒自动刷新' : '已暂停仪表盘自动刷新',
                'info',
                2200
            );
        },
        hasTrafficData(key) {
            const obj = this.trafficProfileData[key];
            return Boolean(obj && typeof obj === 'object' && Object.keys(obj).length > 0);
        },
        getDoughnutLegendPosition() {
            return window.innerWidth < 640 ? 'bottom' : 'right';
        },
        resizeCharts() {
            const legendPos = this.getDoughnutLegendPosition();
            Object.entries(this.chartInstances).forEach(([key, chart]) => {
                if (!chart || !chart.canvas.getClientRects().length) return;
                if (chart.config?.type === 'doughnut' && chart.options?.plugins?.legend) {
                    if (chart.options.plugins.legend.position !== legendPos) {
                        chart.options.plugins.legend.position = legendPos;
                    }
                }
                chart.resize();
                chart.update('none');
            });
        },
        async loadPageData(page) {
            switch (page) {
                case 'dashboard':
                    await this.loadDashboardData();
                    break;
                case 'rules':
                    await this.loadRules();
                    break;
                case 'blackwhitelist':
                    await Promise.all(Object.keys(this.listContents).map(file => this.loadFile(file)));
                    break;
                case 'logs':
                    await this.loadLogs();
                    break;
                case 'settings':
                    await Promise.all([this.loadFile('waf.conf'), this.loadGeoStatus()]);
                    break;
            }
        },

        // --- Dashboard Methods ---
        changeStatsPeriod(period) {
            this.statsPeriod = period;
            this.selectedAttackFilter = '';
            this.isAttacksExpanded = false;
            this.loadDashboardData(false);
        },
        getMaliciousIpsCount(tab) {
            const mal = this.dashboardStats.maliciousIps;
            const list = mal && Array.isArray(mal[tab]) ? mal[tab] : [];
            return list.length;
        },
        async loadDashboardData(silent = false) {
            this.autoRefreshCountdown = this.autoRefreshInterval;
            const id = ++this.statsRequest;
            const period = this.statsPeriod;
            this.statsController?.abort();
            const controller = new AbortController();
            this.statsController = controller;
            this.statsError = '';
            if (!silent) this.startLoadingIndicator();
            try {
                const stats = await this.apiRequest(`/api/stats?period=${encodeURIComponent(period)}`, { signal: controller.signal }, true);
                if (id !== this.statsRequest || stats === null) return;
                if (stats.period !== period || !Number.isFinite(stats.total_requests)) throw new Error('统计数据格式错误');
                this.loadedPeriod = period;
                this.runtimeMode = stats.runtime_mode;
                this.statsError = '';

                const toArray = (val) => Array.isArray(val) ? val : [];

                const totalReq = Number(stats.total_requests ?? stats.totalRequests ?? 0) || 0;
                const blockedReq = Number(stats.blocked_requests ?? stats.blockedRequests ?? 0) || 0;
                const vulnReq = Number(stats.vuln_requests ?? stats.vulnRequests ?? 0) || 0;
                const ccReq = Number(stats.cc_requests ?? stats.ccRequests ?? 0) || 0;
                const typesList = toArray(stats.attack_types_list ?? stats.attackTypesList);

                this.statsCoverage = stats.coverage || {};
                this.otherCounts = stats.other || {};
                this.logDropped = Number(stats.log_dropped_since_start) || 0;
                this.dashboardStats.jsonLimitRequests = Number(stats.json_limit_requests) || 0;
                this.dashboardStats.totalRequests = totalReq;
                this.dashboardStats.suspiciousRequests = Number(stats.suspicious_requests) || 0;
                this.dashboardStats.ruleHits = Number(stats.rule_hits) || 0;
                this.dashboardStats.blockedRequests = blockedReq;
                this.dashboardStats.vulnRequests = vulnReq;
                this.dashboardStats.ccRequests = ccReq;

                const chal = (stats.challenge && typeof stats.challenge === 'object') ? stats.challenge : {};
                this.dashboardStats.geoDeniedRequests = Number(stats.geo_denied_requests) || 0;
                this.dashboardStats.challengeStats = {
                    issued: Number(chal.issued ?? stats.challenge_issued ?? 0) || 0,
                    passed: Number(chal.passed ?? stats.challenge_passed ?? 0) || 0,
                    failed: Number(chal.failed ?? stats.challenge_failed ?? 0) || 0
                };

                const rawAttackIpsCount = stats.attack_ips_count ?? stats.attacker_ips_count ?? stats.attackIpsCount ?? 0;
                this.dashboardStats.attackIpsCount = Number(rawAttackIpsCount) || 0;

                const rawVulnIpsCount = stats.vuln_ips_count ?? stats.vulnIpsCount ?? 0;
                this.dashboardStats.vulnIpsCount = Number(rawVulnIpsCount) || 0;

                const rawCcIpsCount = stats.cc_ips_count ?? stats.ccIpsCount ?? 0;
                this.dashboardStats.ccIpsCount = Number(rawCcIpsCount) || 0;

                const rawTypesCount = stats.attack_types_count ?? stats.attackTypesCount;
                this.dashboardStats.attackTypesCount = rawTypesCount != null ? (Number(rawTypesCount) || 0) : typesList.length;

                const rawDomainCount = stats.domain_count ?? stats.domainCount;
                this.dashboardStats.domainCount = Number(rawDomainCount) || 0;

                this.dashboardStats.blockRate = stats.block_rate || stats.blockRate || (totalReq > 0 ? ((blockedReq / totalReq) * 100).toFixed(2) + '%' : '0%');
                this.dashboardStats.reportTime = stats.report_time || stats.reportTime || new Date().toLocaleString('zh-CN');
                this.dashboardStats.attackTypesList = typesList;

                const rawTargets = stats.attack_targets || stats.attackTargets;
                this.dashboardStats.attackTargets = (rawTargets && typeof rawTargets === 'object' && !Array.isArray(rawTargets))
                    ? rawTargets
                    : { '数据': 0, '应用': 0, '服务器': 0, '文件': 0, '其他': 0 };

                const rawRadar = stats.attack_targets_radar || stats.attackTargetsRadar || {};
                this.dashboardStats.attackTargetsRadar = {
                    labels: toArray(rawRadar.labels).length ? rawRadar.labels : ['数据', '其他', '应用', '服务器', '文件'],
                    values: toArray(rawRadar.values).length ? rawRadar.values : [0, 0, 0, 0, 0],
                    max: Number(rawRadar.max) || 100
                };

                const rawTrend = stats.attack_trend || stats.attackTrend || {};
                const trendHours = toArray(rawTrend.hours).length ? rawTrend.hours : Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`);
                this.dashboardStats.attackTrend = {
                    hours: trendHours,
                    vuln: toArray(rawTrend.vuln).length ? rawTrend.vuln : new Array(trendHours.length).fill(0),
                    cc: toArray(rawTrend.cc).length ? rawTrend.cc : new Array(trendHours.length).fill(0),
                    total: toArray(rawTrend.total).length ? rawTrend.total : new Array(trendHours.length).fill(0)
                };

                this.dashboardStats.attackGeo = toArray(stats.attack_geo ?? stats.attackGeo);

                const rawMalicious = stats.malicious_ips || stats.maliciousIps || {};
                this.dashboardStats.maliciousIps = {
                    all: toArray(rawMalicious.all),
                    vuln: toArray(rawMalicious.vuln),
                    cc: toArray(rawMalicious.cc)
                };

                this.dashboardStats.securitySummary = (stats.security_summary && typeof stats.security_summary === 'object' && !Array.isArray(stats.security_summary))
                    ? stats.security_summary
                    : {};

                this.dashboardStats.recentAttacks = toArray(stats.recent_attacks ?? stats.recentAttacks);

                // 流量画像数据
                this.trafficProfileData.systemTypes = (stats.os_distribution && typeof stats.os_distribution === 'object' && !Array.isArray(stats.os_distribution)) ? { ...stats.os_distribution } : {};
                this.trafficProfileData.hosts = (stats.host_distribution && typeof stats.host_distribution === 'object' && !Array.isArray(stats.host_distribution)) ? { ...stats.host_distribution } : {};
                this.trafficProfileData.statusCodes = (stats.status_distribution && typeof stats.status_distribution === 'object' && !Array.isArray(stats.status_distribution)) ? { ...stats.status_distribution } : {};

                let topIps = stats.top_ips || stats.topIps || {};
                if (Array.isArray(topIps)) {
                    const topIpsObj = {};
                    topIps.forEach(item => {
                        if (item && item.ip && item.count) topIpsObj[item.ip] = item.count;
                    });
                    topIps = topIpsObj;
                } else if (typeof topIps !== 'object' || topIps === null) {
                    topIps = {};
                }
                this.trafficProfileData.topIps = topIps;

                if (this.trafficProfileData.systemTypes['unknown'] !== undefined || this.trafficProfileData.systemTypes['Unknown'] !== undefined) {
                    const mergedUnknown = (Number(this.trafficProfileData.systemTypes['unknown']) || 0) + (Number(this.trafficProfileData.systemTypes['Unknown']) || 0);
                    delete this.trafficProfileData.systemTypes['unknown'];
                    if (mergedUnknown > 0) {
                        this.trafficProfileData.systemTypes['Unknown'] = mergedUnknown;
                    }
                }

                this.$nextTick(this.renderDashboardCharts);

            } catch (error) {
                if (id !== this.statsRequest) return;
                this.runtimeMode = '';
                this.statsError = error.message;
            } finally {
                if (!silent) this.stopLoadingIndicator();
            }
        },

        destroyChart(key) {
            if (this.chartInstances[key]) {
                this.chartInstances[key].destroy();
                delete this.chartInstances[key];
            }
        },

        renderDashboardCharts() {
            if (this.currentPage !== 'dashboard' || this.loadedPeriod !== this.statsPeriod) return;
            if (this.dashboardTab === 'traffic') {
                this.renderTrafficCharts();
            } else if (this.dashboardTab === 'overview') {
                this.drawAttackTypeChart();
                this.drawLineTrendChart();
            } else {
                this.drawRadarChart();
                this.drawGeoBarChart();
            }
        },

        // 1. 攻击类型环形图 (Doughnut)
        drawAttackTypeChart() {
            const canvas = this.$refs.attackTypeChart;
            if (!canvas) return;

            const list = Array.isArray(this.dashboardStats.attackTypesList) ? this.dashboardStats.attackTypesList : [];
            if (list.length === 0) {
                this.destroyChart('attackTypeChart');
                return;
            }

            const aggregated = aggregateTopEntries(list.map(item => [item.name, Number(item.value) || 0]), 8);
            const labels = aggregated.map(([name]) => name);
            const values = aggregated.map(([, value]) => value);
            const bgColors = labels.map((_, idx) => this.chartColors[idx % this.chartColors.length]);
            const legendPos = this.getDoughnutLegendPosition();

            if (this.chartInstances['attackTypeChart']) {
                const chart = this.chartInstances['attackTypeChart'];
                chart.data.labels = labels;
                chart.data.datasets[0].data = values;
                chart.data.datasets[0].backgroundColor = bgColors;
                chart.options.plugins.legend.position = legendPos;
                chart.update();
            } else {
                this.chartInstances['attackTypeChart'] = markRaw(new Chart(canvas, {
                    type: 'doughnut',
                    data: {
                        labels: labels,
                        datasets: [{
                            data: values,
                            backgroundColor: bgColors,
                            borderWidth: 2,
                            borderColor: '#ffffff',
                            hoverOffset: 6
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        cutout: '62%',
                        plugins: {
                            legend: {
                                position: legendPos,
                                labels: {
                                    boxWidth: 10,
                                    boxHeight: 10,
                                    usePointStyle: true,
                                    pointStyle: 'circle',
                                    font: { size: 11, family: 'inherit' },
                                    color: '#475569',
                                    padding: 10
                                }
                            },
                            tooltip: {
                                backgroundColor: '#0f172a',
                                titleFont: { size: 12, weight: '600' },
                                bodyFont: { size: 12 },
                                padding: { top: 8, bottom: 8, left: 12, right: 12 },
                                cornerRadius: 8,
                                callbacks: {
                                    label: function(ctx) {
                                        const dataArr = ctx.dataset.data || [];
                                        const total = dataArr.reduce((sum, v) => sum + (Number(v) || 0), 0);
                                        const val = Number(ctx.raw) || 0;
                                        const pct = total > 0 ? ((val / total) * 100).toFixed(1) + '%' : '0%';
                                        return ` ${ctx.label}: ${val.toLocaleString('en-US')} 次 (${pct})`;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
        },

        // 2. 攻击目标分类雷达图 (Radar)
        drawRadarChart() {
            const canvas = this.$refs.attackRadarChart;
            if (!canvas) return;

            const radar = this.dashboardStats.attackTargetsRadar || {};
            const labels = Array.isArray(radar.labels) && radar.labels.length ? radar.labels : ['数据', '其他', '应用', '服务器', '文件'];
            const values = Array.isArray(radar.values) && radar.values.length ? radar.values : [0, 0, 0, 0, 0];
            const maxVal = radar.max && radar.max > 0 ? radar.max : 100;

            if (this.chartInstances['attackRadarChart']) {
                const chart = this.chartInstances['attackRadarChart'];
                chart.data.labels = labels;
                chart.data.datasets[0].data = values;
                chart.options.scales.r.suggestedMax = maxVal;
                chart.update();
            } else {
                this.chartInstances['attackRadarChart'] = markRaw(new Chart(canvas, {
                    type: 'radar',
                    data: {
                        labels: labels,
                        datasets: [{
                            label: '攻击目标威胁指数',
                            data: values,
                            backgroundColor: 'rgba(99, 102, 241, 0.22)',
                            borderColor: '#6366f1',
                            borderWidth: 2,
                            pointBackgroundColor: '#4f46e5',
                            pointBorderColor: '#ffffff',
                            pointHoverBackgroundColor: '#ffffff',
                            pointHoverBorderColor: '#4f46e5',
                            pointRadius: 4,
                            pointHoverRadius: 6
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { display: false },
                            tooltip: {
                                backgroundColor: '#0f172a',
                                titleFont: { size: 12, weight: '600' },
                                bodyFont: { size: 12 },
                                padding: { top: 8, bottom: 8, left: 12, right: 12 },
                                cornerRadius: 8
                            }
                        },
                        scales: {
                            r: {
                                angleLines: { color: '#e2e8f0' },
                                grid: { color: '#f1f5f9' },
                                pointLabels: {
                                    font: { size: 12, weight: '600', family: 'inherit' },
                                    color: '#334155'
                                },
                                ticks: {
                                    display: false,
                                    precision: 0
                                },
                                suggestedMin: 0,
                                suggestedMax: maxVal
                            }
                        }
                    }
                }));
            }
        },

        // 3. 攻击时序趋势双折线图 (Line)
        drawLineTrendChart() {
            const canvas = this.$refs.attackTrendChart;
            if (!canvas) return;

            const trend = this.dashboardStats.attackTrend || {};
            const hours = Array.isArray(trend.hours) && trend.hours.length ? trend.hours : Array.from({ length: 24 }, (_, i) => `${String(i).padStart(2, '0')}:00`);
            const vulnData = Array.isArray(trend.vuln) && trend.vuln.length ? trend.vuln : new Array(hours.length).fill(0);
            const ccData = Array.isArray(trend.cc) && trend.cc.length ? trend.cc : new Array(hours.length).fill(0);

            if (this.chartInstances['attackTrendChart']) {
                const chart = this.chartInstances['attackTrendChart'];
                chart.data.labels = hours;
                chart.data.datasets[0].data = vulnData;
                chart.data.datasets[1].data = ccData;
                chart.update();
            } else {
                this.chartInstances['attackTrendChart'] = markRaw(new Chart(canvas, {
                    type: 'line',
                    data: {
                        labels: hours,
                        datasets: [
                            {
                                label: '漏洞攻击 (次)',
                                data: vulnData,
                                borderColor: '#f43f5e',
                                backgroundColor: 'rgba(244, 63, 94, 0.12)',
                                borderWidth: 2,
                                fill: true,
                                tension: 0.35,
                                pointRadius: 2.5,
                                pointHoverRadius: 5
                            },
                            {
                                label: 'CC 刷量攻击 (次)',
                                data: ccData,
                                borderColor: '#f59e0b',
                                backgroundColor: 'rgba(245, 158, 11, 0.08)',
                                borderWidth: 2,
                                fill: true,
                                tension: 0.35,
                                pointRadius: 2.5,
                                pointHoverRadius: 5
                            }
                        ]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        interaction: {
                            mode: 'index',
                            intersect: false
                        },
                        plugins: {
                            legend: {
                                position: 'top',
                                align: 'end',
                                labels: {
                                    boxWidth: 10,
                                    boxHeight: 10,
                                    usePointStyle: true,
                                    pointStyle: 'circle',
                                    font: { size: 11, family: 'inherit' },
                                    color: '#475569',
                                    padding: 12
                                }
                            },
                            tooltip: {
                                backgroundColor: '#0f172a',
                                titleFont: { size: 12, weight: '600' },
                                bodyFont: { size: 12 },
                                padding: { top: 8, bottom: 8, left: 12, right: 12 },
                                cornerRadius: 8
                            }
                        },
                        scales: {
                            x: {
                                grid: { display: false },
                                ticks: {
                                    color: '#64748b',
                                    font: { size: 11, family: 'inherit' },
                                    maxRotation: 0,
                                    autoSkip: true,
                                    maxTicksLimit: 12
                                }
                            },
                            y: {
                                beginAtZero: true,
                                grid: { color: '#f1f5f9' },
                                ticks: {
                                    color: '#64748b',
                                    font: { size: 11, family: 'inherit' },
                                    precision: 0
                                }
                            }
                        }
                    }
                }));
            }
        },

        // 4. 攻击 IP 地理分布横向柱状图 (Bar)
        drawGeoBarChart() {
            const canvas = this.$refs.attackGeoChart;
            if (!canvas) return;

            const geoList = (Array.isArray(this.dashboardStats.attackGeo) ? this.dashboardStats.attackGeo : []).slice(0, 10);
            if (geoList.length === 0) {
                this.destroyChart('attackGeoChart');
                return;
            }

            const labels = geoList.map(item => item.name);
            const values = geoList.map(item => Number(item.value) || 0);
            const bgColors = labels.map((_, idx) => this.chartColors[idx % this.chartColors.length]);

            if (this.chartInstances['attackGeoChart']) {
                const chart = this.chartInstances['attackGeoChart'];
                chart.data.labels = labels;
                chart.data.datasets[0].data = values;
                chart.data.datasets[0].backgroundColor = bgColors;
                chart.update();
            } else {
                this.chartInstances['attackGeoChart'] = markRaw(new Chart(canvas, {
                    type: 'bar',
                    data: {
                        labels: labels,
                        datasets: [{
                            label: '拦截次数',
                            data: values,
                            backgroundColor: bgColors,
                            borderRadius: 4,
                            borderSkipped: false
                        }]
                    },
                    options: {
                        indexAxis: 'y',
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { display: false },
                            tooltip: {
                                backgroundColor: '#0f172a',
                                titleFont: { size: 12, weight: '600' },
                                bodyFont: { size: 12 },
                                padding: { top: 8, bottom: 8, left: 12, right: 12 },
                                cornerRadius: 8,
                                callbacks: {
                                    label: function(ctx) {
                                        const dataArr = ctx.dataset.data || [];
                                        const total = dataArr.reduce((sum, v) => sum + (Number(v) || 0), 0);
                                        const val = Number(ctx.raw) || 0;
                                        const pct = total > 0 ? ((val / total) * 100).toFixed(1) + '%' : '0%';
                                        return ` 拦截: ${val.toLocaleString('en-US')} 次 (${pct})`;
                                    }
                                }
                            }
                        },
                        scales: {
                            x: {
                                grid: { color: '#f1f5f9' },
                                ticks: {
                                    color: '#64748b',
                                    font: { size: 11, family: 'inherit' },
                                    precision: 0
                                }
                            },
                            y: {
                                grid: { display: false },
                                ticks: {
                                    color: '#334155',
                                    font: { size: 11, weight: '500', family: 'inherit' }
                                }
                            }
                        }
                    }
                }));
            }
        },

        // 5. 基础访问流量画像
        renderTrafficCharts() {
            const systemTypes = this.trafficProfileData.systemTypes || {};
            const hosts = this.trafficProfileData.hosts || {};
            const statusCodes = this.trafficProfileData.statusCodes || {};
            const topIps = this.trafficProfileData.topIps || {};

            this.drawPieChart('systemTypeChart', systemTypes, '系统类型');
            this.drawPieChart('hostChart', hosts, 'HOST');
            this.drawBarChart('statusCodeChart', statusCodes, '状态码');

            const topIpsData = {};
            if (topIps && typeof topIps === 'object') {
                Object.entries(topIps)
                    .sort((a, b) => (Number(b[1]) || 0) - (Number(a[1]) || 0))
                    .slice(0, 10)
                    .forEach(([k, v]) => { topIpsData[k] = v; });
            }
            this.drawBarChart('topIpChart', topIpsData, '请求次数');
        },

        drawPieChart(refName, data, label) {
            const canvas = this.$refs[refName];
            if (!canvas) return;

            const rawEntries = Object.entries(data || {});
            if (rawEntries.length === 0) {
                this.destroyChart(refName);
                return;
            }

            const entries = aggregateTopEntries(rawEntries, 8);
            const labels = entries.map(([name]) => name);
            const values = entries.map(([, value]) => Number(value) || 0);
            const bgColors = labels.map((_, idx) => this.chartColors[idx % this.chartColors.length]);
            const legendPos = this.getDoughnutLegendPosition();

            if (this.chartInstances[refName]) {
                const chart = this.chartInstances[refName];
                chart.data.labels = labels;
                chart.data.datasets[0].data = values;
                chart.data.datasets[0].backgroundColor = bgColors;
                chart.options.plugins.legend.position = legendPos;
                chart.update();
            } else {
                this.chartInstances[refName] = markRaw(new Chart(canvas, {
                    type: 'doughnut',
                    data: {
                        labels: labels,
                        datasets: [{
                            label: label,
                            data: values,
                            backgroundColor: bgColors,
                            borderWidth: 2,
                            borderColor: '#ffffff',
                            hoverOffset: 4
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        cutout: '62%',
                        plugins: {
                            legend: {
                                position: legendPos,
                                labels: {
                                    boxWidth: 10,
                                    boxHeight: 10,
                                    usePointStyle: true,
                                    pointStyle: 'circle',
                                    font: { size: 11, family: 'inherit' },
                                    color: '#475569',
                                    padding: 10
                                }
                            },
                            tooltip: {
                                backgroundColor: '#0f172a',
                                titleFont: { size: 12, weight: '600' },
                                bodyFont: { size: 12 },
                                padding: { top: 8, bottom: 8, left: 12, right: 12 },
                                cornerRadius: 8,
                                callbacks: {
                                    label: function(ctx) {
                                        const dataArr = ctx.dataset.data || [];
                                        const total = dataArr.reduce((sum, v) => sum + (Number(v) || 0), 0);
                                        const val = Number(ctx.raw) || 0;
                                        const pct = total > 0 ? ((val / total) * 100).toFixed(1) + '%' : '0%';
                                        return ` ${ctx.label}: ${val.toLocaleString('en-US')} (${pct})`;
                                    }
                                }
                            }
                        }
                    }
                }));
            }
        },

        drawBarChart(refName, data, label) {
            const canvas = this.$refs[refName];
            if (!canvas) return;

            const entries = Object.entries(data || {});
            if (entries.length === 0) {
                this.destroyChart(refName);
                return;
            }

            const labels = entries.map(([name]) => name);
            const values = entries.map(([, value]) => Number(value) || 0);

            if (this.chartInstances[refName]) {
                const chart = this.chartInstances[refName];
                chart.data.labels = labels;
                chart.data.datasets[0].data = values;
                chart.data.datasets[0].label = label;
                chart.update();
            } else {
                this.chartInstances[refName] = markRaw(new Chart(canvas, {
                    type: 'bar',
                    data: {
                        labels: labels,
                        datasets: [{
                            label: label,
                            data: values,
                            backgroundColor: '#334155',
                            hoverBackgroundColor: '#0f172a',
                            borderRadius: 6,
                            borderSkipped: false
                        }]
                    },
                    options: {
                        responsive: true,
                        maintainAspectRatio: false,
                        plugins: {
                            legend: { display: false },
                            tooltip: {
                                backgroundColor: '#0f172a',
                                titleFont: { size: 12, weight: '600' },
                                bodyFont: { size: 12 },
                                padding: { top: 8, bottom: 8, left: 12, right: 12 },
                                cornerRadius: 8
                            }
                        },
                        scales: {
                            x: {
                                grid: { display: false },
                                ticks: {
                                    color: '#64748b',
                                    font: { size: 11, family: 'inherit' },
                                    maxRotation: 45,
                                    minRotation: 0
                                }
                            },
                            y: {
                                grid: { color: '#f1f5f9' },
                                ticks: {
                                    color: '#64748b',
                                    font: { size: 11, family: 'inherit' },
                                    precision: 0
                                }
                            }
                        }
                    }
                }));
            }
        },

        // --- Dashboard 交互与联动方法 ---
        selectAttackFilter(typeName) {
            if (this.selectedAttackFilter === typeName) {
                this.selectedAttackFilter = '';
            } else {
                this.selectedAttackFilter = typeName;
                const target = document.getElementById('highRiskIncidentsSection');
                if (target) {
                    target.scrollIntoView({ behavior: matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth' });
                }
            }
        },
        toggleIpTab(tab) {
            this.selectedIpTab = tab;
            this.isIpsExpanded = false;
        },
        toggleIpsExpanded() {
            this.isIpsExpanded = !this.isIpsExpanded;
        },
        toggleAttacksExpanded() {
            this.isAttacksExpanded = !this.isAttacksExpanded;
        },
        async addIpToBlacklist(ipItem) {
            const ip = (typeof ipItem === 'string' ? ipItem : ipItem?.ip || '').trim();
            if (!ip || this.writing || this.isAuditLog(ipItem) || this.isRegionLog(ipItem)) return;

            const confirmed = await this.openConfirm({
                title: '加入 IP 黑名单',
                message: `将 ${ip} 加入黑名单？保存后名单立即更新。`,
                confirmText: '确认加黑',
                cancelText: '取消',
                danger: true
            });
            if (!confirmed) return;

            this.blockingIps[ip] = true;
            try {
                const result = await this.apiRequest('/api/blacklist', {
                    method: 'POST', body: JSON.stringify({ ip })
                }, true);
                if (!result) return;
                this.markIpBlockedLocally(ip, ipItem);
                this.showToast(`已将 ${ip} 加入黑名单`, 'success');
            } catch (err) {
                this.showToast(`加入黑名单失败：${err.message}`, 'error');
            } finally {
                delete this.blockingIps[ip];
            }
        },
        markIpBlockedLocally(ip, ipItem) {
            if (ipItem && typeof ipItem === 'object') ipItem.is_blocked = true;
            ['all', 'vuln', 'cc'].forEach(k => {
                const arr = this.dashboardStats.maliciousIps && this.dashboardStats.maliciousIps[k];
                if (Array.isArray(arr)) {
                    arr.forEach(item => {
                        if (item && item.ip === ip) item.is_blocked = true;
                    });
                }
            });
            this.logs.forEach(item => { if (item.ip === ip && !this.isAuditLog(item)) item.is_blocked = true; });
            const rec = this.dashboardStats.recentAttacks;
            if (Array.isArray(rec)) {
                rec.forEach(item => {
                    if (item && item.ip === ip) item.is_blocked = true;
                });
            }
        },
        viewAttackDetail(attack) {
            this.modal.title = `安全事件明细 [${attack.attack_type || attack.type || attack.raw_type || attack.rule || '安全事件'}]`;
            this.modal.content = JSON.stringify(attack.raw || attack, null, 2);
            this.modal.type = 'log';
            this.modal.rawObject = attack;
            this.modalCopied = false;
            this.modal.show = true;
        },

        // --- Rules Methods ---
        async loadRules() {
            if (this.loadingRules || this.writing) return;
            this.loadingRules = true;
            this.rulesError = '';
            try {
                const data = await this.apiRequest('/api/rules', {}, true);
                if (data === null) return;
                if (typeof data !== 'object' || Array.isArray(data)) throw new Error('规则列表格式错误');
                this.rules = Object.entries(data).map(([key, rule]) => ({
                    ...rule, name: rule.name || key, file: rule.file || `${key}.lua`,
                    active: rule.enabled, enabled: rule.saved_enabled ?? rule.enabled,
                    readable: typeof rule.saved_enabled === 'boolean', error: ''
                }));
                if (this.rules.every(rule => rule.readable)) {
                    this.setPendingReload(this.pendingConfig || this.rules.some(rule => rule.enabled !== rule.active));
                }
            } catch (error) {
                this.rules = [];
                this.rulesError = error.message;
            } finally {
                this.loadingRules = false;
            }
        },
        async toggleRule(rule, enabled) {
            if (this.writing || this.loadingRules || !rule.readable) return;
            this.togglingRule = rule.file;
            rule.error = '';
            try {
                const result = await this.apiRequest(`/api/rules/${rule.file}`, {
                    method: 'PUT', body: JSON.stringify({ enabled })
                }, true);
                if (!result) return;
                rule.enabled = enabled;
                this.setPendingReload(this.rules.some(item => item.enabled !== item.active) || this.pendingConfig);
                this.showToast(rule.active === enabled ? '已恢复当前运行值' : '规则已保存，重载后生效', 'success');
            } catch (error) {
                rule.error = `保存失败：${error.message}`;
            } finally {
                this.togglingRule = '';
            }
        },
        async viewRule(file) {
            try {
                const data = await this.apiRequest(`/api/rules/${file}`);
                if (data === null || this.currentPage !== 'rules') return;
                this.modal.title = `规则源文件: ${file}`;
                this.modal.content = data?.content || '';
                this.modal.type = 'rule';
                this.modal.rawObject = null;
                this.modalCopied = false;
                this.modal.show = true;
            } catch (error) {
                // apiRequest already displayed toast
            }
        },
        async reloadConfig() {
            if (this.writing || this.loadingRules || this.isConfigDirty) return;
            this.reloadingConfig = true;
            this.runtimeMode = '';
            try {
                const result = await this.apiRequest('/api/reload-config', { method: 'POST' }, true);
                if (!result) return;
                this.pendingConfig = false;
                sessionStorage.removeItem('waf_pending_config');
                this.setPendingReload(false);
                this.showToast(`已发布版本 ${result.publication?.published}，各进程将在后续请求中应用`, 'success');
                await this.loadGeoStatus();
            } catch (error) {
                this.showToast(`重载失败：${error.message}`, 'error');
                return;
            } finally {
                this.reloadingConfig = false;
            }
            if (this.currentPage === 'rules') await this.loadRules();
            if (this.currentPage === 'dashboard') await this.loadDashboardData();
        },

        async loadGeoStatus() {
            const request = ++this.geoStatusRequest;
            this.geoError = '';
            try {
                const data = await this.apiRequest('/api/geo-status', {}, true, () => this.geoStatusRequest === request);
                if (this.geoStatusRequest !== request || data === null) return;
                if (typeof data.ready !== 'boolean' || !Array.isArray(data.country_codes)
                    || !data.country_codes.every(code => typeof code === 'string' && /^[A-Z]{2}$/.test(code))) {
                    throw new Error('区域状态格式错误');
                }
                this.geoCountryCodes = data.country_codes;
                this.geoStatus = data;
            } catch (error) {
                if (this.geoStatusRequest !== request) return;
                this.geoStatus = null;
                this.geoError = error.message;
            }
        },
        // 各文件独立读取；只有本轮成功返回的内容可以成为保存基线。
        async loadFile(file) {
            const request = (this.fileRequests[file] || 0) + 1;
            this.fileRequests[file] = request;
            this.fileStates[file] = 'loading';
            this.fileErrors[file] = '';
            try {
                const data = await this.apiRequest(`/api/read-file?file=${file}`, {}, true);
                if (this.fileRequests[file] !== request || data === null) return;
                if (typeof data.content !== 'string' || (file === 'waf.conf' && !data.content.trim())) {
                    throw new Error('文件内容格式错误');
                }
                this.fileRevisions[file] = data.revision;
                if (file === 'waf.conf') {
                    this.configContent = this.savedConfigContent = data.content;
                } else {
                    this.listContents[file] = this.savedListContents[file] = data.content;
                }
                this.fileStates[file] = 'ready';
            } catch (error) {
                if (this.fileRequests[file] !== request) return;
                this.fileStates[file] = 'error';
                this.fileErrors[file] = error.message;
            }
        },
        isListDirty(file) {
            return this.listContents[file] !== this.savedListContents[file];
        },
        async saveFile(file) {
            if (this.writing || this.fileStates[file] !== 'ready') return;
            const config = file === 'waf.conf';
            if (config ? !this.isConfigDirty : !this.isListDirty(file)) return;
            const content = config ? this.configContent : this.listContents[file];
            if (!config) {
                const before = listEntries(this.savedListContents[file]);
                const after = listEntries(content);
                let deleted = 0;
                for (const entry of before) if (!after.has(entry)) deleted++;
                if (deleted && (deleted >= 10 || deleted * 2 >= before.size)) {
                    const accepted = await this.openConfirm({
                        title: after.size ? '确认批量删除名单项？' : '确认清空名单？',
                        message: `本次将删除 ${deleted} 条，保存后共 ${after.size} 条。请核对变更后再发布。`,
                        confirmText: '确认保存', danger: true
                    });
                    if (!accepted || this.listContents[file] !== content) return;
                }
            }
            this.savingFile = file;
            try {
                const result = await this.apiRequest('/api/save-file', {
                    method: 'POST', body: JSON.stringify({ file, content, revision: this.fileRevisions[file] })
                }, true);
                if (!result) return;
                this.fileRevisions[file] = result.revision;
                if (config) {
                    this.savedConfigContent = content;
                    this.pendingConfig = true;
                    sessionStorage.setItem('waf_pending_config', 'true');
                    this.setPendingReload(true);
                    this.showToast('配置已保存，重载后生效', 'success');
                } else {
                    this.savedListContents[file] = content;
                    this.showToast(file === 'whitehost' ? '已保存历史名单，不改变防护' : `名单已发布，当前进程已应用版本 ${result.publication?.applied}`, 'success');
                }
            } catch (error) {
                if (error.savedRevision) this.fileRevisions[file] = error.savedRevision;
                if (error.status === 409) {
                    // Keep the local draft and its old revision. Only an explicit refresh may discard it.
                    const latest = await this.apiRequest(`/api/read-file?file=${file}`, {}, true).catch(() => null);
                    if (latest && typeof latest.content === 'string') {
                        const disk = latest.content.split(/\r?\n/);
                        const draft = content.split(/\r?\n/);
                        const diff = ['磁盘版本已变化。草稿已保留，请复制草稿后刷新并手动合并。', '− 磁盘 / + 草稿'];
                        for (let i = 0; i < Math.max(disk.length, draft.length); i++) {
                            if (disk[i] !== draft[i]) diff.push(`${i + 1} − ${disk[i] ?? ''}`, `${i + 1} + ${draft[i] ?? ''}`);
                        }
                        Object.assign(this.modal, { title: `保存冲突：${file}`, content: diff.join('\n'), type: 'rule', rawObject: null, show: true });
                        return;
                    }
                }
                this.showToast(error.savedRevision ? error.message : `保存失败：${error.message}`, 'error');
            } finally {
                this.savingFile = '';
            }
        },

        // --- Logs Methods ---
        setLogQuickDate(offsetDays) {
            this.logQuery.date = getTodayString(offsetDays);
            this.loadLogs();
        },
        async loadLogs() {
            const queryId = ++this.logQueryId;
            if (!this.logQuery.date) {
                this.logError = '请选择查询日期';
                this.logsLoading = false;
                return;
            }
            const params = this.logParams;
            this.logsLoading = true;
            this.logError = '';
            this.logs = [];
            try {
                const data = await this.apiRequest(`/api/logs?${params}`, {}, true);
                if (queryId !== this.logQueryId || data === null) return;
                if (!Array.isArray(data) && (typeof data !== 'object' || Object.keys(data).length)) throw new Error('日志格式错误');
                this.logs = Array.from(data, line => {
                    const log = typeof line === 'string' ? JSON.parse(line) : line;
                    if (!log || typeof log !== 'object') throw new Error('日志内容无效');
                    return log;
                });
                this.appliedQuery = params;
            } catch (error) {
                if (queryId === this.logQueryId) this.logError = error instanceof SyntaxError ? '日志内容无法解析' : error.message;
            } finally {
                if (queryId === this.logQueryId) this.logsLoading = false;
            }
        },
        viewLogDetail(log) {
            this.modal.title = '安全事件详情';
            this.modal.content = JSON.stringify(log, null, 2);
            this.modal.type = 'log';
            this.modal.rawObject = log;
            this.modalCopied = false;
            this.modal.show = true;
        },

        async logout() {
            if (this.writing) return;
            const confirmed = await this.openConfirm({
                title: '退出管理控制台',
                message: this.isConfigDirty || this.hasAnyListDirty ? '退出将放弃未保存的编辑，是否继续？' : '确定退出当前会话吗？',
                confirmText: '退出登录',
                cancelText: '取消',
                danger: true
            });
            if (!confirmed) return;

            try {
                await this.apiRequest('/api/logout', { method: 'POST' });
                sessionStorage.removeItem('csrf_token');
                sessionStorage.removeItem('admin_username');
                this.configContent = this.savedConfigContent;
                Object.assign(this.listContents, this.savedListContents);
                window.location.href = 'login.html';
            } catch (error) {
                // apiRequest already displayed toast
            }
        }
    },
    mounted() {
        if (matchMedia('(prefers-reduced-motion: reduce)').matches) Chart.defaults.animation = false;
        this.loadPageData(this.currentPage);

        // 30s auto-refresh countdown timer for dashboard
        this.refreshTimer = setInterval(() => {
            if (this.currentPage === 'dashboard' && this.autoRefreshEnabled && !document.hidden) {
                if (this.autoRefreshCountdown > 1) {
                    this.autoRefreshCountdown -= 1;
                } else {
                    this.autoRefreshCountdown = this.autoRefreshInterval;
                    this.loadDashboardData(true);
                }
            }
        }, 1000);

        window.addEventListener('resize', this.updateLayout);
        window.addEventListener('hashchange', this.handleHashChange);
        window.addEventListener('beforeunload', this.handleBeforeUnload);
    },
    beforeUnmount() {
        if (this.refreshTimer) clearInterval(this.refreshTimer);
        if (this.modalCopyTimer) clearTimeout(this.modalCopyTimer);
        if (this.loadingDelayTimer) clearTimeout(this.loadingDelayTimer);
        Object.values(this.toastTimers).forEach(t => clearTimeout(t));
        Object.keys(this.chartInstances).forEach(k => this.destroyChart(k));
        window.removeEventListener('resize', this.updateLayout);
        window.removeEventListener('hashchange', this.handleHashChange);
        window.removeEventListener('beforeunload', this.handleBeforeUnload);
    }
});
app.directive('layer', Layer);
app.mount('#app');
