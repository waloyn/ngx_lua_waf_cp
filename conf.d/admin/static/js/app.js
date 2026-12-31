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
    // Basic IPv6 / CIDR check
    const parts = entry.split('/');
    if (parts.length > 2) return false;
    const addr = parts[0];
    if (!addr.includes(':') || !/^[0-9a-fA-F:]+$/.test(addr)) return false;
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

createApp({
    data() {
        const initialHash = (window.location.hash || '').replace(/^#/, '');
        const initialPage = VALID_PAGES.includes(initialHash) ? initialHash : 'dashboard';
        const storedUser = sessionStorage.getItem('admin_username') || localStorage.getItem('username') || '管理员';

        return {
            currentPage: initialPage,
            isSidebarOpen: false,
            pendingRequests: 0,
            showGlobalLoading: false,
            loadingDelayTimer: null,
            apiHealthy: true,
            adminUsername: storedUser,
            hasPendingReload: sessionStorage.getItem(PENDING_RELOAD_KEY) === 'true',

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
            savingFiles: {
                blackIp: false,
                whiteIp: false,
                whitehost: false,
                'waf.conf': false
            },
            blockingIps: {},
            togglingRules: {},

            // Dashboard data & view controls
            dashboardTab: 'threat',
            autoRefreshEnabled: true,
            autoRefreshInterval: 30,
            autoRefreshCountdown: 30,
            refreshTimer: null,
            statsPeriod: 'day',
            periodOptions: [
                { key: 'day', label: '日 (今日)' },
                { key: 'week', label: '周 (7天)' },
                { key: 'month', label: '月 (30天)' },
                { key: 'hour', label: '当前小时' },
                { key: 'process', label: '启动至今' }
            ],
            dashboardStats: {
                totalRequests: 0,
                suspiciousRequests: 0,
                ruleHits: 0,
                blockedRequests: 0,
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
            listErrors: {
                blackIp: '',
                whiteIp: '',
                whitehost: ''
            },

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

            // Settings data
            configContent: '',
            savedConfigContent: '',
            configLoadError: '',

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
        pageTitle() {
            const titles = {
                dashboard: '仪表盘',
                rules: '规则管理',
                blackwhitelist: '黑白名单',
                logs: '攻击日志',
                settings: '系统设置'
            };
            return titles[this.currentPage] || '仪表盘';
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
                const t = String(item.attack_type || item.type || item.raw_type || item.rule || item.category || '').trim();
                if (!t) return false;
                return t.includes(this.selectedAttackFilter) || this.selectedAttackFilter.includes(t);
            });
        },
        displayedRecentAttacks() {
            if (!this.isAttacksExpanded) {
                return this.filteredRecentAttacks.slice(0, 10);
            }
            return this.filteredRecentAttacks.slice(0, 50);
        },
        totalRecentAttacksCount() {
            return this.filteredRecentAttacks.length;
        },
        enabledRulesCount() {
            return this.rules.filter(r => r.enabled).length;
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
            return !this.configLoadError && this.configContent !== this.savedConfigContent;
        },
        configLineCount() {
            if (!this.configContent) return 0;
            return this.configContent.split(/\r?\n/).length;
        },
        filteredLogs() {
            const kw = this.logKeyword.toLowerCase();
            if (!kw) return this.logs;
            return this.logs.filter(log => {
                const haystack = `${log.ip || ''} ${log.ip_location || ''} ${log.attack_type || ''} ${log.category_name || ''} ${log.audit_reason || ''} ${log.request_uri || ''} ${log.http_method || ''}`;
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
                reason: raw.audit_reason,
                rule: raw.rule_match,
                hits: raw.rule_hits,
                disposition: raw.action ? this.getAttackDisposition(obj).label : '',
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
        handleKeydown(e) {
            if (this.confirmDialog.show) {
                if (e.key === 'Escape' || e.key === 'Esc') {
                    e.preventDefault();
                    this.resolveConfirm(false);
                } else if (e.key === 'Enter') {
                    e.preventDefault();
                    this.resolveConfirm(true);
                }
                return;
            }
            if (e.key === 'Escape' || e.key === 'Esc') {
                if (this.modal.show) {
                    this.modal.show = false;
                } else if (this.isSidebarOpen) {
                    this.isSidebarOpen = false;
                }
            }
        },
        handleBeforeUnload(e) {
            if (this.hasAnyListDirty || this.isConfigDirty) {
                e.preventDefault();
                e.returnValue = '';
            }
        },
        handleHashChange() {
            const hashPage = (window.location.hash || '').replace(/^#/, '');
            if (VALID_PAGES.includes(hashPage) && hashPage !== this.currentPage) {
                this.switchPage(hashPage, true);
            }
        },

        // --- Confirm Dialog ---
        openConfirm({ title, message, confirmText = '确定', cancelText = '取消', danger = false }) {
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
                    document.execCommand('copy');
                    document.body.removeChild(ta);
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
        async apiRequest(url, options = {}, silent = false) {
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

                let data = {};
                try {
                    data = await response.json();
                } catch (_) {
                    data = {};
                }

                if (!response.ok) {
                    if (response.status === 401) {
                        sessionStorage.removeItem('csrf_token');
                        window.location.href = 'login.html';
                        return null;
                    }
                    const errorMsg = data.data?.message || data.message || `请求失败 (HTTP ${response.status})`;
                    throw new Error(errorMsg);
                }

                this.apiHealthy = true;
                return data.data !== undefined ? data.data : data;
            } catch (error) {
                console.error('API Request Error:', url, error);
                if (error instanceof TypeError) {
                    this.apiHealthy = false;
                }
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
        isAuditLog(log) {
            return Boolean(log && (log.audit_only === true || log.is_attack === false || log.attack_type === 'Request Audited'));
        },
        getAttackDisposition(attack) {
            if (!attack) return { label: '403 阻断', cls: 'bg-rose-100 text-rose-800' };
            const raw = (attack.raw && typeof attack.raw === 'object') ? attack.raw : attack;
            if (raw.audit_only === true || attack.audit_only === true || attack.attack_type === 'Request Audited') {
                return { label: '审计留档', cls: 'bg-sky-100 text-sky-800' };
            }
            if (raw.action === 'monitor') return { label: '监控记录', cls: 'bg-sky-100 text-sky-800' };
            if (raw.action === 'allow') return { label: '计分放行', cls: 'bg-amber-100 text-amber-800' };
            if (raw.action === 'block') return { label: '403 阻断', cls: 'bg-rose-100 text-rose-800' };
            const t = String(attack.attack_type || attack.type || attack.category || '');
            if (t.includes('人机') || raw.action === 'challenge') {
                return { label: '人机挑战', cls: 'bg-amber-100 text-amber-800' };
            }
            return { label: '403 阻断', cls: 'bg-rose-100 text-rose-800' };
        },

        // --- Navigation ---
        async switchPage(page, fromHash = false) {
            if (!VALID_PAGES.includes(page)) page = 'dashboard';
            if (page === this.currentPage) {
                this.closeSidebar();
                return;
            }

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

            this.currentPage = page;
            this.closeSidebar();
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
            this.$nextTick(() => {
                if (tab === 'traffic') {
                    this.renderTrafficCharts();
                } else {
                    this.renderThreatCharts();
                }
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
                if (!chart) return;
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
                    await this.loadBlackWhiteLists();
                    break;
                case 'logs':
                    await this.loadLogs();
                    break;
                case 'settings':
                    await this.loadConfig();
                    break;
            }
        },

        // --- Dashboard Methods ---
        changeStatsPeriod(period) {
            this.statsPeriod = period;
            this.loadDashboardData(false);
        },
        getMaliciousIpsCount(tab) {
            const mal = this.dashboardStats.maliciousIps;
            const list = mal && Array.isArray(mal[tab]) ? mal[tab] : [];
            return list.length;
        },
        async loadDashboardData(silent = false) {
            this.autoRefreshCountdown = this.autoRefreshInterval;
            try {
                const stats = await this.apiRequest(`/api/stats?period=${encodeURIComponent(this.statsPeriod)}`, {}, silent);
                if (!stats || typeof stats !== 'object') return;

                const toArray = (val) => Array.isArray(val) ? val : [];

                const totalReq = Number(stats.total_requests ?? stats.totalRequests ?? 0) || 0;
                const blockedReq = Number(stats.blocked_requests ?? stats.blockedRequests ?? 0) || 0;
                const vulnReq = Number(stats.vuln_requests ?? stats.vulnRequests ?? 0) || 0;
                const ccReq = Number(stats.cc_requests ?? stats.ccRequests ?? 0) || 0;
                const typesList = toArray(stats.attack_types_list ?? stats.attackTypesList);

                this.dashboardStats.totalRequests = totalReq;
                this.dashboardStats.suspiciousRequests = Number(stats.suspicious_requests) || 0;
                this.dashboardStats.ruleHits = Number(stats.rule_hits) || 0;
                this.dashboardStats.blockedRequests = blockedReq;
                this.dashboardStats.vulnRequests = vulnReq;
                this.dashboardStats.ccRequests = ccReq;

                const chal = (stats.challenge && typeof stats.challenge === 'object') ? stats.challenge : {};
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
                this.dashboardStats.domainCount = Number(rawDomainCount) || 1;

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

                this.$nextTick(() => {
                    if (this.currentPage === 'dashboard') {
                        if (this.dashboardTab === 'threat') {
                            this.renderThreatCharts();
                        } else {
                            this.renderTrafficCharts();
                        }
                    }
                });

            } catch (error) {
                console.error('Failed to load dashboard data:', error);
            }
        },

        destroyChart(key) {
            if (this.chartInstances[key]) {
                this.chartInstances[key].destroy();
                delete this.chartInstances[key];
            }
        },

        renderThreatCharts() {
            this.drawAttackTypeChart();
            this.drawRadarChart();
            this.drawLineTrendChart();
            this.drawGeoBarChart();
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
                    target.scrollIntoView({ behavior: 'smooth' });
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
            if (!ip || this.blockingIps[ip]) return;

            const confirmed = await this.openConfirm({
                title: '加入 IP 黑名单',
                message: `确定要将恶意 IP [${ip}] 添加至黑名单并立即阻断其所有访问吗？`,
                confirmText: '确认加黑',
                cancelText: '取消',
                danger: true
            });
            if (!confirmed) return;

            this.blockingIps[ip] = true;
            try {
                const fileData = await this.apiRequest('/api/read-file?file=blackIp');
                const content = typeof fileData === 'string'
                    ? fileData
                    : (fileData && typeof fileData.content === 'string' ? fileData.content : '');
                const lines = content.split(/\r?\n/).map(l => l.trim()).filter(Boolean);
                if (lines.includes(ip)) {
                    this.showToast(`IP ${ip} 已在黑名单列表中`, 'info');
                    this.markIpBlockedLocally(ip, ipItem);
                    return;
                }
                lines.push(ip);
                const newContent = lines.join('\n') + '\n';
                await this.apiRequest('/api/save-file', {
                    method: 'POST',
                    body: JSON.stringify({ file: 'blackIp', content: newContent })
                });

                this.markIpBlockedLocally(ip, ipItem);
                if (!this.isListDirty('blackIp')) {
                    this.listContents.blackIp = newContent;
                    this.savedListContents.blackIp = newContent;
                }
                this.showToast(`已将恶意 IP ${ip} 加入黑名单，防护即时生效`, 'success');
            } catch (err) {
                this.showToast(`加入黑名单失败: ${err.message}`, 'error');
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
            const rec = this.dashboardStats.recentAttacks;
            if (Array.isArray(rec)) {
                rec.forEach(item => {
                    if (item && item.ip === ip) item.is_blocked = true;
                });
            }
        },
        viewAttackDetail(attack) {
            this.modal.title = `安全事件明细 [${attack.attack_type || attack.type || attack.raw_type || attack.rule || '安全事件'}]`;
            this.modal.content = JSON.stringify(attack, null, 2);
            this.modal.type = 'log';
            this.modal.rawObject = attack;
            this.modalCopied = false;
            this.modal.show = true;
        },

        // --- Rules Methods ---
        async loadRules() {
            try {
                const rulesData = await this.apiRequest('/api/rules');
                if (!rulesData || typeof rulesData !== 'object') {
                    this.rules = [];
                    return;
                }
                this.rules = Object.entries(rulesData).map(([key, rule]) => ({
                    key: key,
                    file: rule.file || (key + '.lua'),
                    name: rule.name || key,
                    desc: rule.desc || '',
                    level: rule.level || 'medium',
                    position: rule.position || 'uri,body',
                    enabled: rule.enabled !== false
                }));
            } catch (error) {
                console.error('加载规则失败:', error);
                this.rules = [];
            }
        },
        async toggleRule(file, enabled) {
            if (this.togglingRules[file]) return;
            this.togglingRules[file] = true;
            try {
                const result = await this.apiRequest(`/api/rules/${file}`, {
                    method: 'PUT',
                    body: JSON.stringify({ enabled })
                });
                if (result === null) return;
                this.setPendingReload(true);
                this.showToast(`规则已${enabled ? '启用' : '禁用'}，请点击顶部横幅重载配置生效`, 'success');
            } catch (error) {
                await this.loadRules();
            } finally {
                delete this.togglingRules[file];
            }
        },
        async viewRule(file) {
            try {
                const data = await this.apiRequest(`/api/rules/${file}`);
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
            if (this.reloadingConfig) return;
            this.reloadingConfig = true;
            try {
                const result = await this.apiRequest('/api/reload-config', { method: 'POST' });
                if (result === null) return;
                this.setPendingReload(false);
                this.showToast((result && result.message) || 'WAF 配置已成功重载生效', 'success');
            } catch (error) {
                // apiRequest already displayed toast
            } finally {
                this.reloadingConfig = false;
            }
        },

        // --- Lists Methods ---
        getListCount(fileKey) {
            const text = this.listContents[fileKey] || '';
            return text.split(/\r?\n/).map(l => l.trim()).filter(l => l && !l.startsWith('#')).length;
        },
        isListDirty(fileKey) {
            return (this.listContents[fileKey] || '') !== (this.savedListContents[fileKey] || '');
        },
        validateListContent(fileKey, text) {
            const lines = (text || '').split(/\r?\n/);
            const invalid = [];
            const validator = fileKey === 'whitehost' ? isValidHost : isValidIpOrCidr;
            lines.forEach((rawLine, index) => {
                const line = rawLine.trim();
                if (!line || line.startsWith('#')) return;
                if (!validator(line)) {
                    invalid.push(`第 ${index + 1} 行 (${line})`);
                }
            });
            return invalid;
        },
        cleanList(fileKey) {
            const raw = this.listContents[fileKey] || '';
            const seen = new Set();
            const cleaned = [];
            let removedDuplicates = 0;

            raw.split(/\r?\n/).forEach(line => {
                const trimmed = line.trim();
                if (!trimmed) return;
                if (trimmed.startsWith('#')) {
                    cleaned.push(trimmed);
                    return;
                }
                if (seen.has(trimmed)) {
                    removedDuplicates++;
                    return;
                }
                seen.add(trimmed);
                cleaned.push(trimmed);
            });

            this.listContents[fileKey] = cleaned.length ? cleaned.join('\n') + '\n' : '';
            this.listErrors[fileKey] = '';
            this.showToast(
                removedDuplicates > 0 ? `已清理空行并去除 ${removedDuplicates} 条重复项` : '已完成空行整理',
                'info',
                2200
            );
        },
        async saveListWithValidation(fileKey) {
            const content = this.listContents[fileKey] || '';
            const invalid = this.validateListContent(fileKey, content);
            if (invalid.length > 0) {
                const sample = invalid.slice(0, 3).join('、') + (invalid.length > 3 ? ` 等 ${invalid.length} 处` : '');
                const label = fileKey === 'whitehost' ? '域名格式' : 'IP / CIDR 格式';
                this.listErrors[fileKey] = `发现无效${label}：${sample}`;
                this.showToast(`保存前校验未通过：${this.listErrors[fileKey]}`, 'warning', 4500);
                return;
            }
            this.listErrors[fileKey] = '';
            await this.saveFile(fileKey, content);
        },
        async loadBlackWhiteLists() {
            try {
                const [blacklist, whitelist, hostlist] = await Promise.all([
                    this.apiRequest('/api/read-file?file=blackIp').catch(() => ''),
                    this.apiRequest('/api/read-file?file=whiteIp').catch(() => ''),
                    this.apiRequest('/api/read-file?file=whitehost').catch(() => '')
                ]);
                const toText = (res) => {
                    if (typeof res === 'string') return res;
                    if (res && typeof res === 'object' && typeof res.content === 'string') return res.content;
                    return '';
                };
                const b = toText(blacklist);
                const w = toText(whitelist);
                const h = toText(hostlist);
                this.listContents.blackIp = b;
                this.listContents.whiteIp = w;
                this.listContents.whitehost = h;
                this.savedListContents.blackIp = b;
                this.savedListContents.whiteIp = w;
                this.savedListContents.whitehost = h;
                this.listErrors = { blackIp: '', whiteIp: '', whitehost: '' };
            } catch (error) {
                this.showToast('加载黑白名单失败', 'error');
            }
        },
        async saveFile(file, content) {
            if (this.savingFiles[file]) return;
            this.savingFiles[file] = true;
            try {
                const result = await this.apiRequest('/api/save-file', {
                    method: 'POST',
                    body: JSON.stringify({ file, content })
                });
                if (result === null) return;
                const hotReloadFiles = ['blackIp', 'whiteIp', 'whitehost'];
                if (hotReloadFiles.includes(file)) {
                    this.savedListContents[file] = content;
                    this.showToast(`文件 ${file} 已保存并即时生效`, 'success');
                } else {
                    this.savedConfigContent = content;
                    this.setPendingReload(true);
                    this.showToast(`文件 ${file} 已保存，请点击顶部横幅重载配置使其生效`, 'success');
                }
            } catch (error) {
                // apiRequest already displayed toast
            } finally {
                this.savingFiles[file] = false;
            }
        },

        // --- Logs Methods ---
        setLogQuickDate(offsetDays) {
            this.logQuery.date = getTodayString(offsetDays);
            this.loadLogs();
        },
        async loadLogs() {
            const queryId = ++this.logQueryId;
            try {
                const limit = Number(this.logQuery.limit) || 100;
                const logsData = await this.apiRequest(
                    `/api/logs?host=${encodeURIComponent(this.logQuery.host)}&date=${encodeURIComponent(this.logQuery.date)}&limit=${limit}&kind=${this.logQuery.kind}`
                );
                if (queryId !== this.logQueryId) return;
                let parsedLogs = [];
                if (Array.isArray(logsData)) {
                    parsedLogs = logsData.map(line => {
                        try { return typeof line === 'string' ? JSON.parse(line) : line; } catch (e) { return null; }
                    }).filter(log => log !== null);
                }
                this.logs = parsedLogs;
            } catch (error) {
                if (queryId === this.logQueryId) this.logs = [];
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

        // --- Settings Methods ---
        async loadConfig() {
            this.configLoadError = '';
            try {
                const data = await this.apiRequest('/api/read-file?file=waf.conf');
                if (data === null) return; // 401 redirected
                const text = typeof data === 'string'
                    ? data
                    : (data && typeof data.content === 'string' ? data.content : '');
                this.configContent = text;
                this.savedConfigContent = text;
            } catch (error) {
                this.configLoadError = error.message || '无法读取 conf.d/waf.conf，请检查后端权限或服务状态';
            }
        },

        // --- Auth ---
        async checkAuth() {
            try {
                await this.apiRequest('/api/stats', {}, true);
            } catch (error) {
                window.location.href = 'login.html';
            }
        },
        async logout() {
            const confirmed = await this.openConfirm({
                title: '退出管理控制台',
                message: '确定要安全退出当前管理员会话吗？',
                confirmText: '退出登录',
                cancelText: '取消',
                danger: true
            });
            if (!confirmed) return;

            try {
                await this.apiRequest('/api/logout', { method: 'POST' });
                sessionStorage.removeItem('csrf_token');
                sessionStorage.removeItem('admin_username');
                sessionStorage.removeItem(PENDING_RELOAD_KEY);
                window.location.href = 'login.html';
            } catch (error) {
                // apiRequest already displayed toast
            }
        }
    },
    mounted() {
        this.checkAuth();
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

        window.addEventListener('resize', this.resizeCharts);
        window.addEventListener('keydown', this.handleKeydown);
        window.addEventListener('hashchange', this.handleHashChange);
        window.addEventListener('beforeunload', this.handleBeforeUnload);
    },
    beforeUnmount() {
        if (this.refreshTimer) clearInterval(this.refreshTimer);
        if (this.modalCopyTimer) clearTimeout(this.modalCopyTimer);
        if (this.loadingDelayTimer) clearTimeout(this.loadingDelayTimer);
        Object.values(this.toastTimers).forEach(t => clearTimeout(t));
        Object.keys(this.chartInstances).forEach(k => this.destroyChart(k));
        window.removeEventListener('resize', this.resizeCharts);
        window.removeEventListener('keydown', this.handleKeydown);
        window.removeEventListener('hashchange', this.handleHashChange);
        window.removeEventListener('beforeunload', this.handleBeforeUnload);
    }
}).mount('#app');
