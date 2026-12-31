async function requestAuth(url, timeoutMs, options) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    try {
        const response = await fetch(url, { ...options, cache: 'no-store', signal: controller.signal });
        if (!response.ok) return { status: response.status };
        const body = await response.json();
        if (body?.code !== 200 || !body.data || typeof body.data !== 'object' || Array.isArray(body.data)) {
            return { error: '服务响应格式异常。' };
        }
        return { data: body.data };
    } catch (error) {
        if (controller.signal.aborted) return { error: '请求超时。' };
        if (error instanceof SyntaxError) return { error: '服务响应不是有效的 JSON。' };
        return { error: '无法连接服务。' };
    } finally {
        clearTimeout(timer);
    }
}

Vue.createApp({
    data() {
        return {
            username: '',
            password: '',
            showPassword: false,
            remember: false,
            isLoading: false,
            isCheckingAuth: false,
            sessionNotice: '',
            loginError: '',
            invalidField: ''
        };
    },
    methods: {
        clearError() {
            this.loginError = '';
            this.invalidField = '';
        },
        showError(message, field) {
            this.loginError = message;
            this.invalidField = field;
            if (field) this.$nextTick(() => this.$refs[field].focus());
        },
        async checkAuth() {
            if (this.isCheckingAuth || this.isLoading) return;
            this.isCheckingAuth = true;
            this.sessionNotice = '';
            this.clearError();
            const result = await requestAuth('/api/stats', 5000);
            if (Number.isFinite(result.data?.total_requests)) {
                window.location.replace('index.html');
                return;
            }
            if (result.status !== 401) {
                this.sessionNotice = result.error || '无法确认会话状态。';
            }
            this.isCheckingAuth = false;
        },
        async handleLogin() {
            if (this.isLoading || this.isCheckingAuth) return;
            this.clearError();
            if (!this.username) return this.showError('请输入管理员账号。', 'username');
            if (!this.password) return this.showError('请输入密码。', 'password');

            this.isLoading = true;
            this.sessionNotice = '';
            const result = await requestAuth('/api/login', 12000, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ username: this.username, password: this.password })
            });
            const csrfToken = result.data?.csrf_token;
            if (typeof csrfToken !== 'string' || !csrfToken) {
                this.isLoading = false;
                if (result.status === 401) return this.showError('账号或密码不正确，请重新输入。', 'password');
                if (result.status === 429) return this.showError('登录尝试过多，请稍后再试。');
                const reason = result.error || (result.status ? `登录失败（HTTP ${result.status}）。` : '登录响应格式异常。');
                return this.showError(`${reason}请重试。`);
            }

            this.password = '';
            try {
                sessionStorage.setItem('csrf_token', csrfToken);
                sessionStorage.setItem('admin_username', this.username);
            } catch {
                this.isLoading = false;
                return this.showError('无法保存会话，请允许浏览器使用站点存储后重新登录。');
            }
            try {
                if (this.remember) {
                    localStorage.setItem('remember', 'true');
                    localStorage.setItem('username', this.username);
                } else {
                    localStorage.removeItem('remember');
                    localStorage.removeItem('username');
                }
            } catch {
                console.warn('浏览器未允许更新记住账号的偏好。');
            }
            window.location.replace('index.html');
        }
    },
    mounted() {
        try {
            // 清理历史版本遗留的明文密码。
            localStorage.removeItem('password');
            this.remember = localStorage.getItem('remember') === 'true';
            if (this.remember) this.username = localStorage.getItem('username') || '';
        } catch {
            console.warn('浏览器未允许读取账号偏好，请手动输入账号。');
        }
        this.checkAuth();
    }
}).mount('#app');
