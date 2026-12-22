const { createApp } = Vue;

createApp({
    data() {
        return {
            username: '',
            password: '',
            showPassword: false,
            remember: false,
            isLoading: false,
            isCheckingAuth: true,
            toasts: [],
            toastSeq: 0,
            toastTimers: {},
            toastMeta: {}
        };
    },
    methods: {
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
            if (this.toasts.length > 4) {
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
        async handleLogin() {
            if (this.isLoading) return;
            this.isLoading = true;
            try {
                const response = await fetch('/api/login', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json'
                    },
                    body: JSON.stringify({
                        username: this.username,
                        password: this.password
                    })
                });

                let data = {};
                try {
                    data = await response.json();
                } catch (_) {
                    data = {};
                }

                if (response.ok) {
                    const csrfToken = data.data?.csrf_token;
                    if (csrfToken) {
                        sessionStorage.setItem('csrf_token', csrfToken);
                    }
                    sessionStorage.setItem('admin_username', this.username);

                    // 仅记住用户名，禁止将明文密码存入 localStorage
                    localStorage.removeItem('password');
                    if (this.remember) {
                        localStorage.setItem('remember', 'true');
                        localStorage.setItem('username', this.username);
                    } else {
                        localStorage.removeItem('remember');
                        localStorage.removeItem('username');
                    }
                    this.showToast('登录成功，正在进入控制台...', 'success', 1500);
                    setTimeout(() => {
                        window.location.href = 'index.html';
                    }, 400);
                } else {
                    this.showToast(data.data?.message || data.message || '用户名或密码错误', 'error');
                }
            } catch (error) {
                this.showToast('网络错误，请检查服务是否正常运行', 'error');
                console.error('Login error:', error);
            } finally {
                this.isLoading = false;
            }
        },
        async checkAuth() {
            try {
                const response = await fetch('/api/stats');
                if (response.ok) {
                    window.location.href = 'index.html';
                    return;
                }
            } catch (error) {
                // 未登录或接口未响应，保持在登录页
            } finally {
                this.isCheckingAuth = false;
            }
        },
        checkRemember() {
            // 清理历史版本遗留的明文密码存储
            localStorage.removeItem('password');
            const remember = localStorage.getItem('remember') === 'true';
            if (remember) {
                this.username = localStorage.getItem('username') || '';
                this.remember = true;
            }
        }
    },
    mounted() {
        this.checkRemember();
        this.checkAuth();
    },
    beforeUnmount() {
        Object.values(this.toastTimers).forEach(t => clearTimeout(t));
    }
}).mount('#app');
