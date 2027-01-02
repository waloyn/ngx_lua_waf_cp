// 放大编辑器、侧栏、详情和确认框可以叠放，只有顶层接收键盘事件。
const layers = [];
function focusable(root) {
    return [...root.querySelectorAll('button, a[href], input, select, textarea, summary, [tabindex]')]
        .filter(el => el.tabIndex >= 0 && !el.disabled && el.getClientRects().length);
}
function handleLayerKey(event) {
    const layer = layers[layers.length - 1];
    if (!layer || event.isComposing || event.defaultPrevented) return;
    if (event.key === 'Escape') {
        event.preventDefault();
        layer.close();
    } else if (event.key === 'Tab') {
        const controls = focusable(layer.root);
        const first = controls[0], last = controls[controls.length - 1];
        if (!layer.root.contains(document.activeElement) || document.activeElement === (event.shiftKey ? first : last)) {
            event.preventDefault();
            (event.shiftKey ? last : first)?.focus();
        }
    }
}
function setLayer(root, close) {
    const index = layers.findIndex(item => item.root === root);
    if (close && index === -1) {
        layers.push({ root, close, origin: document.activeElement });
        if (layers.length === 1) {
            document.body.classList.add('layer-open');
            document.addEventListener('keydown', handleLayerKey);
        }
        focusable(root)[0]?.focus({ preventScroll: true });
    } else if (!close && index !== -1) {
        const [layer] = layers.splice(index, 1);
        if (!layers.length) {
            document.body.classList.remove('layer-open');
            document.removeEventListener('keydown', handleLayerKey);
        }
        if (index === layers.length) Vue.nextTick(() => {
            if (layers.length === index) layer.origin?.focus({ preventScroll: true });
        });
    }
}
const Layer = {
    mounted(el, { value }) { setLayer(el, value); },
    updated(el, { value, oldValue }) { if (!!value !== !!oldValue) setLayer(el, value); },
    beforeUnmount(el) { setLayer(el, null); }
};

const OverlayPanel = {
    props: { title: String, drawer: Boolean, confirm: Boolean },
    emits: ['close'],
    methods: { close() { this.$emit('close'); } },
    template: `
        <div class="modal-overlay" :class="{ drawer, confirm }" v-layer="close" @click.self="close"
             :role="confirm ? 'alertdialog' : 'dialog'" aria-modal="true" :aria-label="title"
             :aria-describedby="confirm ? 'confirm-message' : undefined">
            <section class="modal-content">
                <header><h2>{{ title }}</h2><button v-if="!confirm" class="btn" @click="close" aria-label="关闭详情">关闭</button></header>
                <div class="modal-body"><slot></slot></div>
                <footer><slot name="actions"></slot></footer>
            </section>
        </div>`
};

const StatusBadge = {
    props: ['tone'],
    template: `<span class="badge" :class="tone"><slot></slot></span>`
};
const MetricCard = {
    props: ['label', 'value', 'note', 'tone'],
    template: `<article class="panel metric"><span>{{ label }}</span><strong :class="tone">{{ value }}</strong><small>{{ note }}</small></article>`
};
const ChartPanel = {
    props: ['title', 'note', 'summary', 'empty'],
    template: `<article class="panel chart-panel">
        <h3>{{ title }}</h3><p class="muted">{{ note }}</p>
        <div class="chart-box" aria-hidden="true"><slot></slot><p v-if="empty">当前周期暂无数据</p></div>
        <details v-if="!empty"><summary>查看图表数据</summary><p>{{ summary }}</p></details>
    </article>`
};

const EventTable = {
    props: ['events', 'empty', 'busy', 'blocking', 'canBlock', 'disposition', 'audit'],
    emits: ['view', 'block'],
    template: `<div class="table-scroll" tabindex="0" role="region" aria-label="安全事件列表" :aria-busy="busy">
        <table class="event-table">
            <thead><tr><th>请求时间</th><th>来源 IP / 地区</th><th>域名</th><th>事件类型</th><th>方法 / 请求路径</th><th>处置结果</th><th>操作</th></tr></thead>
            <tbody>
                <tr v-if="!events.length"><td colspan="7" class="empty">{{ empty }}</td></tr>
                <tr v-for="(event, index) in events" :key="index">
                    <td>{{ event.request_time || event.time || '—' }}</td>
                    <td><b>{{ event.ip || '—' }}</b><small>{{ event.ip_location || event.location || '未知' }}</small></td>
                    <td><div class="clip" :title="event.host || event.headers?.host">{{ event.host || event.headers?.host || '—' }}</div></td>
                    <td>{{ event.category_name || event.category || event.attack_type || '安全事件' }}<small v-if="event.audit_reason">{{ event.audit_reason }}</small></td>
                    <td><div class="clip path" :title="event.request_uri || event.url">{{ event.http_method || event.method }} {{ event.request_uri || event.url || '—' }}</div></td>
                    <td><span class="badge" :class="disposition(event).cls">{{ disposition(event).label }}</span></td>
                    <td><button class="btn" @click="$emit('view', event)">详情</button>
                        <button v-if="canBlock && event.ip && !audit(event) && event.event_kind !== 'region' && event.attack_type !== 'Region Control'" class="btn danger-text" :disabled="busy || blocking[event.ip] || event.is_blocked"
                            @click="$emit('block', event)">{{ event.is_blocked ? '已加黑' : '加黑' }}</button></td>
                </tr>
            </tbody>
        </table>
    </div>`
};

const ToastStack = {
    props: ['items'],
    emits: ['dismiss', 'pause', 'resume'],
    template: `<div class="toast-container" aria-live="polite"><transition-group name="toast">
        <div v-for="item in items" :key="item.id" :class="['toast', item.type]"
             @mouseenter="$emit('pause', item.id)" @mouseleave="$emit('resume', item.id)"
             @focusin="$emit('pause', item.id)" @focusout="$emit('resume', item.id)">
            <span class="flex-1">{{ item.message }}</span>
            <button type="button" aria-label="关闭通知" @click="$emit('dismiss', item.id)">×</button>
        </div>
    </transition-group></div>`
};
