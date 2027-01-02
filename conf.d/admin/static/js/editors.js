// textarea 的 value、选区都使用 LF；写回时保留文件原来的行尾。
function editorLineEndings(source, text) {
    if (!source.includes('\r')) return text;
    const newline = source.match(/\r?\n/)?.[0] || '\n';
    if (!/[^\r]\n|^\n/.test(source)) return text.replace(/\n/g, newline);
    const old = source.split('\n');
    const lines = text.split('\n');
    const delta = old.length - lines.length;
    let tail = lines.length - 1;
    while (tail >= 0 && tail + delta >= 0 && lines[tail] === old[tail + delta].replace(/\r$/, '')) tail--;
    for (let i = 0; i < lines.length - 1; i++) {
        const n = i > tail ? i + delta : i;
        if (n >= old.length - 1 ? newline === '\r\n' : old[n].endsWith('\r')) lines[i] += '\r';
    }
    return lines.join('\n');
}

const NumberedEditor = {
    props: { modelValue: String, label: String, hint: String, invalid: Boolean, disabled: Boolean },
    emits: ['update:modelValue'],
    computed: {
        text: {
            get() { return this.modelValue.replace(/\r\n?/g, '\n'); },
            set(value) {
                if (!this.disabled) this.$emit('update:modelValue', editorLineEndings(this.modelValue, value));
            }
        },
        count() {
            let n = 1;
            for (let i = this.text.indexOf('\n'); i >= 0; i = this.text.indexOf('\n', i + 1)) n++;
            return n;
        },
        numbers() {
            let labels = '1';
            const count = this.count;
            for (let i = 2; i <= count; i++) labels += '\n' + i;
            return labels;
        }
    },
    methods: {
        sync() { this.$refs.numbers.style.transform = 'translateY(-' + this.$refs.input.scrollTop + 'px)'; },
        locateLine(row) {
            const text = this.text;
            let start = 0;
            for (let i = 0; i < row; i++) start = text.indexOf('\n', start) + 1;
            const end = text.indexOf('\n', start);
            this.locate(start, end < 0 ? text.length : end);
        },
        locate(start, end) {
            const input = this.$refs.input;
            input.focus();
            input.setSelectionRange(start, end);
            const text = this.text;
            let row = 0, lineStart = 0;
            for (let i = text.indexOf('\n'); i >= 0 && i < start; i = text.indexOf('\n', lineStart)) {
                row++;
                lineStart = i + 1;
            }
            const column = start - lineStart;
            input.scrollTop = row * parseFloat(getComputedStyle(input).lineHeight) - input.clientHeight / 2;
            input.scrollLeft = column * this.$refs.digit.offsetWidth - input.clientWidth / 2;
            this.sync();
        }
    },
    template: `
        <div class="numbered-editor">
            <div aria-hidden="true" class="editor-gutter"><span ref="digit">0</span><pre ref="numbers">{{ numbers }}</pre></div>
            <textarea ref="input" class="code-editor" v-model="text" :aria-label="label" :aria-describedby="hint"
                :aria-invalid="invalid" :disabled="disabled" wrap="off" spellcheck="false" autocapitalize="off"
                autocomplete="off" autocorrect="off" @scroll="sync"></textarea>
        </div>`
};

const editorLoadStatus = `
    <div v-if="state === 'error'" class="error-panel editor-row" role="alert">
        <span>加载失败，已锁定编辑和保存。{{ error }}</span>
        <button type="button" class="btn" :disabled="busy" @click="$emit('retry')">重新加载</button>
    </div>
    <p v-else-if="state !== 'ready'" class="muted" role="status">正在加载…</p>`;

const listFields = `
    <div class="editor-row editor-search">
        <input ref="search" class="field" type="search" v-model="query" placeholder="搜索名单"
            :aria-label="'搜索' + title" :disabled="locked" @keydown.enter.prevent="find($event.shiftKey ? -1 : 1)">
        <button type="button" class="btn" :disabled="locked || !matches.length" @click="find(-1)">上一条</button>
        <button type="button" class="btn" :disabled="locked || !matches.length" @click="find(1)">下一条</button>
    </div>
    <p v-if="query" class="muted" role="status">{{ matches.length ? (match < 0 ? '共 ' + matches.length + ' 处匹配' : '第 ' + (match + 1) + ' / ' + matches.length + ' 处') : '未找到匹配项' }}</p>
    <numbered-editor ref="editor" :label="title" :model-value="modelValue" :hint="file + '-hint'" :invalid="!!invalid.length"
        :disabled="locked" @update:model-value="edit"></numbered-editor>
    <div v-if="invalid.length" class="error-panel editor-row" role="alert">
        <span>{{ invalid.length }} 行{{ file === 'whitehost' ? '域名' : 'IP / CIDR' }}格式有误，当前第 {{ invalid[issue] + 1 }} 行</span>
        <button type="button" class="btn" :disabled="locked" @click="locateError((issue + 1) % invalid.length)">{{ invalid.length > 1 ? '下一处错误' : '定位错误' }}</button>
    </div>
    <p :id="file + '-hint'" class="muted">每行一个{{ file === 'whitehost' ? '域名' : ' IP 或 CIDR' }}，# 后为注释。{{ file === 'whitehost' ? '仅保存历史记录。' : '发布后各进程在后续请求中更新。' }}</p>
    <p v-if="notice" class="muted" role="status">{{ notice }}</p>
    <div class="editor-row editor-between">
        <button type="button" class="btn" :disabled="locked || !modelValue" @click="clean">去重整理</button>
        <button type="button" class="btn btn-primary" :aria-label="'保存' + title" :disabled="locked || !dirty" @click="save">{{ busy ? '处理中…' : '保存名单' }}</button>
    </div>`;

const ListEditor = {
    components: { NumberedEditor },
    props: { file: String, modelValue: String, dirty: Boolean, state: String, error: String, busy: Boolean },
    emits: ['update:modelValue', 'retry', 'save'],
    data() {
        return { expanded: false, query: '', match: -1, invalid: [], issue: 0, notice: '' };
    },
    computed: {
        title() { return { blackIp: 'IP 黑名单', whiteIp: 'IP 白名单', whitehost: '旧域名名单（仅兼容）' }[this.file]; },
        locked() { return this.state !== 'ready' || this.busy; },
        lines() { return this.modelValue.split(/\r\n?|\n/); },
        count() {
            let n = 0;
            for (const line of this.lines) if (/^\s*[^#\s]/.test(line)) n++;
            return n;
        },
        matches() {
            if (!this.query) return [];
            const pattern = new RegExp(this.query.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'), 'gi');
            const text = this.modelValue.replace(/\r\n?/g, '\n');
            const hits = [];
            let result;
            while ((result = pattern.exec(text))) hits.push(result.index);
            return hits;
        }
    },
    watch: {
        query() { this.match = -1; },
        modelValue() { this.match = -1; this.invalid = []; },
        state() { this.close(); this.query = ''; this.notice = ''; this.invalid = []; }
    },
    methods: {
        close() { if (this.expanded) this.resize(false); },
        resize(expanded) {
            const input = this.$refs.editor.$refs.input;
            const { selectionStart, selectionEnd, scrollTop, scrollLeft } = input;
            this.expanded = expanded;
            this.$nextTick(() => {
                const next = this.$refs.editor?.$refs.input;
                if (!next) return;
                next.setSelectionRange(selectionStart, selectionEnd);
                next.scrollTop = scrollTop;
                next.scrollLeft = scrollLeft;
            });
        },
        edit(text) {
            if (this.locked) return;
            this.notice = '';
            this.$emit('update:modelValue', text);
        },
        find(step) {
            const n = this.matches.length;
            if (this.locked || !n) return;
            this.match = this.match === -1 && step < 0 ? n - 1 : (this.match + step + n) % n;
            const start = this.matches[this.match];
            this.$refs.editor.locate(start, start + this.query.length);
        },
        clean() {
            if (this.locked) return;
            const seen = new Set();
            const kept = [];
            let removed = 0;
            for (const line of this.lines) {
                const clean = line.trim();
                if (!clean) continue;
                const key = clean.split('#', 1)[0].trimEnd().toLowerCase();
                if (key && seen.has(key)) {
                    removed++;
                    if (clean.includes('#')) kept.push(clean.slice(clean.indexOf('#')));
                } else {
                    if (key) seen.add(key);
                    kept.push(clean);
                }
            }
            const newline = this.modelValue.includes('\r\n') ? '\r\n' : '\n';
            this.edit(kept.length ? kept.join(newline) + newline : '');
            this.notice = '已整理空行，去除 ' + removed + ' 条重复项。';
        },
        locateError(index) {
            this.issue = index;
            this.$refs.editor.locateLine(this.invalid[index]);
        },
        save() {
            if (this.locked || !this.dirty) return;
            const valid = this.file === 'whitehost' ? isValidHost : isValidIpOrCidr;
            const invalid = [];
            this.lines.forEach((line, i) => {
                const value = line.split('#', 1)[0].trim();
                if (value && !valid(value)) invalid.push(i);
            });
            this.invalid = invalid;
            if (invalid.length) this.locateError(0);
            else this.$emit('save');
        }
    },
    template: `
        <section class="panel editor-stack" :aria-label="title" :aria-busy="state === 'loading' || busy">
            <div class="editor-row">
                <h2>{{ title }}</h2>
                <span v-if="state === 'ready'" class="badge editor-count">{{ count }} 条</span>
                <span v-if="state === 'ready' && dirty" class="badge editor-dirty">未保存</span>
                <button type="button" class="btn editor-expand" :disabled="locked" aria-haspopup="dialog"
                    :aria-label="'放大编辑' + title" @click="resize(true)">放大编辑</button>
            </div>
            <p class="muted">{{ file === 'blackIp' ? '用于拒绝指定来源的请求。' : file === 'whiteIp' ? '仅添加可信来源，命中后绕过防护。' : '仅兼容历史数据，域名命中不会豁免任何防护。' }}</p>
            ${editorLoadStatus}
            <div v-else-if="!expanded" class="editor-stack" @keydown.f3.prevent="find($event.shiftKey ? -1 : 1)">${listFields}</div>
            <div v-else class="editor-placeholder" aria-hidden="true"></div>
            <teleport to="body">
                <div v-if="expanded" v-layer="close" role="dialog" aria-modal="true" :aria-label="'放大编辑' + title"
                    class="editor-layer" @click.self="close" @keydown.f3.prevent="find($event.shiftKey ? -1 : 1)">
                    <section class="panel editor-stack editor-large">
                        <div class="editor-row">
                            <h2>{{ title }}</h2>
                            <span class="badge editor-count">{{ count }} 条</span>
                            <span v-if="dirty" class="badge editor-dirty">未保存</span>
                            <button class="btn editor-expand" type="button" @click="close">收起编辑</button>
                        </div>
                        ${listFields}
                    </section>
                </div>
            </teleport>
        </section>`
};

const geoSettings = [
    { key: 'geo_policy', label: '区域策略', modes: { off: '关闭', deny: '拒绝指定地区', allow: '仅允许指定地区' }, default: 'off' },
    { key: 'geo_unknown_action', label: '无归属地记录', modes: { allow: '继续检测', deny: '返回 403' }, default: 'allow' },
    { key: 'geo_private_action', label: '私网来源', modes: { allow: '继续检测', deny: '返回 403' }, default: 'allow' }
];

const basicSettings = [
    { key: 'mode', label: '运行模式', modes: { protection: '防护', monitor: '监控', off: '关闭' } },
    { key: 'cc_defence', label: 'CC 防护' },
    { key: 'behavior_defence', label: '行为检测' },
    { key: 'suspicious_audit', label: '可疑访问审计' },
    { key: 'business_audit', label: '业务写入审计' },
    { key: 'debug', label: '调试模式' },
    { key: 'cc_limit', label: 'CC 请求次数上限', min: 1, max: 100000 },
    { key: 'cc_seconds', label: 'CC 统计窗口（秒）', min: 1, max: 3600 },
    { key: 'block_count', label: '触发封禁的攻击次数', min: 1, max: 10000 },
    { key: 'block_time', label: '攻击统计窗口（秒）', min: 1, max: 86400 },
    { key: 'block_timeout', label: 'IP 封禁时长（秒）', min: 1, max: 604800 },
    { key: 'log_body_limit', label: '日志正文上限（字节）', min: 0, max: 32768 },
    ...geoSettings
];

// 与 init.lua 一致：先去掉 # 注释，再去成对的双引号、单引号；最后一项覆盖同名项。
// 保留原文偏移，基础设置只替换生效值，不重新序列化整个文件。
function parseEditorConfig(text, countryCodes, savedCountries) {
    const entries = new Map();
    const layout = [];
    let error = null;
    let offset = 0;
    const lines = text.split('\n');
    lines.forEach((raw, index) => {
        const line = index + 1;
        const start = offset;
        offset += raw.length + 1;
        const body = raw.split('#', 1)[0].replace(/[ \t\v\f\r]+$/, '');
        if (!body) {
            layout.push(raw);
            return;
        }
        const prefix = /^[ \t\v\f]*([^= \t\v\f\r]+)[ \t\v\f]*=[ \t\v\f]*/.exec(body);
        if (!prefix) {
            if (!error) error = { line, message: '请使用 key = value 格式。' };
            return;
        }
        const key = prefix[1];
        let from = prefix[0].length;
        let to = body.length;
        for (const quote of ['"', "'"]) {
            if (to - from >= 2 && body[from] === quote && body[to - 1] === quote) { from++; to--; }
        }
        const previous = entries.get(key);
        entries.set(key, { line, raw, from: start + from, to: start + to, value: body.slice(from, to), previous });
        layout.push({ key });
    });
    if (!error) {
        for (const field of basicSettings) {
            const entry = entries.get(field.key);
            if (!entry && (!field.modes || field.default !== undefined)) continue;
            const value = entry?.value;
            if (field.modes && !Object.prototype.hasOwnProperty.call(field.modes, value)) {
                error = { line: entry?.line, message: '请选择有效的' + field.label + '。' };
            } else if (field.max && (!value || !Number.isInteger(Number(value)) || Number(value) < field.min || Number(value) > field.max)) {
                error = { line: entry.line, message: field.label + '必须为 ' + field.min + ' 至 ' + field.max + ' 的整数。' };
            } else if (['business_audit', 'suspicious_audit'].includes(field.key) && !['on', 'off'].includes(value)) {
                error = { line: entry.line, message: field.label + '只能设为 on 或 off。' };
            }
            if (error) break;
        }
    }
    if (!error) {
        const entry = entries.get('geo_countries');
        const countries = entry?.value || '';
        const enabled = (entries.get('geo_policy')?.value || 'off') !== 'off';
        if (countries.length > 1024 || (countries.trim() && countries.split(',').some(code => !/^[a-z]{2}$/i.test(code.trim())))) {
            error = { line: entry?.line, message: '地区列表须为逗号分隔的两位国家/地区代码，最多 1024 字符。' };
        } else if (countries.trim() && !countryCodes && countries !== savedCountries) {
            error = { line: entry?.line, message: '请先成功读取区域状态，再校验国家/地区代码。' };
        } else if (countries.trim() && countryCodes && countries.split(',').some(code => !countryCodes.has(code.trim().toUpperCase()))) {
            error = { line: entry?.line, message: 'geo_countries 包含无效的国家/地区代码。' };
        } else if (enabled && !countries.trim()) {
            error = { line: entry?.line, message: '启用区域策略时至少选择一个国家/地区。' };
        }
    }
    return { entries, lines, layout, error };
}

// 预览仅允许展示基础字段的已知枚举和有界数字；其他值、注释和异常行不进入 DOM。
function editorPreviewValue(key, entry) {
    if (!entry) return '未设置';
    if (key === 'geo_countries' && entry.value.length <= 1024 && /^(?:[a-z]{2}(?:\s*,\s*[a-z]{2})*)?$/i.test(entry.value.trim())) return entry.value || '空列表';
    const field = basicSettings.find(item => item.key === key);
    const value = entry.value;
    if (field?.modes && Object.prototype.hasOwnProperty.call(field.modes, value)) return field.modes[value] + ' (' + value + ')';
    if (field?.max && /^\d{1,8}$/.test(value) && +value >= field.min && +value <= field.max) return value;
    if (field && ['on', 'off'].includes(value)) return value;
    return '已隐藏';
}

function editorChanges(before, after) {
    const changes = [];
    for (const key of new Set([...before.entries.keys(), ...after.entries.keys()])) {
        const prev = before.entries.get(key);
        const next = after.entries.get(key);
        let a = prev, b = next;
        while (a && b && a.raw === b.raw) { a = a.previous; b = b.previous; }
        if (!a && !b) continue;
        const action = !prev ? '新增' : !next ? '删除' : prev.value !== next.value ? '修改' : '格式、注释或重复项';
        changes.push({ key: /^[a-zA-Z_][\w.-]*$/.test(key) ? key : '自定义项', line: (b || a).line,
            action, before: editorPreviewValue(key, prev), after: editorPreviewValue(key, next) });
    }
    // 忽略已单列的新增/删除项，再比较剩余顺序、独立注释及空行。
    const layout = (config, other) => config.layout.filter(row => typeof row === 'string' || other.entries.has(row.key));
    const prev = layout(before, after), next = layout(after, before);
    if (!changes.length || prev.length !== next.length || prev.some((row, i) => typeof row === 'string' ? row !== next[i] : row.key !== next[i].key)) {
        changes.push({ key: '文件布局、注释或空行', action: '修改' });
    }
    return changes;
}

const configFields = `
    <div class="config-grid">
        <div v-for="field in fields.filter(item => !item.key.startsWith('geo_'))" :key="field.key" class="config-item">
            <div>
                <label :for="'cfg-' + field.key">{{ field.label }}</label>
                <p class="muted">{{ field.key }}<span v-if="field.duplicate"> · 多次定义，仅修改第 {{ field.line }} 行</span></p>
            </div>
            <input v-if="field.max" type="number" class="field" step="1" :min="field.min" :max="field.max"
                :id="'cfg-' + field.key" :value="field.value" :disabled="locked" placeholder="未设置"
                :aria-invalid="!!problem && problem.line === field.line" @input="setField(field.key, $event.target.value)">
            <select v-else-if="field.modes || !['on', 'off'].includes(field.value)" class="field"
                :id="'cfg-' + field.key" :value="field.value || ''" :disabled="locked" @change="setField(field.key, $event.target.value)">
                <option v-if="!field.validOption" :value="field.value || ''" disabled>{{ field.line ? '非标准值' : '未设置' }}</option>
                <option v-for="(label, key) in field.options" :key="key" :value="key">{{ label }}</option>
            </select>
            <button v-else type="button" class="btn config-toggle" role="switch" :aria-checked="field.value === 'on'"
                :id="'cfg-' + field.key" :disabled="locked" @click="setField(field.key, field.value === 'on' ? 'off' : 'on')">
                <span aria-hidden="true"></span>{{ field.value === 'on' ? '开启' : '关闭' }}
            </button>
        </div>
    </div>`;

const configConfirm = `
    <teleport to="body">
        <div v-if="dialog" v-layer="close" role="dialog" aria-modal="true" aria-labelledby="config-confirm-title"
            class="editor-layer" @click.self="close">
            <section class="panel editor-stack editor-confirm">
                <h2 id="config-confirm-title">{{ dialog === 'save' ? '配置差异预览' : '放弃本次编辑？' }}</h2>
                <template v-if="dialog === 'save'">
                    <p class="muted">仅展示基础设置的有效值，其他值和注释已隐藏。保存后需重载配置才会生效。</p>
                    <ul class="config-changes" tabindex="0" aria-label="配置变更">
                        <li v-for="(change, i) in changes" :key="i">
                            <strong>{{ change.key }}</strong>
                            <span class="muted">{{ change.action }}{{ change.line ? ' · 第 ' + change.line + ' 行' : '' }}</span>
                            <p v-if="change.line">原值：{{ change.before }}　新值：{{ change.after }}</p>
                        </li>
                    </ul>
                </template>
                <p v-else>将恢复到上次保存的配置，未保存的修改会丢失。</p>
                <div class="editor-row editor-end">
                    <button type="button" class="btn" @click="close">取消</button>
                    <button type="button" class="btn" :class="dialog === 'save' ? 'btn-primary' : 'btn-danger'"
                        :disabled="locked || !dirty" @click="confirm">{{ dialog === 'save' ? '确认保存' : '确认恢复' }}</button>
                </div>
            </section>
        </div>
    </teleport>`;

const ConfigEditor = {
    components: { NumberedEditor },
    props: { modelValue: String, saved: String, state: String, error: String, busy: Boolean, geoStatus: Object, geoCountryCodes: Array, geoError: String },
    emits: ['update:modelValue', 'retry', 'save', 'reload', 'retry-geo'],
    data() { return { advanced: false, dialog: '', countrySearch: '' }; },
    computed: {
        locked() { return this.state !== 'ready' || this.busy; },
        dirty() { return this.modelValue !== this.saved; },
        countryCodes() { return this.geoCountryCodes ? new Set(this.geoCountryCodes) : null; },
        savedConfig() { return parseEditorConfig(this.saved, this.countryCodes); },
        config() {
            // 元数据暂不可用时，仅信任已保存的地区列表；后端仍执行完整校验。
            return parseEditorConfig(this.modelValue, this.countryCodes, this.savedConfig.entries.get('geo_countries')?.value || '');
        },
        problem() { return this.config.error; },
        changes() { return editorChanges(this.savedConfig, this.config); },
        geoSelected() { return (this.config.entries.get('geo_countries')?.value || '').split(',').map(code => code.trim().toUpperCase()).filter(Boolean); },
        geoOptions() {
            const names = typeof Intl.DisplayNames === 'function' ? new Intl.DisplayNames(['zh-CN'], { type: 'region' }) : null;
            const keyword = this.countrySearch.trim().toLowerCase();
            return (this.geoCountryCodes || []).map(code => ({ code, label: names?.of(code) || code }))
                .filter(item => (item.code + ' ' + item.label).toLowerCase().includes(keyword));
        },
        fields() {
            return basicSettings.map(field => {
                const entry = this.config.entries.get(field.key);
                const options = field.modes || { on: '开启', off: '关闭' };
                const value = entry?.value ?? field.default;
                return { ...field, value, line: entry?.line, duplicate: !!entry?.previous,
                    options, validOption: Object.prototype.hasOwnProperty.call(options, value) };
            });
        }
    },
    watch: {
        modelValue: 'close', saved: 'close', locked: 'close',
        state() { this.advanced = false; }
    },
    methods: {
        close() { this.dialog = ''; },
        toggleCountry(code, checked) {
            const selected = new Set(this.geoSelected);
            if (checked) selected.add(code); else selected.delete(code);
            this.setField('geo_countries', [...selected].sort().join(','));
        },
        edit(text) {
            if (!this.locked) this.$emit('update:modelValue', text);
        },
        setField(key, value) {
            const text = this.modelValue;
            const entry = this.config.entries.get(key);
            if (entry) {
                this.edit(text.slice(0, entry.from) + value + text.slice(entry.to));
            } else {
                const newline = text.includes('\r\n') ? '\r\n' : '\n';
                const assignment = key + ' = ' + value;
                this.edit(text.endsWith('\n') ? text + assignment + newline : (text ? text + newline : '') + assignment);
            }
        },
        locateProblem() {
            this.advanced = true;
            const row = this.problem.line - 1;
            this.$nextTick(() => this.$refs.source.locateLine(row));
        },
        confirm() {
            if (this.locked || !this.dirty) return;
            const action = this.dialog;
            this.close();
            if (action === 'restore') this.edit(this.saved);
            if (action === 'save' && !this.problem) this.$emit('save');
        }
    },
    template: `
        <section class="editor-stack config-editor" :aria-busy="state === 'loading' || busy">
            <div class="editor-row">
                <h1>系统设置</h1>
                <span v-if="state === 'ready' && dirty" class="badge editor-dirty">未保存</span>
                <span v-if="busy" class="muted" role="status">处理中…</span>
            </div>
            <p class="muted">conf.d/waf.conf · 保存后需重载配置才会生效。重载仅应用已保存的内容。</p>
            ${editorLoadStatus}
            <div v-else class="panel editor-stack">
                <div class="editor-row" role="group" aria-label="编辑模式">
                    <button type="button" class="btn" :class="{ 'btn-primary': !advanced }" :aria-pressed="!advanced" :disabled="locked" @click="advanced = false">基础设置</button>
                    <button type="button" class="btn" :class="{ 'btn-primary': advanced }" :aria-pressed="advanced" :disabled="locked" @click="advanced = true">高级配置</button>
                </div>
                <template v-if="advanced">
                    <p class="muted" id="config-hint">{{ config.lines.length }} 行 · 每行一项，格式为 key = value。# 后为注释。原文可能包含敏感信息，请勿分享。</p>
                    <numbered-editor ref="source" label="waf.conf 配置原文" hint="config-hint" :disabled="locked" :invalid="!!problem"
                        :class="{ 'editor-concealed': dialog }" :model-value="modelValue" @update:model-value="edit"></numbered-editor>
                </template>
                <template v-else>
                    ${configFields}
                    <section class="editor-stack" aria-labelledby="geo-title">
                        <h2 id="geo-title">区域控制</h2>
                        <p class="muted">国家/地区级全局策略。命中拒绝立即返回 403，监控模式也不放行；仅允许的来源继续其他检测。WAF 关闭或 IP 白名单仍完全放行。</p>
                        <p v-if="geoError" class="error-panel" role="alert">区域状态读取失败：{{ geoError }} <button type="button" class="btn" @click="$emit('retry-geo')">重试</button></p>
                        <p v-else-if="!geoStatus" class="muted" role="status">正在读取 GeoIP 状态…</p>
                        <p v-else :class="geoStatus.ready ? 'muted' : 'error-panel'" role="status">
                            GeoIP {{ geoStatus.ready ? '可用' : '不可用，无法启用区域策略（' + geoStatus.error + '）' }} · 当前工作进程策略：{{ ({ off: '关闭', deny: '拒绝指定地区', allow: '仅允许指定地区' })[geoStatus.active_policy] }} · 版本 {{ geoStatus.version }}
                        </p>
                        <p v-if="geoStatus?.database" class="muted">数据库构建日期（UTC）：{{ geoStatus.database.build_date || '未知' }} · {{ ({ stale:'已达 90 天，建议更新', recent:'90 天内构建', clock_skew:'请核对系统时间' })[geoStatus.database.update_status] || '无法判断新旧' }}</p>
                        <p class="muted">启用前检查数据库；启用后查询异常直接拒绝，不按“无归属地记录”放行。更换数据库须由运维重载 Nginx。</p>
                        <div class="config-grid">
                            <div v-for="field in fields.filter(item => item.key.startsWith('geo_'))" :key="field.key" class="config-item">
                                <label :for="'cfg-' + field.key">{{ field.label }}</label>
                                <select class="field" :id="'cfg-' + field.key" :value="field.value" :disabled="locked" @change="setField(field.key, $event.target.value)">
                                    <option v-if="!field.validOption" :value="field.value" disabled>非标准值</option>
                                    <option v-for="(label, key) in field.options" :key="key" :value="key">{{ label }}</option>
                                </select>
                            </div>
                        </div>
                        <label for="geo-search">国家/地区列表（已选 {{ geoSelected.length }} 项）</label>
                        <input id="geo-search" type="search" class="field" v-model="countrySearch" :disabled="locked || !geoCountryCodes" placeholder="搜索名称或两位代码">
                        <div class="geo-countries" role="group" aria-label="国家和地区">
                            <label v-for="item in geoOptions" :key="item.code"><input type="checkbox" :value="item.code" :checked="geoSelected.includes(item.code)" :disabled="locked" @change="toggleCountry(item.code, $event.target.checked)"> {{ item.label }} · {{ item.code }}</label>
                            <p v-if="geoCountryCodes && !geoOptions.length" class="muted">没有匹配的国家/地区。</p>
                        </div>
                    </section>
                </template>
                <div v-if="problem" class="error-panel editor-row" role="alert">
                    <span>{{ problem.line ? '第 ' + problem.line + ' 行：' : '' }}{{ problem.message }}</span>
                    <button v-if="problem.line" type="button" class="btn" :disabled="locked" @click="locateProblem">定位原文</button>
                </div>
                <div class="editor-row editor-end">
                    <button type="button" class="btn" :disabled="locked || !dirty" aria-haspopup="dialog" @click="dialog = 'restore'">恢复本次编辑</button>
                    <button type="button" class="btn" :disabled="locked || dirty" @click="$emit('reload')">重载配置</button>
                    <button type="button" class="btn btn-primary" :disabled="locked || !dirty || !!problem" aria-haspopup="dialog" @click="dialog = 'save'">预览并保存</button>
                </div>
            </div>
            ${configConfirm}
        </section>`
};
