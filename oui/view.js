(function () {
    'use strict';
    const object = '__OBJECT__';
    const css = '/views/glinet-discord-voice.css?v=__CSS__';
    const lang = {
        ru: {
            title: 'Discord Voice', off: 'Выключено', active: 'Правила активны', waiting: 'Ожидание', error: 'Ошибка',
            routeVoice: 'Голос Discord через VPN', start: 'Включать после перезагрузки', protocol: 'Протокол VPN',
            hint: 'Только голосовые UDP-потоки IPv4 с пакетом Discord IP Discovery. Если вы уже в канале, войдите в него заново.',
            scope: 'Устройства', picked: 'Выбранные', all: 'Вся основная LAN', experiment: 'WireGuard работает в экспериментальном режиме.',
            allHint: 'Разрешить всем текущим и новым устройствам основной LAN, которые видит роутер.',
            none: 'Нет доступных устройств основной LAN.', pick: 'Выберите устройство или всю основную LAN.',
            offline: 'Нет в LAN', save: 'Применить', discard: 'Отменить', reload: 'Обновить', retry: 'Повторить',
            iface: 'Интерфейс', count: 'Устройств', flows: 'Активных потоков', traffic: 'Пакеты с момента запуска правил',
            candidates: 'Проверено', discoveries: 'Discovery', marked: 'Отмечено', sent: 'Через VPN', answers: 'Ответы', other: 'Вне VPN',
            loading: 'Загрузка…', pending: 'Применение…', changed: 'Настройки изменились в другой вкладке. Обновите страницу.',
            unavailable: 'Нет связи со службой. Статус неизвестен.', invalid: 'Проверьте параметры и выбранные устройства.',
            unsupported: 'На этой прошивке недоступны необходимые компоненты GL.iNet.', denied: 'Нужен вход от имени администратора.',
            storage: 'Ошибка хранения настроек. Состояние после перезапуска не гарантируется.',
            firmware: 'Требуется GL-MT6000 с прошивкой 4.11.5.', clients: 'Выбранные устройства не обнаружены в основной LAN.',
            limit: 'Поддерживается до 128 адресов одновременно.', lan: 'Не удалось определить основную LAN.',
            policy: 'Нужна одна активная VPN-политика с включающим списком доменов и доступом для всей основной LAN.',
            vpn: 'Включите AmneziaWG или WireGuard в панели VPN.', multiple: 'Нужен один активный VPN и однозначная метка.',
            mismatch: 'Активный интерфейс не совпадает с туннелем в политике VPN.',
            route: 'Маршрут через VPN не подтверждён. Служба проверит его снова.',
            reality: 'Обнаружена активная политика REALITY.', prototype: 'Обнаружена таблица временного испытания Discord.',
            foreign: 'Имя таблицы занято. Чужие правила оставлены без изменений.', counters: 'Не удалось прочитать счётчики.',
            nft: 'Ошибка nftables. Служба повторит проверку.', check: 'nftables отклонил проверку правил.',
            cleanup: 'Не удалось подтвердить снятие правил. Служба повторит попытку. Допуск истекает через 35 секунд.',
            path: 'Обнаружен выход вне VPN. Правила сняты. Проверьте туннель и повторите попытку.',
        },
        en: {
            title: 'Discord Voice', off: 'Off', active: 'Rules active', waiting: 'Waiting', error: 'Error',
            routeVoice: 'Route Discord voice through VPN', start: 'Resume after reboot', protocol: 'VPN protocol',
            hint: 'Only IPv4 UDP flows with Discord IP Discovery. Rejoin the voice channel if you are already connected.',
            scope: 'Devices', picked: 'Selected', all: 'Entire main LAN', experiment: 'WireGuard support is experimental.',
            allHint: 'Allow all current and future devices detected on the main LAN.',
            none: 'No main LAN devices available.', pick: 'Select a device or the entire main LAN.',
            offline: 'Not on LAN', save: 'Apply', discard: 'Cancel', reload: 'Refresh', retry: 'Retry',
            iface: 'Interface', count: 'Devices', flows: 'Active flows', traffic: 'Packets since rules started',
            candidates: 'Checked', discoveries: 'Discovery', marked: 'Marked', sent: 'Via VPN', answers: 'Replies', other: 'Outside VPN',
            loading: 'Loading…', pending: 'Applying…', changed: 'Another tab changed the settings. Reload this page.',
            unavailable: 'Service unavailable. Status unknown.', invalid: 'Check the settings and selected devices.',
            unsupported: 'Required GL.iNet controls are unavailable.', denied: 'Sign in as administrator.',
            storage: 'Settings storage error. State may change after restart.', firmware: 'Requires GL-MT6000 firmware 4.11.5.',
            clients: 'Selected devices were not detected on the main LAN.', limit: 'Up to 128 addresses are supported.',
            lan: 'Unable to identify the main LAN.', policy: 'Use one active VPN domain include list allowing the main LAN.',
            vpn: 'Start AmneziaWG or WireGuard in the VPN dashboard.', multiple: 'One active VPN and a unique mark are required.',
            mismatch: 'The active interface does not match the VPN policy.',
            route: 'VPN route not confirmed. The service will check again.', reality: 'An active REALITY policy was detected.',
            prototype: 'A temporary Discord test table exists.', foreign: 'Table name in use. Unrelated rules were left untouched.',
            counters: 'Could not read the counters.', nft: 'nftables error. The service will retry.', check: 'nftables rejected the rules.',
            cleanup: 'Rule removal not confirmed. Retrying. The routing lease expires within 35 seconds.',
            path: 'Unexpected traffic outside VPN. Rules removed. Check the tunnel and retry.',
        },
    };
    const list = value => Array.isArray(value) ? value : [];
    const copy = config => ({ ...config, devices: [...list(config.devices)] });
    return {
        name: 'glinet-discord-voice',
        data() {
            return { status: null, form: null, names: {}, busy: false, error: '', stale: false };
        },
        computed: {
            w() { return lang[String(this.$i18n?.locale || navigator.language).slice(0, 2).toLowerCase()] || lang.en; },
            supported() {
                return ['gl-card', 'gl-switch', 'gl-button', 'GlCheckboxGroup', 'GlCheckbox', 'GlToggle', 'GlToggleItem']
                    .every(name => this.$options.components[name]);
            },
            dirty() {
                const f = this.form, c = this.status?.config;
                return !!f && (f.autostart !== c.autostart || f.allLAN !== c.allLAN ||
                    (!f.allLAN && f.devices.join() !== list(c.devices).join()));
            },
        },
        mounted() {
            if (!this.supported) return;
            const link = document.createElement('link');
            link.rel = 'stylesheet';
            link.href = css;
            document.head.appendChild(link);
            this.refresh();
            this.loadNames();
            const poll = setInterval(() => { if (!document.hidden) this.refresh(); }, 5000);
            this.$once('hook:beforeDestroy', () => { clearInterval(poll); link.remove(); });
        },
        methods: {
            async loadNames() {
                try {
                    const reply = await this.$rpcRequest('call', ['sid', 'clients', 'get_list', {}], { isCancel: false });
                    const names = {};
                    for (const c of list(reply?.clients)) {
                        if (typeof c.mac === 'string') names[c.mac.toLowerCase()] = String(c.alias || c.name || '').slice(0, 80);
                    }
                    this.names = names;
                } catch (_) { this.names = {}; }
            },
            async rpc(method, args) {
                const result = await this.$rpcRequest('call', ['sid', object, method, args], { isCancel: false, timeout: 14500 });
                if (result?.error) throw Error(result.error);
                if (!result?.config || !result.counters || !['off', 'waiting', 'active', 'error'].includes(result.state)) throw Error('unavailable');
                return result;
            },
            async refresh(reset = false) {
                if (this.busy || this._reading) return;
                this._reading = true;
                const sequence = this._writes;
                try {
                    const result = await this.rpc('get_status', {});
                    if (this.busy || sequence !== this._writes) return;
                    if (!reset && this.dirty && this.form.revision !== result.config.revision) {
                        this.error = 'changed';
                        this.stale = true;
                        return;
                    }
                    if (reset || !this.dirty) this.form = copy(result.config);
                    this.status = result;
                    this.stale = false;
                    if (reset || this.error === 'unavailable') this.error = '';
                } catch (e) {
                    if (sequence !== this._writes || this.busy) return;
                    this.error = e.message === 'denied' ? 'denied' : 'unavailable';
                    this.stale = true;
                } finally { this._reading = false; }
            },
            async save(enabled, stop = false) {
                if (this.busy || this.stale) return;
                const cfg = copy(stop ? this.status.config : this.form);
                cfg.enabled = enabled;
                if (cfg.allLAN) cfg.devices = [];
                if (enabled && !cfg.allLAN && !cfg.devices.length) { this.error = 'pick'; return; }
                this.busy = true;
                this._writes = (this._writes || 0) + 1;
                this.error = '';
                try {
                    this.status = await this.rpc('apply', cfg);
                    this.form = copy(this.status.config);
                } catch (e) {
                    this.error = e.message === 'conflict' ? 'changed' : (Object.hasOwnProperty.call(this.w, e.message) ? e.message : 'unavailable');
                    this.stale = true;
                } finally { this.busy = false; }
            },
        },
        render(h) {
            const w = this.w, status = this.status, f = this.form;
            if (!this.supported) return h('p', { attrs: { role: 'alert' } }, w.unsupported);
            const locked = this.busy || this.stale;
            const button = (label, click, primary, disabled) => h('gl-button', {
                props: { type: primary ? 'primary' : 'default', disabled: !!disabled }, on: { click },
            }, label);
            const heading = (label, control) => h('div', { class: 'dv-row' }, [h('strong', label), control]);
            const toggle = (label, value, input) => heading(label, h('gl-switch', {
                props: { size: 'small', value, disabled: locked }, on: { input },
                attrs: { tabindex: locked ? -1 : 0, 'aria-checked': String(value), 'aria-disabled': String(locked), 'aria-label': label },
                nativeOn: { keydown: e => {
                    if (!locked && !e.repeat && [' ', 'Enter'].includes(e.key)) { e.preventDefault(); input(!value); }
                } },
            }));
            const choice = (value, input, items) => h('GlToggle', { props: { value, disabled: locked }, on: { input } },
                items.map(([id, label]) => h('GlToggleItem', { key: id, props: { value: id, label } })));
            const refresh = button(w.reload, () => { this.refresh(this.stale); this.loadNames(); }, false, this.busy);
            const header = heading(w.title, refresh);
            const alert = this.error && h('p', { class: 'dv-alert', attrs: { role: 'alert' } }, w[this.error] || w.unavailable);
            if (!status || !f) return h('div', { class: 'dv-page' }, [header, alert || w.loading]);
            const enabled = status.config.enabled;
            const protocol = status.protocol === 'awg' ? 'AmneziaWG' : status.protocol === 'wg' ? 'WireGuard' : '—';
            const known = new Map(f.devices.map(m => [m, w.offline]));
            for (const c of list(status.clients)) known.set(c.mac, c.ip);
            const stats = (values, summary = false) => h('dl', { class: ['dv-values', { 'dv-summary': summary }] }, values.map(([label, value]) =>
                h('div', { key: label }, [h('dt', w[label]), h('dd', String(value))])));
            const selection = f.allLAN ? h('p', w.allHint) : h('div', { class: 'dv-devices' }, [
                known.size ? h('GlCheckboxGroup', {
                    attrs: { min: 'min(100%, 230px)' }, props: { value: f.devices, max: 128, disabled: locked },
                    on: { input: value => { if (!locked) { f.devices = value; this.error = ''; } } },
                }, [...known].map(([mac, ip]) => h('GlCheckbox', { key: mac, props: { value: mac, disabled: locked } }, [
                    h('span', { class: 'dv-device' }, [h('span', this.names[mac] || ip),
                        h('small', (this.names[mac] ? ip + ' · ' : '') + mac.toUpperCase())]),
                ]))) : h('p', w.none),
            ]);
            return h('div', { class: 'dv-page' }, [
                header, alert,
                h('gl-card', [h('div', { class: 'dv-section' }, [
                    toggle(w.routeVoice, enabled, value => this.save(value, !value)),
                    !this.stale && h('div', { class: ['dv-state', 'dv-' + status.state], attrs: { role: 'status' } },
                        this.busy ? w.pending : w[status.state]),
                    !this.stale && status.reason && status.reason !== 'off' && h('p', w[status.reason] || w.unavailable),
                    !this.stale && status.reason === 'path' && button(w.retry, () => this.save(true), false, locked),
                    !this.stale && stats([['protocol', protocol], ['iface', status.iface || '—'],
                        ['count', status.count], ['flows', status.counters.flows]], true),
                    !this.stale && status.protocol === 'wg' && h('p', w.experiment),
                    h('p', w.hint),
                ])]),
                h('gl-card', [h('div', { class: 'dv-section' }, [
                    toggle(w.start, f.autostart, v => { f.autostart = v; }),
                    heading(w.scope, choice(f.allLAN ? 'all' : 'picked', v => { f.allLAN = v === 'all'; this.error = ''; },
                        [['picked', w.picked], ['all', w.all]])),
                    selection,
                    h('div', { class: 'dv-actions' }, [
                        button(w.discard, () => { this.form = copy(status.config); this.error = ''; }, false, !this.dirty || locked),
                        button(w.save, () => this.save(enabled), true, !this.dirty || locked),
                    ]),
                ])]),
                !this.stale && h('gl-card', [h('div', { class: 'dv-section' }, [h('strong', w.traffic),
                    stats(['candidates', 'discoveries', 'marked', 'sent', 'answers', 'other'].map(k => [k, status.counters[k]]))])]),
            ]);
        },
    };
}())
