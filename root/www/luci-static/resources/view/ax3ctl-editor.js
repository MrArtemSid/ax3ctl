'use strict';
'require view';
'require rpc';

const readConfig = rpc.declare({object: 'luci.ax3ctl', method: 'editor_read', params: ['target']});
const checkConfig = rpc.declare({object: 'luci.ax3ctl', method: 'editor_check', params: ['target', 'revision', 'text']});
const applyConfig = rpc.declare({object: 'luci.ax3ctl', method: 'editor_apply', params: ['target', 'revision', 'text']});
const text = s => document.createTextNode(s);
const errors = {
    stale: 'Файл изменён другим пользователем. Перечитайте его перед правкой.',
    read: 'Файл не прочитан.', readback: 'Не удалось подтвердить запись. Перечитайте файл.',
    check: 'sing-box check не принял конфигурацию.', size: 'Слишком большой файл (лимит 48 КиБ).',
    uci: 'Допускается только секция main и enabled со значением 0 или 1.',
    power: 'Не удалось переключить службу. Проверьте её состояние.',
    dns: 'Проверьте теги DNS и TLS. Для dns-remote нужен DoH либо пара локальных https-dns-proxy на 5055 и 5053.',
    ruleset: 'Проверьте имена списков, ссылки на них и загрузку через direct-out.',
    provider: 'Нужна удалённая подписка с загрузкой и подключением через direct-out.',
    route: 'Сохраните начальные правила перехвата DNS.',
    tag: 'Недопустимый или повторяющийся тег.', url: 'Для нового тега нужен URL HTTPS. @keep хранит прежний URL по тегу.',
    policy: 'Нарушена схема AX3CTL: проверьте селекторы, dns-remote и маршруты сервисов.',
    schema: 'Неизвестный раздел или неподдерживаемый тип источника.',
    busy: 'Служба занята, отключена или нездорова. Проверьте состояние и отложенные изменения UCI.',
    rollback: 'Запуск не прошёл проверку. Предыдущий профиль восстановлен.',
    recovery: 'Не удалось подтвердить откат. Проверьте роутер по SSH.', json: 'Проверьте синтаксис JSON.'
};
function preset(c, enable) {
    const servers = c.dns.servers, fallback = servers.find(s => s.tag === 'dns-remote' && s.type === 'fallback');
    const tag = 'doq-warp-v4';
    if (!fallback || !Array.isArray(fallback.servers)) throw new Error();
    const old = servers.find(s => s.tag === tag);
    if (old && old.type !== 'quic') throw new Error();
    fallback.servers = fallback.servers.filter(s => s !== tag);
    if (enable) {
        if (!old) servers.splice(servers.indexOf(fallback), 0, {type:'quic', tag, server:'94.140.14.140', server_port:853,
            tls:{server_name:'unfiltered.adguard-dns.com'}, detour:'warp-v4'});
        fallback.servers.unshift(tag);
    }
}
return view.extend({
    handleSaveApply: null, handleSave: null, handleReset: null,
    load() { return readConfig('singbox').catch(() => null); },
    render(initial) {
        const title = E('h2', {}, [text('AX3CTL · Конфигурация')]);
        const secure = window.location.protocol === 'https:';
        const box = E('textarea', {spellcheck:'false', autocomplete:'off', autocapitalize:'off', wrap:'off', rows:24,
            'aria-label':'Конфигурация',style:'width:100%;max-width:100%;resize:vertical;font:13px/1.5 monospace;tab-size:2;box-sizing:border-box'});
        const note = E('p', {role:'status','aria-live':'polite'}), info = E('p'), summary = E('strong');
        let warp = false, target = 'singbox', rev = '', original = '', checked = null, busy = false;
        const btn = (label, fn, cls='') => {
            const b = E('button', {type:'button', class:'cbi-button '+cls}, [text(label)]);
            b.addEventListener('click', fn); return b;
        };
        const sb = btn('sing-box · JSON', () => open('singbox'));
        const ax = btn('AX3CTL · UCI', () => open('ax3ctl'));
        const refresh = btn('Перечитать', () => open(target));
        const doq = btn('DoQ → DoH', () => warp && modify(c=>preset(c,true)));
        const doh = btn('Убрать DoQ из цепочки', () => warp && modify(c=>preset(c,false)));
        const sub = btn('+ Подписка', () => modify(c=>c.providers.push({type:'remote',tag:'sub-'+(c.providers.length+1),url:'https://',
            update_interval:'6h',download_detour:'direct-out',override_dialer_options:{detour:'direct-out'},remove_emojis:true})));
        const list = btn('+ Список SRS', () => modify(c=>c.route.rule_set.push({type:'remote',tag:'list-'+(c.route.rule_set.length+1),format:'binary',
            url:'https://',update_interval:'24h',http_client:{detour:'direct-out',version:2}})));
        const check = btn('Проверить', () => submit(false), 'cbi-button-action');
        const save = btn('Применить', () => submit(true), 'cbi-button-apply');
        const extras = [doq,doh,sub,list];
        function writable() { return !busy && !!rev && L.hasViewPermission(); }
        function update() {
            box.readOnly = !writable(); refresh.disabled = busy; sb.disabled = busy || target==='singbox'; ax.disabled = busy || target==='ax3ctl';
            for (const b of extras) {
                b.disabled = !writable() || target!=='singbox' || (!secure && (b===sub || b===list));
                b.hidden = target!=='singbox' || (!warp && (b===doq || b===doh));
                if (b.hidden) b.disabled = true;
            }
            check.disabled = !writable(); save.disabled = !writable() || checked!==box.value || original===box.value;
        }
        function show(data, message='') {
            checked = null; rev = data?.ok===true && typeof data.text==='string' && /^[a-f0-9]{64}$/.test(data.revision) ? data.revision : '';
            warp = data?.warp_configured !== false;
            original = box.value = rev ? data.text : '';
            info.textContent = target==='ax3ctl' ? '/etc/config/ax3ctl · enabled: 1 — включить, 0 — прямой выход без VPN. Меняется и автозапуск.' :
                '/etc/ax3ctl/config.json · Разделы dns, providers и route. @keep сохраняет URL по тегу. Для новой подписки укажите HTTPS вместо шаблона. Она войдёт в block-check. Список привяжите к правилу по тегу. Ключи и остальные разделы остаются на роутере.';
            summary.textContent='';
            if (rev && target==='singbox') {
                try {
                    const c=JSON.parse(original), group=c.dns.servers.find(s=>s.tag==='dns-remote');
                    summary.textContent='В файле: '+group.servers.join(' → ')+' · Подписок: '+c.providers.length+' · Списков: '+c.route.rule_set.length;
                } catch { rev=''; }
            }
            note.textContent = !rev ? 'Не удалось прочитать конфигурацию. Проверьте доступ и войдите в LuCI заново.' : !L.hasViewPermission() ? 'Только просмотр.' : message;
            update();
        }
        async function open(next) {
            if (busy || (box.value!==original && !window.confirm('Отбросить изменения?'))) return;
            busy=true;update();target=next;
            const data=await readConfig(next).catch(()=>null); busy=false;show(data);
        }
        function modify(fn) {
            if (!writable() || target!=='singbox') return;
            try {
                const obj=JSON.parse(box.value); fn(obj); box.value=JSON.stringify(obj,null,2); checked=null;
                note.textContent='Изменён черновик. Проверьте его перед применением.';
            } catch { note.textContent='Проверьте JSON и наличие dns-remote, providers и route.rule_set.'; }
            update();
        }
        async function submit(apply) {
            const raw=box.value;
            if (!writable() || (apply && (checked!==raw || original===raw))) return;
            let payload=raw;
            if (target==='singbox') {
                let draft;
                try { draft=JSON.parse(raw); } catch {note.textContent=errors.json; return;}
                if (!secure) {
                    for (const items of [draft?.providers, draft?.route?.rule_set]) {
                        if (!Array.isArray(items) || items.some(item => item?.url != null && item.url !== '@keep')) {
                            note.textContent='Для передачи новых URL откройте LuCI по HTTPS. Существующие ссылки оставьте как @keep.';
                            return;
                        }
                    }
                    // Raw JSON can contain duplicate URL keys hidden by a final @keep.
                    payload=JSON.stringify(draft);
                }
            }
            if (apply && !window.confirm(target==='singbox' ? 'Перезапустить sing-box? Прервутся текущие соединения. При ошибке запуска будет выполнен откат.' : 'Изменить состояние AX3CTL и автозапуск? При отключении трафик пойдёт напрямую, без VPN.')) return;
            checked=null;busy=true;update();note.textContent=apply?'Применение и проверка…':'Проверка…';
            try {
                const result=await (apply?applyConfig:checkConfig)(target,rev,payload);
                if (result?.ok!==true) {note.textContent=errors[result?.error] || 'Изменения не подтверждены.';return;}
                if (!apply) {
                    if (result.revision!==rev) {note.textContent=errors.stale;return;}
                    if (result.changed===true) checked=raw;
                    note.textContent=checked?'Проверка пройдена. Можно применить.':'Проверка пройдена. Изменений нет.';
                } else {
                    const data=await readConfig(target);
                    if (data?.ok!==true || data.revision!==result.revision) {note.textContent=errors.readback;return;}
                    show(data,'Применено. Файл перечитан.');
                }
            } catch {note.textContent='Нет подтверждения от роутера. Перечитайте файл.';}
            finally {busy=false;update();}
        }
        box.addEventListener('input',()=>{ checked=null; note.textContent='Есть непроверенные изменения.'; update(); });
        const bar=children=>E('div',{style:'display:flex;flex-wrap:wrap;gap:.5em;margin:.75em 0'},children);
        const controls = [bar([sb,ax,refresh]),info,summary,bar(extras),box,bar([check,save]),note];
        show(initial);
        if (secure) return E('div',{},[title,...controls]);
        const url = 'https://' + window.location.hostname + window.location.pathname;
        const warning = E('p',{class:'alert-message warning'},[
            text('HTTP не защищает сессию LuCI и настройки от перехвата и подмены. Не вводите секреты. Для новых ссылок подписок и SRS нужен HTTPS. '),
            E('a',{href:url},[text('Открыть LuCI по HTTPS')])
        ]);
        return E('div',{},[title,warning,...controls]);
    }
});
