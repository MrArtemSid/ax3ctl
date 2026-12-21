'use strict';
const assert = require('node:assert/strict');
const { test } = require('node:test');
const fs = require('node:fs');
const read = file => fs.readFileSync(`${__dirname}/root/${file}`, 'utf8');
const source = read('www/luci-static/resources/view/ax3ctl.js');
const choices = {
	'svc-youtube': ['block-check', 'warp-v4'],
	'svc-telegram': ['block-check', 'warp-v4'],
	'svc-discord': ['block-check', 'warp-v4'],
	'svc-github': ['block-check', 'warp-v4'],
	'svc-github-api': ['direct-out', 'block-check', 'warp-v4'],
	'svc-ai': ['block-check']
};

function snapshot() {
	return {
		enabled: true, autostart: true, intercepted: true, running: true, tproxy: true, dns: true, bypass: true, warp_nl: true, warp_ru: false, provider: true,
		services: Object.entries(choices).map(([tag, list]) => ({ tag, now: list[0], choices: [...list] }))
	};
}

// Model only the DOM operations used by this view. Forbid HTML string children.
const document = { createTextNode: value => ({ textContent: String(value) }) };
function E(tag, attrs, children = []) {
	const events = {};
	const node = {
		tag, children: [], disabled: false,
		addEventListener(type, fn) { events[type] = fn; },
		// Deliberately invoke even disabled controls to exercise handler guards.
		fire(type = 'click') { return events[type]({ target: this }); },
		get textContent() { return this.children.map(c => c.textContent).join(''); },
		set textContent(value) { this.replaceChildren(document.createTextNode(value)); },
		replaceChildren(...nodes) {
			assert(nodes.every(c => c && typeof c === 'object' && 'textContent' in c));
			this.children = nodes;
		}
	};
	for (const [k, v] of Object.entries(attrs || {})) {
		if (typeof v === 'function') node.addEventListener(k, v);
		else node[k] = v;
	}
	node.replaceChildren(...children);
	return node;
}
function all(node, tag) {
	return [...(node.tag === tag ? [node] : []), ...(node.children || []).flatMap(c => all(c, tag))];
}
async function mount(replies, write = true) {
	const calls = [];
	const rpc = { declare({ object, method, params = [] }) {
		assert.equal(object, 'luci.ax3ctl');
		assert(['status', 'select', 'set_enabled'].includes(method));
		assert.deepEqual(params, method === 'select' ? ['tag', 'outbound'] : method === 'set_enabled' ? ['enabled'] : []);
		return async (...args) => {
			calls.push([method, ...args]);
			const answer = replies.shift();
			if (answer instanceof Error) throw answer;
			return answer;
		};
	} };
	const L = { hasViewPermission: () => write };
	const win = { confirm: () => true };
	const view = new Function('view', 'rpc', 'L', 'E', 'document', 'window', source)({ extend: v => v }, rpc, L, E, document, win);
	const root = await view.render(await view.load());
	return {
		calls, root, view, L, win,
		get toggle() { return all(root, 'input').find(i => i.type === 'checkbox'); },
		get selects() { return all(root, 'select'); },
		get apply() { return all(root, 'button').filter(b => b.textContent === 'Применить'); },
		get refresh() { return all(root, 'button').find(b => b.textContent === 'Обновить'); },
		pick(i, value) { this.selects[i].value = value; this.selects[i].fire('change'); }
	};
}

test('main ACL grants telemetry only for read, never editor access', () => {
	const menu = JSON.parse(read('usr/share/luci/menu.d/luci-app-ax3ctl.json'));
	const acl = JSON.parse(read('usr/share/rpcd/acl.d/luci-app-ax3ctl.json'));
	const parent = menu['admin/services/ax3ctl'];
	assert.deepEqual(parent.action, { type: 'firstchild' });
	assert.equal(parent.title, 'AX3CTL');
	assert.equal(parent.depends?.acl, undefined); // Each tab controls its own write access.
	const page = menu['admin/services/ax3ctl/overview'];
	assert.equal(page.order, 10);
	assert.deepEqual(page.action, { type: 'view', path: 'ax3ctl' });
	assert.deepEqual(page.depends, { acl: ['luci-app-ax3ctl'] });
	assert.deepEqual(Object.keys(acl), page.depends.acl);
	const { description, ...rights } = acl['luci-app-ax3ctl'];
	assert.deepEqual(rights, {
		read: { ubus: { 'luci.ax3ctl': ['status', 'hardware'] } }, write: { ubus: { 'luci.ax3ctl': ['select', 'set_enabled'] } }
	});
});

test('loads local checks without writing or exposing global form actions', async () => {
	const ui = await mount([snapshot()]);
	assert.deepEqual(ui.calls, [['status']]);
	assert.match(ui.root.textContent, /WARP RU: недоступно/);
	assert.match(ui.root.textContent, /Страна выхода.*не проверя/);
	for (const action of ['handleSaveApply', 'handleSave', 'handleReset']) assert.equal(ui.view[action], null);
});

test('standalone choices do not expose unavailable exits', async () => {
    const data = snapshot();
    data.warp_configured = false;
    for (const s of data.services) s.choices = s.choices.filter(x => x !== 'warp-v4');
    const ui = await mount([data]);
    assert.equal(ui.selects.length, 6);
    assert.equal(ui.selects[0].disabled, true);
    assert.equal(ui.selects[4].disabled, false);
    assert.doesNotMatch(ui.root.textContent, /WARP/);
    ui.pick(4, 'warp-v4');
    await ui.apply[4].fire();
    assert.deepEqual(ui.calls, [['status']]);
    data.services[0].now = 'warp-v4';
    assert.equal((await mount([data])).selects.length, 0);
});

function stopped() {
    const data = snapshot();
    for (const k of ['enabled', 'autostart', 'intercepted', 'running', 'dns', 'tproxy', 'provider', 'bypass']) data[k] = false;
    for (const svc of data.services) svc.now = '';
    return data;
}

test('enable from cold status, disable and verify both transitions', async () => {
    const ui = await mount([stopped(), {ok:true}, snapshot(), {ok:true}, stopped()]);
    assert(ui.toggle && !ui.toggle.disabled && !ui.toggle.checked);
    ui.toggle.checked = true;
    await ui.toggle.fire('change');
    assert(ui.toggle.checked && !ui.selects[0].disabled);
    ui.toggle.checked = false;
    await ui.toggle.fire('change');
    assert(!ui.toggle.checked && !ui.toggle.disabled);
    locked(ui);
    assert.deepEqual(ui.calls, [['status'],['set_enabled',true],['status'],['set_enabled',false],['status']]);
    assert.match(ui.root.textContent, /напрямую/);
});
test('cancel, missing data and read-only never toggle the service', async () => {
    for (const [data,write] of [[snapshot(),true], [snapshot(),false], [null,true]]) {
        const ui = await mount([data], write);
        assert.equal(ui.toggle.disabled, !data || !write);
        ui.win.confirm = () => false;
        ui.toggle.checked = false;
        await ui.toggle.fire('change');
        assert.deepEqual(ui.calls,[['status']]);
        if (data) assert(ui.toggle.checked);
    }
});
test('power control does not trust a successful write without readback', async () => {
    for (const after of [snapshot(), {...stopped(),intercepted:true}, {...stopped(),autostart:true},null]) {
        const ui = await mount([snapshot(), {ok:true}, after]);
        ui.toggle.checked = false;
        await ui.toggle.fire('change');
        assert.match(ui.root.textContent, /Не удалось/);
        assert.equal(ui.toggle.checked, after?.enabled === true);
    }
});

test('only the explicitly applied service is written, then verified by tag', async () => {
	const after = snapshot();
	after.services[0].now = 'warp-v4';
	after.services.reverse();
	const ui = await mount([snapshot(), { ok: true }, after]);
	assert.deepEqual(ui.selects.map(s => s.children.map(o => o.value)), Object.values(choices));
	assert.equal(ui.apply.length, 6);
	assert(ui.selects[5].disabled && ui.apply.every(b => b.disabled));
	ui.pick(0, 'warp-v4');
	ui.pick(1, 'warp-v4');
	assert.deepEqual(ui.calls, [['status']]);
	assert(!ui.apply[0].disabled);
	await ui.apply[0].fire();
	assert.deepEqual(ui.calls, [['status'], ['select', 'svc-youtube', 'warp-v4'], ['status']]);
	assert.match(ui.root.textContent, /YouTube: маршрут подтверждён/);
	assert.equal(ui.selects[0].value, 'warp-v4');
	assert(ui.apply[0].disabled);
	assert.equal(ui.selects[1].value, 'warp-v4', 'keep other pending changes');
	assert(!ui.apply[1].disabled);
});

function locked(ui) {
	assert(ui.selects.every(s => s.disabled));
	assert(ui.apply.every(b => b.disabled));
}

test('no writes with read-only or revoked permission, or a stopped core', async () => {
	for (const mode of ['read-only', 'revoked', 'stopped']) {
		const data = snapshot();
		data.running = mode !== 'stopped';
		const ui = await mount([data, data], mode !== 'read-only');
		if (mode === 'revoked') ui.L.hasViewPermission = () => false;
		ui.pick(0, 'warp-v4');
		await ui.apply[0].fire();
		locked(ui);
		await ui.refresh.fire();
		locked(ui);
		assert.deepEqual(ui.calls, [['status'], ['status']]);
		assert.match(ui.root.textContent, /Только просмотр|остановлен/);
	}
});

test('no writes for unchanged, injected or forbidden per-tag choices', async () => {
	const ui = await mount([snapshot()]);
	for (const [i, val] of [[0, 'block-check'], [0, 'direct-out'], [5, 'warp-v4'], [4, '<img>']]) {
		ui.pick(i, val);
		assert(ui.apply[i].disabled);
		await ui.apply[i].fire();
	}
	assert.deepEqual(ui.calls, [['status']]);
});

test('bad or missing snapshots fail closed; manual refresh recovers', async () => {
	const poison = '<img src=x onerror=alert(1)>';
	for (const mutate of [s => s.services.pop(), s => s.services[1] = s.services[0],
		s => s.services[0].tag = poison, s => s.services[0].now = poison,
		s => s.services[0].choices.push('direct-out'), s => s.services[4].choices = null,
		s => s.dns = 'false', s => delete s.provider]) {
		const bad = snapshot();
		mutate(bad);
		const ui = await mount([bad, snapshot()]);
		locked(ui);
		assert(!ui.root.textContent.includes(poison));
		assert.match(ui.root.textContent, /Не удалось/);
		await ui.refresh.fire();
		assert(!ui.selects[0].disabled);
		assert.deepEqual(ui.calls, [['status'], ['status']]);
	}
});

test('refresh error does not present previous checks as current', async () => {
	const failure = new Error('confidential diagnostic');
	const ui = await mount([failure, snapshot(), failure, snapshot()]);
	assert.match(ui.root.textContent, /Не удалось/);
	await ui.refresh.fire();
	assert.match(ui.root.textContent, /DNS: доступно/);
	await ui.refresh.fire();
	locked(ui);
	assert.match(ui.root.textContent, /DNS: нет данных/);
	assert.doesNotMatch(ui.root.textContent, /confidential/);
	await ui.refresh.fire();
	assert(!ui.selects[0].disabled);
});

test('failed select, unverified ok and failed readback cannot signal success or allow stale writes', async () => {
	const failure = new Error('confidential diagnostic');
	const wrong = snapshot();
	wrong.services[1].now = 'warp-v4';
	for (const replies of [[failure], [{ ok: false }], [{ ok: 'true' }], [{ ok: true }, wrong],
		[{ ok: true }, failure], [{ ok: true }, {}]]) {
		const expected = [['status'], ['select', 'svc-youtube', 'warp-v4']];
		if (replies.length === 2) expected.push(['status']);
		const ui = await mount([snapshot(), ...replies, snapshot()]);
		ui.pick(0, 'warp-v4');
		await ui.apply[0].fire();
		assert.deepEqual(ui.calls, expected);
		assert.match(ui.root.textContent, /Не удалось подтвердить/);
		assert.doesNotMatch(ui.root.textContent, /маршрут подтверждён|confidential/);
		locked(ui);
		if (ui.apply.length) await ui.apply[0].fire();
		assert.deepEqual(ui.calls, expected);
		await ui.refresh.fire();
		assert(!ui.selects[0].disabled);
		assert.equal(ui.selects[0].value, 'block-check');
	}
});

test('serializes select, readback and manual refresh, including forced clicks', async () => {
	let finishWrite, finishRead, finishRefresh;
	const ui = await mount([snapshot(), new Promise(r => finishWrite = r),
		new Promise(r => finishRead = r), new Promise(r => finishRefresh = r)]);
	ui.pick(4, 'block-check');
	const write = ui.apply[4].fire();
	async function race() {
		locked(ui);
		assert(ui.refresh.disabled);
		const count = ui.calls.length;
		const attempts = [ui.apply[4].fire(), ui.apply[0].fire(), ui.refresh.fire()];
		assert.equal(ui.calls.length, count, 'a concurrent RPC was started');
		await Promise.all(attempts);
	}
	await race();
	assert.deepEqual(ui.calls, [['status'], ['select', 'svc-github-api', 'block-check']]);
	finishWrite({ ok: true });
	await new Promise(setImmediate);
	await race();
	assert.deepEqual(ui.calls.map(c => c[0]), ['status', 'select', 'status']);
	const after = snapshot();
	after.services[4].now = 'block-check';
	finishRead(after);
	await write;
	assert(!ui.refresh.disabled);
	ui.pick(4, 'direct-out');
	const refresh = ui.refresh.fire();
	await race();
	finishRefresh(after);
	await refresh;
	assert.equal(ui.selects[4].value, 'block-check');
	assert.deepEqual(ui.calls.map(c => c[0]), ['status', 'select', 'status', 'status']);
});
