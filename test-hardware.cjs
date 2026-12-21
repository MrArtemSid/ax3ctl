'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { test } = require('node:test');
const root = `${__dirname}/root`;

test('read-only acceleration view sits next to AX3CTL under the same ACL', () => {
	const entries = {};
	const dir = `${root}/usr/share/luci/menu.d`;
	for (const file of fs.readdirSync(dir).filter(name => name.endsWith('.json')))
		Object.assign(entries, JSON.parse(fs.readFileSync(`${dir}/${file}`, 'utf8')));
	assert.equal(entries['admin/services/ax3ctl'].order, 90);
	assert.deepEqual(Object.keys(entries).filter(k => /^admin\/services\/ax3ctl[^/]*$/.test(k)), ['admin/services/ax3ctl']);
	assert.deepEqual(entries['admin/services/ax3ctl/hardware'], {
		title: 'Ускорение', order: 30,
		action: { type: 'view', path: 'ax3ctl-hardware' }, depends: { acl: ['luci-app-ax3ctl'] }
	});
});

async function mount(...answers) {
	const source = fs.readFileSync(`${root}/www/luci-static/resources/view/ax3ctl-hardware.js`, 'utf8');
	assert.doesNotMatch(source, /require poll|setInterval|setTimeout|innerHTML/);
	const document = { createTextNode: s => ({ textContent: String(s) }) };
	const buttons = [];
	function E(tag, attrs, children = []) {
		const node = {
			...attrs,
			replaceChildren(...next) {
				assert(next.every(c => c && typeof c === 'object' && 'textContent' in c));
				children = next;
			},
			get textContent() { return children.map(c => c.textContent).join(' '); }
		};
		node.replaceChildren(...children);
		if (tag === 'button') buttons.push(node);
		return node;
	}
	const calls = [];
	const rpc = { declare(spec) {
		assert.deepEqual(spec, { object: 'luci.ax3ctl', method: 'hardware', reject: true });
		return async (...args) => {
			calls.push(args);
			const next = answers.shift();
			if (next instanceof Error) throw next;
			return next;
		};
	} };
	const page = new Function('view', 'rpc', 'E', 'document', source)({ extend: v => v }, rpc, E, document);
	for (const key of ['handleSave', 'handleSaveApply', 'handleReset']) assert.equal(page[key], null);
	const el = page.render(await page.load());
	assert.deepEqual(calls, [[]]);
	assert.equal(buttons.length, 1);
	return { el, button: buttons[0], calls };
}

const live = {
	uci: { sw: true, hw: false }, flowtable: { present: true, offload: true, devices: ['br-lan', 'eth0.2'] },
	conntrack: { sw: 42, hw: 0 }, ppe0: 17, ppe1: null, wed: false
};

test('settings, live counters, zeros and missing data stay distinct', async () => {
	const { el } = await mount(live);
	for (const pattern of [/SW Включено/, /HW Выключено/, /flags offload Да/, /br-lan, eth0\.2/,
		/\[OFFLOAD\] 42/, /\[HW_OFFLOAD\] 0/, /PPE0 17/, /PPE1 Нет данных/, /WED Выключено/, /sing-box/])
		assert.match(el.textContent, pattern);
});

test('manual refresh blocks duplicates, drops stale data and allows retry', async () => {
	const { el, button, calls } = await mount(new Error('private'), live, new Error('private'), { flowtable: { present: false } });
	assert.match(el.textContent, /Не удалось/);
	const updating = button.click();
	assert.equal(button.disabled, true);
	button.click();
	await updating;
	assert.equal(button.disabled, false);
	assert.match(el.textContent, /br-lan/);
	await button.click();
	assert.doesNotMatch(el.textContent, /br-lan|private/);
	assert.match(el.textContent, /Не удалось/);
	await button.click();
	assert.match(el.textContent, /Отсутствует/);
	assert.deepEqual(calls, [[], [], [], []]);
});

test('bad types cannot become zero or a positive signal', async () => {
	const { el } = await mount({ uci: { hw: 'false' }, conntrack: { sw: '0' }, ppe0: -1, wed: 1 });
	assert.match(el.textContent, /PPE0 Нет данных/);
	assert.match(el.textContent, /HW Нет данных/);
	assert.match(el.textContent, /\[OFFLOAD\] Нет данных/);
	assert.match(el.textContent, /WED Нет данных/);
});
