'use strict';
'require view';
'require rpc';

const status = rpc.declare({ object: 'luci.ax3ctl', method: 'status', reject: true });
const setEnabled = rpc.declare({
    object: 'luci.ax3ctl', method: 'set_enabled', params: ['enabled'], reject: true
});
const selectRoute = rpc.declare({
	object: 'luci.ax3ctl', method: 'select', params: ['tag', 'outbound'], reject: true
});

const checks = {
	running: 'sing-box', tproxy: 'TPROXY', dns: 'DNS', bypass: 'Обход прокси',
	warp_nl: 'WARP NL', warp_ru: 'WARP RU', provider: 'Подписка'
};
const routes = {
	'block-check': 'Подписка · block-check', 'warp-v4': 'WARP · warp-v4', 'direct-out': 'Напрямую · direct-out'
};
const common = ['block-check', 'warp-v4'];
const services = [
	['svc-youtube', 'YouTube', common],
	['svc-telegram', 'Telegram', common],
	['svc-discord', 'Discord', common],
	['svc-github', 'GitHub', common],
	['svc-github-api', 'GitHub API', ['direct-out', ...common]],
	['svc-ai', 'ИИ-сервисы', ['block-check']]
];
const text = value => document.createTextNode(value);
const grid = 'display:grid;gap:1em;grid-template-columns:repeat(auto-fit,minmax(min(100%,18em),1fr))';

// Reject incomplete snapshots, unknown choices and unavailable current exits.
function valid(data) {
	return Object.keys(checks).every(key => typeof data?.[key] === 'boolean') &&
		Array.isArray(data.services) && data.services.length === services.length &&
		services.every(([tag, name, allowed]) => {
			const row = data.services.find(s => s?.tag === tag);
			if (data.warp_configured === false) allowed = allowed.filter(x => x !== 'warp-v4');
			return row && allowed.includes(row.now) && Array.isArray(row.choices) &&
				row.choices.length === allowed.length && allowed.every(c => row.choices.includes(c));
		});
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load() {
		return status().catch(() => null);
	},

	render(initial) {
		const refresh = E('button', { type: 'button', class: 'btn cbi-button' }, [text('Обновить')]);
		const notice = E('p', { role: 'status', 'aria-live': 'polite' });
		const indicators = E('div', { style: grid });
		const cards = E('div', { style: grid });
		const toggle = E('input', { type: 'checkbox', id: 'ax3ctl-enabled' });
		const state = E('span', { role: 'status', 'aria-live': 'polite' });
		let busy = false, ready = false, enabled = null;

		function matches(data, desired) {
			return data?.enabled === desired && data.autostart === desired &&
				data.running === desired && data.intercepted === desired &&
				data.tproxy === desired && data.dns === desired && (!desired || valid(data));
		}

		async function power() {
			const desired = toggle.checked;
			toggle.checked = enabled === true;
			if (busy || enabled == null || !L.hasViewPermission() || desired === enabled) return;
			if (!desired && !window.confirm('Отключить AX3CTL для всей сети? Новый трафик пойдёт напрямую, без VPN и правил сервисов. Соединения могут прерваться. Автозапуск будет отключён.')) return;
			busy = true;
			update();
			notice.textContent = desired ? 'Запускаем AX3CTL…' : 'Отключаем AX3CTL…';
			let data = null, accepted = false;
			try { accepted = (await setEnabled(desired))?.ok === true; } catch { /* read back even on timeout */ }
			try {
				data = await status();
				for (let n = 0; accepted && n < 12 && !matches(data, desired); n++) {
					if (data?.enabled !== desired || data.autostart !== desired || (!desired && !data.running)) break;
					await new Promise(resolve => setTimeout(resolve, 750));
					data = await status();
				}
			} catch { data = null; }
			show(data);
			if (!accepted || !matches(data, desired))
				notice.textContent = 'Не удалось подтвердить переключение AX3CTL. Проверьте состояние и нажмите «Обновить».';
			busy = false;
			update();
		}
		toggle.addEventListener('change', power);

		const rows = services.map(([tag, name, allowed]) => {
			const current = E('small');
			const input = E('select', { class: 'cbi-input-select', 'aria-label': 'Маршрут: ' + name,
				style: 'width:100%;min-width:0' });
			const apply = E('button', { type: 'button', class: 'btn cbi-button cbi-button-apply',
				'aria-label': 'Применить: ' + name }, [text('Применить')]);
			const card = E('div', { class: 'cbi-section', style: 'min-width:0;margin:0;display:grid;gap:.6em;padding:1em' }, [
				E('strong', {}, [text(name)]), current, input, apply
			]);
			const row = { tag, name, allowed, current, input, apply, card };
			input.addEventListener('change', update);
			apply.addEventListener('click', () => request(row));
			return row;
		});

		function editable(row) {
			return ready && !busy && L.hasViewPermission() && row.allowed.length > 1;
		}

		function changed(row) {
			return row.input.value !== row.now && row.allowed.includes(row.input.value);
		}

		function update() {
			refresh.disabled = busy;
			toggle.disabled = busy || enabled == null || !L.hasViewPermission();
			for (const row of rows) {
				row.input.disabled = !editable(row);
				row.apply.disabled = row.input.disabled || !changed(row);
			}
		}

		function show(data, target, outbound) {
			ready = false;
			enabled = typeof data?.enabled === 'boolean' && typeof data.autostart === 'boolean' ? data.enabled : null;
			toggle.checked = enabled === true;
			toggle.indeterminate = enabled == null;
			state.textContent = enabled == null ? 'Нет данных' : matches(data, true) ? 'Работает · автозапуск включён' :
				matches(data, false) ? 'Отключён · автозапуск выключен' : 'Состояние не подтверждено · обновите данные';
			indicators.replaceChildren(...Object.keys(checks).filter(key => data?.warp_configured !== false || !['warp_nl', 'warp_ru', 'bypass'].includes(key)).map(key => {
				const state = typeof data?.[key] !== 'boolean' ? 'нет данных' : data[key] ? 'доступно' : 'недоступно';
				return E('div', {}, [text(checks[key] + ': '), E('strong', {}, [text(state)])]);
			}));
			if (matches(data, false)) {
				cards.replaceChildren();
				notice.textContent = 'AX3CTL отключён. Трафик идёт напрямую, правила сервисов не действуют.';
				return;
			}
			if (!valid(data)) {
				cards.replaceChildren();
				notice.textContent = target ? 'Не удалось подтвердить маршрут. Обновите состояние.' :
					'Не удалось получить состояние. Нажмите «Обновить».';
				return;
			}
			for (const row of rows) {
				const service = data.services.find(s => s.tag === row.tag);
				const draft = row.input.value;
				const keepDraft = target && row !== target && changed(row) && service.choices.includes(draft);
				row.allowed = service.choices;
				row.input.replaceChildren(...row.allowed.map(value => E('option', { value }, [text(routes[value])])));
				row.now = service.now;
				row.current.textContent = 'Сейчас: ' + routes[row.now];
				row.input.value = keepDraft ? draft : row.now;
			}
			cards.replaceChildren(...rows.map(row => row.card));
			if (target && target.now !== outbound) {
				notice.textContent = 'Не удалось подтвердить маршрут для ' + target.name + '. Обновите состояние.';
				return;
			}
			ready = matches(data, true);
			notice.textContent = !ready ? 'sing-box остановлен или перехват не подтверждён. Изменения недоступны.' :
				!L.hasViewPermission() ? 'Только просмотр.' :
				target ? target.name + ': маршрут подтверждён — ' + routes[outbound] : '';
		}

		async function request(target) {
			if (busy || (target && (!editable(target) || !changed(target)))) return;
			const outbound = target?.input.value;
			busy = true;
			update();
			notice.textContent = target ? 'Меняем маршрут и проверяем результат…' : 'Обновляем состояние…';
			let data = null;
			try {
				if (target && (await selectRoute(target.tag, outbound))?.ok !== true) throw new Error();
				data = await status();
			}
			catch { /* Never display RPC diagnostics or retain a stale snapshot. */ }
			show(data, target, outbound);
			busy = false;
			update();
		}

		refresh.addEventListener('click', () => request());
		show(initial);
		update();
		return E('div', {}, [
			E('h2', {}, [text('AX3CTL')]),
			E('div', { class: 'cbi-section', style: 'display:flex;align-items:center;gap:1em;flex-wrap:wrap;padding:1em' }, [
				E('label', { for: 'ax3ctl-enabled', style: 'display:flex;gap:.6em;align-items:center;cursor:pointer' }, [
					toggle, E('strong', {}, [text('Включить AX3CTL')])
				]), state
			]),
			E('div', { class: 'cbi-section' }, [
				E('h3', {}, [text('Состояние роутера')]),
				E('p', {}, [text('Показана локальная доступность на роутере. Страна выхода и доступ к сайтам не проверяются.')]),
				indicators
			]),
			E('h3', {}, [text('Маршруты сервисов')]),
			E('p', {}, [text('Применяйте маршрут отдельно для каждого сервиса. Обновление сбрасывает неприменённые изменения.')]),
			refresh, notice, cards
		]);
	}
});
