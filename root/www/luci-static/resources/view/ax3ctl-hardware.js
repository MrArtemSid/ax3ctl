'use strict';
'require view';
'require rpc';

const hardware = rpc.declare({ object: 'luci.ax3ctl', method: 'hardware', reject: true });
const text = value => document.createTextNode(String(value));
const unknown = 'Нет данных';
const state = value => value === true ? 'Включено' : value === false ? 'Выключено' : unknown;
const count = value => Number.isSafeInteger(value) && value >= 0 ? value : unknown;

function section(title, rows, note) {
	return E('div', { class: 'cbi-section' }, [
		E('h3', {}, [text(title)]),
		E('div', { class: 'table' }, rows.map(([name, value]) => E('div', { class: 'tr' }, [
			E('div', { class: 'td' }, [text(name)]),
			E('div', { class: 'td' }, [text(value)])
		]))),
		E('p', {}, [text(note)])
	]);
}

function panels(data) {
	if (!data || typeof data !== 'object' || Array.isArray(data))
		return [E('p', { role: 'alert' }, [text('Не удалось получить данные AX3CTL. Нажмите «Обновить», чтобы повторить запрос.')])];

	const ft = data.flowtable;
	const devices = ft?.devices;
	const names = Array.isArray(devices) && devices.every(name => typeof name === 'string')
		? devices.join(', ') || 'Нет устройств' : unknown;
	return [
		section('Настройки межсетевого экрана · UCI', [
			['Программное ускорение · SW', state(data.uci?.sw)],
			['Аппаратное ускорение · HW', state(data.uci?.hw)]
		], 'UCI показывает настройки, а не фактическую работу ускорителя. Для HW нужно включить и SW.'),
		section('Активная конфигурация · nftables', [
			['flowtable inet fw4 ft', ft?.present === true ? 'Есть' : ft?.present === false ? 'Отсутствует' : unknown],
			['flags offload', ft?.offload === true ? 'Да' : ft?.offload === false ? 'Нет' : unknown],
			['Устройства', names]
		], 'Флаг offload разрешает передачу потоков оборудованию, но не подтверждает, что оно их обрабатывает.'),
		section('Соединения · conntrack', [
			['Только SW · [OFFLOAD]', count(data.conntrack?.sw)],
			['HW · [HW_OFFLOAD]', count(data.conntrack?.hw)]
		], 'Это соединения всего маршрутизатора. Потоки с обоими флагами учтены только в HW. Трафик, перехваченный прокси sing-box, не проходит через обычное ускорение пересылки. Шифрование прокси выполняет процессор.'),
		section('Аппаратные блоки MediaTek', [
			['PPE0', count(data.ppe0)], ['PPE1', count(data.ppe1)], ['Wi-Fi · WED', state(data.wed)]
		], 'Для каждого PPE показано число непустых строк в bind. Это записи ускорителя, а не соединения: их количество может отличаться от HW в conntrack. WED — параметр драйвера mt7915e для Wi-Fi, а не счётчик потоков.')
	];
}

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load() {
		return hardware().catch(() => null);
	},

	render(data) {
		const body = E('div', { 'aria-live': 'polite' }, panels(data));
		const button = E('button', {
			class: 'cbi-button cbi-button-action', type: 'button',
			click: async () => {
				if (button.disabled) return;
				button.disabled = true;
				try {
					body.replaceChildren(...panels(await this.load()));
				} finally {
					button.disabled = false;
				}
			}
		}, [text('Обновить')]);
		return E('div', {}, [
			E('h2', {}, [text('AX3CTL · Ускорение')]),
			E('p', {}, [text('Снимок обновляется вручную. «Нет данных» означает, что показатель недоступен, а не равен нулю.')]),
			button, body
		]);
	}
});
