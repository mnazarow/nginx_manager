// Общее для разделов «Брандмауэр», «Fail2ban» и «IDS/IPS»: период, тепловая карта, карточка адреса, мелкие виджеты.
import { api } from '../api.js';
import { h, mount, icon, toast, modal, badge, table, fmtInt, fmtDate, fmtAgo, fmtTime, countryTag, segmented, empty, loading, confirmDlg } from '../ui.js';
import { can } from '../app.js';

export const PERIODS = [['1', 'Час'], ['6', '6 часов'], ['24', 'Сутки'], ['168', 'Неделя'], ['720', 'Месяц']];

/** Переключатель периода; значение запоминается для раздела. */
export function periodPicker(key, def, onChange) {
  const stored = localStorage.getItem('nm-period-' + key) || def;
  const el = segmented(PERIODS, stored, (v) => { localStorage.setItem('nm-period-' + key, v); onChange(Number(v)); });
  return { el, hours: Number(stored) };
}

export const periodQuery = (hours) => { const to = Math.floor(Date.now() / 1000); return { from: to - hours * 3600, to }; };

/** Подписи оси времени: для часов и суток — с датой (иначе на неделе видны только «11:00 … 17:00»). */
export function xFmt(step) {
  const p2 = (n) => String(n).padStart(2, '0');
  return (ts) => {
    const d = new Date(ts * 1000);
    const day = `${p2(d.getDate())}.${p2(d.getMonth() + 1)}`;
    return step >= 86400 ? day : step >= 3600 ? `${day} ${p2(d.getHours())}:00` : fmtTime(ts, false);
  };
}

export function stepLabel(step) {
  return step >= 86400 ? 'сутки' : step >= 3600 ? (step / 3600) + ' ч' : (step / 60) + ' мин';
}

// последовательная шкала (как в «Аналитике»): один тон, 7 ступеней; в тёмной теме — наоборот
const RAMP = ['#cde2fb', '#9ec5f4', '#6da7ec', '#3987e5', '#256abf', '#184f95', '#0d366b'];
const DAYS = ['Пн', 'Вт', 'Ср', 'Чт', 'Пт', 'Сб', 'Вс'];
const DAYS_FULL = ['понедельник', 'вторник', 'среда', 'четверг', 'пятница', 'суббота', 'воскресенье'];

/** Тепловая карта «день недели × час» из строк {dow (0 — воскресенье, как strftime %w), hour, n}. */
export function dowHeatmap(rows, label, fmt = fmtInt) {
  if (!rows || !rows.length) return empty('Нет данных', 'За период событий не было', null, 'chart');
  const cells = Array.from({ length: 7 }, () => Array(24).fill(0));
  for (const r of rows) cells[(r.dow + 6) % 7][r.hour] += r.n;
  const vals = cells.flat().filter(v => v > 0).sort((a, b) => a - b);
  const max = vals.length ? vals[Math.min(vals.length - 1, Math.floor(vals.length * 0.97))] : 1;
  const colors = document.documentElement.dataset.theme === 'dark' ? [...RAMP].reverse() : RAMP;
  const bin = (v) => Math.max(0, Math.min(colors.length - 1, Math.floor(v / (max || 1) * (colors.length - 1))));
  const hour = (x) => String(x).padStart(2, '0') + ':00';
  let peak = null;
  cells.forEach((row, d) => row.forEach((v, hr) => { if (!peak || v > peak.v) peak = { d, hr, v }; }));
  return h('div', {},
    h('div', { class: 'heatmap', role: 'group', 'aria-label': `Тепловая карта: ${label}` },
      h('span', {}), Array.from({ length: 24 }, (_, i) => h('span', { class: 'hm-h' }, i % 3 === 0 ? String(i) : '')),
      cells.map((row, d) => [h('span', { class: 'hm-d' }, DAYS[d]), row.map((v, hr) => {
        const tip = `${DAYS_FULL[d]}, ${hour(hr)}–${hour((hr + 1) % 24)}: ${v ? fmt(v) : 'нет'}`;
        return h('span', { class: 'hm-c' + (v ? '' : ' none'), style: v ? { background: colors[bin(v)] } : null, title: tip, tabindex: 0, role: 'img', 'aria-label': tip });
      })])),
    h('div', { class: 'hm-legend small muted' },
      h('span', {}, 'Меньше'), colors.map(c => h('span', { class: 'hm-l' }, h('i', { style: { background: c } }))), h('span', {}, 'больше'),
      peak && peak.v ? h('span', {}, `Пик: ${DAYS_FULL[peak.d]}, ${hour(peak.hr)} — ${fmt(peak.v)}`) : null));
}

/** Состояние службы: точка + текст. */
export function svcState(on, text) {
  return h('span', { class: 'row', style: { gap: '6px', alignItems: 'center' } }, h('span', { class: 'dot ' + (on === true ? 'good' : on === false ? 'bad' : 'warn') }), text);
}

/** Ссылка на адрес: открывает карточку адреса по всем разделам сетевой защиты. */
export function ipLink(ip, label) {
  if (!ip) return '—';
  return h('a', { href: '#', class: 'mono', onclick: (e) => { e.preventDefault(); openNetIp(ip); } }, label || ip);
}

const SEV = { 1: ['высокая', 'bad'], 2: ['средняя', 'warn'], 3: ['низкая', ''] };
export const sevBadge = (s) => badge((SEV[s] || SEV[3])[0], (SEV[s] || SEV[3])[1]);
export const TAG_TITLES = {
  policy: 'Политика по умолчанию', ban: 'Блокировки IP', honey: 'Порт-ловушка', honeyhit: 'Пойман ловушкой', feeds: 'Списки угроз',
  geo: 'Запрет стран', invalid: 'Некорректные пакеты', flags: 'Неверные TCP-флаги', rpf: 'Подмена адреса', syn: 'SYN-флуд',
  conn: 'Лимит соединений', ips: 'IPS', docker: 'Порт Docker',
};
export const tagTitle = (t) => TAG_TITLES[t] || (t && t.startsWith('r_') ? 'Правило ' + t.slice(2) : t);

/** Карточка адреса: брандмауэр, fail2ban, IDS/IPS, блокировки панели. */
export async function openNetIp(ip) {
  const body = h('div', {}, loading());
  const m = modal({ title: `Адрес ${ip}`, size: 'lg', body, footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Закрыть')] });
  let d;
  try { d = await api(`/netsec/ip/${encodeURIComponent(ip)}`, { query: { days: 30 }, silent: true }); } catch (e) { mount(body, h('div', { class: 'alert bad' }, e.data?.detail || e.message)); return; }
  const fwTotal = d.firewall.reduce((a, r) => a + r.n, 0);
  const idsTotal = d.ids.reduce((a, r) => a + r.n, 0);
  const actions = h('div', { class: 'row mb' },
    can('operator') && !d.ban && !d.trusted ? h('button', { class: 'btn sm danger', onclick: async () => {
      await api('/bans', { method: 'POST', body: { nets: [d.ip], minutes: 1440, reason: 'Из карточки адреса (сетевая защита)' } });
      toast(`${d.ip} заблокирован на сутки`, 'good'); m.close();
    } }, icon('ban'), 'Заблокировать на сутки') : null,
    can('operator') && d.f2b_now.length ? h('button', { class: 'btn sm', onclick: async () => {
      if (!await confirmDlg(`Снять бан fail2ban с ${d.ip} во всех jail?`)) return;
      await api('/fail2ban/unban', { method: 'POST', body: { ip: d.ip } }); toast('Бан fail2ban снят', 'good'); m.close();
    } }, icon('check'), 'Снять бан fail2ban') : null,
    h('a', { class: 'btn sm', href: `#/ids?tab=alerts&ip=${encodeURIComponent(d.ip)}`, onclick: () => m.close() }, icon('list'), 'Срабатывания IDS'),
    h('a', { class: 'btn sm', href: `#/firewall?tab=log&src=${encodeURIComponent(d.ip)}`, onclick: () => m.close() }, icon('list'), 'Журнал брандмауэра'));
  const th = d.threat || { score: 0, level: 'none', parts: [] };
  const thKind = th.level === 'high' ? 'bad' : th.level === 'medium' ? 'warn' : th.level === 'trusted' ? 'good' : '';
  const threatBox = h('div', { class: 'row mb', style: { gap: '16px', alignItems: 'flex-start', flexWrap: 'wrap' } },
    h('div', { style: { minWidth: '140px' } },
      h('div', { class: 'small muted' }, 'Оценка угрозы'),
      h('div', { style: { fontSize: '28px', fontWeight: 600 } }, String(th.score), h('span', { class: 'small muted', style: { fontWeight: 400 } }, ' из 100')),
      badge({ high: 'высокая', medium: 'средняя', low: 'низкая', none: 'нет признаков', trusted: 'доверенный' }[th.level] || th.level, thKind)),
    th.parts.length ? h('ul', { class: 'small', style: { margin: 0, paddingLeft: '18px', flex: '1 1 260px' } },
      th.parts.map(x => h('li', {}, x.points ? h('b', {}, `+${x.points} `) : null, x.text))) : h('div', { class: 'small muted', style: { flex: '1 1 260px' } }, 'Ни один уровень защиты не замечал этот адрес за период'));
  const LAYER_KIND = { firewall: '', fail2ban: 'warn', ids: 'bad', web: 'info', ban: 'bad' };
  const tlBox = h('div', {});
  let layer = '';
  const drawTl = () => {
    const rows = (d.timeline || []).filter(x => !layer || x.layer === layer);
    mount(tlBox, rows.length ? h('ol', { class: 'ev-timeline', 'aria-label': 'Хронология событий адреса' }, rows.slice(0, 200).map(x => h('li', { class: 'ev-item' },
      h('div', { class: 'ev-when small muted', title: fmtDate(x.ts) }, x.hour ? `${fmtDate(x.ts)} (за час)` : fmtDate(x.ts)),
      h('div', {}, badge(d.layer_titles?.[x.layer] || x.layer, LAYER_KIND[x.layer] || ''), ' ', x.severity === 1 ? sevBadge(1) : null, ' ',
        x.sid ? h('a', { href: `#/ids?tab=rules&sid=${x.sid}`, onclick: () => m.close() }, x.title) : h('span', {}, x.title),
        x.detail ? h('div', { class: 'small muted' }, x.detail) : null))))
      : h('p', { class: 'muted small' }, 'Событий нет'));
  };
  drawTl();
  const layerOpts = [['', 'Все']].concat(Object.keys(d.layers || {}).map(k => [k, `${d.layer_titles?.[k] || k} (${fmtInt(d.layers[k])})`]));
  mount(body,
    threatBox,
    h('dl', { class: 'facts mb' },
      h('dt', {}, 'Страна'), h('dd', {}, d.country ? countryTag(d.country) : '—'),
      d.first ? [h('dt', {}, 'Впервые / последний раз'), h('dd', {}, `${fmtDate(d.first)} — ${fmtAgo(d.last)}`)] : null,
      h('dt', {}, 'Доверенный'), h('dd', {}, d.trusted ? h('b', { class: 'good-text' }, `да (${d.trusted})`) : 'нет'),
      h('dt', {}, 'Блокировка панели'), h('dd', {}, d.ban ? h('span', { class: 'bad-text' }, `${d.ban.net}: ${d.ban.reason || '—'}${d.ban.expires_at ? ', до ' + fmtDate(d.ban.expires_at) : ', бессрочно'}`) : 'нет'),
      h('dt', {}, 'Fail2ban сейчас'), h('dd', {}, d.f2b_now.length ? h('span', { class: 'bad-text' }, d.f2b_now.map(b => `${b.jail}${b.until ? ' до ' + fmtDate(b.until) : ''}`).join(', ')) : 'не забанен'),
      h('dt', {}, `За ${d.days} дней`), h('dd', {}, `брандмауэр отбросил ${fmtInt(fwTotal)} пакетов, fail2ban банил ${fmtInt(d.fail2ban.length)} раз, IDS/IPS сработала ${fmtInt(idsTotal)} раз`)),
    actions,
    h('div', { class: 'row', style: { justifyContent: 'space-between', alignItems: 'center' } }, h('h3', {}, 'Хронология'),
      layerOpts.length > 2 ? segmented(layerOpts, '', (v) => { layer = v; drawTl(); }) : null),
    tlBox,
    h('h3', { class: 'mt' }, 'IDS/IPS'),
    d.ids.length ? table([
      { title: 'Правило', render: (r) => h('a', { href: `#/ids?tab=rules&sid=${r.sid}`, onclick: () => m.close() }, r.msg || `sid ${r.sid}`) },
      { title: 'Важность', render: (r) => sevBadge(r.severity) }, { title: 'Раз', num: true, render: (r) => fmtInt(r.n) },
      { title: 'Заблок.', num: true, render: (r) => fmtInt(r.blocked) }, { title: 'Последнее', render: (r) => fmtAgo(r.last) },
    ], d.ids.slice(0, 12)) : h('p', { class: 'muted small' }, 'Срабатываний не было'),
    h('h3', { class: 'mt' }, 'Брандмауэр'),
    d.firewall.length ? table([
      { title: 'Причина', render: (r) => tagTitle(r.tag) }, { title: 'Порт', render: (r) => r.dport ? `${r.dport}/${(r.proto || '').toLowerCase()}` : '—' },
      { title: 'Пакетов', num: true, render: (r) => fmtInt(r.n) }, { title: 'Последний', render: (r) => fmtAgo(r.last) },
    ], d.firewall.slice(0, 20)) : h('p', { class: 'muted small' }, 'Пакеты не отбрасывались (или журнал отброшенных выключен)'),
    h('h3', { class: 'mt' }, 'Fail2ban'),
    d.fail2ban.length ? table([
      { title: 'Jail', render: (r) => r.jail }, { title: 'Когда', render: (r) => fmtDate(r.ts) },
      { title: 'Срок', render: (r) => r.bantime < 0 ? 'навсегда' : fmtDurShort(r.bantime) }, { title: 'Раз подряд', num: true, render: (r) => fmtInt(r.bancount) },
    ], d.fail2ban.slice(0, 20)) : h('p', { class: 'muted small' }, 'Банов не было'));
}

export function fmtDurShort(s) {
  if (s == null) return '—';
  if (s < 0) return 'навсегда';
  if (s < 3600) return Math.round(s / 60) + ' мин';
  if (s < 86400) return +(s / 3600).toFixed(1) + ' ч';
  return +(s / 86400).toFixed(1) + ' сут';
}

/** Таблица со строкой фильтра по тексту. */
export function filterable(rows, columns, keys, opts = {}) {
  const input = h('input', { type: 'search', placeholder: opts.placeholder || 'Фильтр', 'aria-label': opts.placeholder || 'Фильтр', style: { maxWidth: '260px' } });
  const box = h('div', {});
  const draw = () => {
    const q = input.value.trim().toLowerCase();
    const list = q ? rows.filter(r => keys.some(k => String(r[k] ?? '').toLowerCase().includes(q))) : rows;
    mount(box, table(columns, list, { empty: opts.empty || 'Ничего не найдено' }));
  };
  input.addEventListener('input', draw);
  draw();
  return h('div', {}, h('div', { class: 'toolbar', style: opts.pad === false ? null : { padding: '0 16px' } }, input, opts.extra || null), box);
}
