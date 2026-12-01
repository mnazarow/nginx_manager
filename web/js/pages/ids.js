// IDS/IPS (Suricata): состояние и управление, срабатывания, аналитика (сигнатуры, категории, атакующие, страны, MITRE,
// тепловая карта), каталог правил с поиском и выбором «выключить / записывать / блокировать», категории, источники
// правил с автоматическим обновлением, свои правила и подавления, производительность движка, настройки.
import { api } from '../api.js';
import { h, mount, icon, toast, tabs, modal, loading, card, kpi, badge, table, hbars, fmtInt, fmtDate, fmtAgo, fmtBytes, countryTag,
  confirmDlg, empty, codeBlock, debounce, segmented } from '../ui.js';
import { model, renderFields, errorsToMap } from '../forms.js';
import { timeChart, setData, chartCard, destroyAll, seriesColor, css, barChart } from '../charts.js';
import { can } from '../app.js';
import { periodPicker, periodQuery, stepLabel, xFmt, dowHeatmap, svcState, ipLink, sevBadge, fmtDurShort } from './netsec-common.js';

// списки без названия семейства помечают просто «вредонос» / «в списке»
const badVerdict = (v) => ['вредонос', 'в списке', ''].includes(v) ? 'из списка вредоносов' : `вредонос: ${v}`;

const TABS = [['overview', 'Обзор'], ['alerts', 'Срабатывания'], ['analytics', 'Аналитика'], ['traffic', 'Трафик'], ['noise', 'Шум'], ['rules', 'Правила'],
  ['categories', 'Категории и профили'], ['sources', 'Источники и обновление'], ['custom', 'Свои правила и подавления'], ['perf', 'Производительность'], ['settings', 'Настройки']];
const STATE_LABEL = { on: 'включено', off: 'выключено', drop: 'блокировать', alert: 'записывать' };
const SEV_COLORS = () => ({ 1: css('--critical'), 2: css('--warning'), 3: css('--s1') });
const go = (tab, extra = '') => { location.hash = `#/ids?tab=${tab}${extra}`; };

export async function render(root, c) {
  const tab = (c.params && c.params.tab) || 'overview';
  const charts = [];
  const d = await api('/ids');
  const st = d.status;
  const ctx = { d, st, cfg: structuredClone(d.settings), charts, c };
  const view = h('div', {});
  mount(root,
    h('div', { class: 'page-head' },
      h('div', {}, h('h1', {}, 'IDS/IPS'),
        h('p', {}, 'Система обнаружения и предотвращения вторжений на Suricata: проверяет трафик сервера по десяткам тысяч сигнатур атак (эксплойты, сканеры, вредоносы, ботнеты, утечки), записывает срабатывания, в режиме IPS — блокирует. Правила скачиваются и обновляются автоматически.')),
      h('div', { class: 'row' }, h('a', { class: 'btn ghost', href: '#/docs?p=22-ids.md' }, icon('book'), 'Как это работает'), controls(st))),
    stateBanner(st),
    tabs(TABS.map(([id, label]) => ({ id, label })), tab, (t) => go(t)), view);
  const R = { overview, alerts, analytics, traffic, noise, rules, categories, sources, custom, perf, settings }[tab] || overview;
  await R(view, ctx);
  return () => destroyAll(charts);
}

function controls(st) {
  if (!st.installed || !can('operator')) return null;
  const act = (action) => async () => {
    if (action === 'stop' && !await confirmDlg('Остановить Suricata? Трафик перестанет проверяться' + (st.mode === 'ips' ? ' (в режиме IPS при остановке трафик идёт без проверки, если включён обход).' : '.'), { danger: true, ok: 'Остановить' })) return;
    try {
      const r = await api('/ids/control', { method: 'POST', body: { action } });
      toast(r.ok ? { start: 'Suricata запущена', stop: 'Suricata остановлена', restart: 'Suricata перезапущена', reload: 'Правила перечитаны' }[action] : 'Не удалось: ' + r.output.slice(-300), r.ok ? 'good' : 'bad', '', 8000);
    } catch { /* ошибку показал api() */ }
    go(new URLSearchParams(location.hash.split('?')[1]).get('tab') || 'overview');
  };
  return st.running ? [h('button', { class: 'btn', onclick: act('reload') }, icon('refresh'), 'Перечитать правила'), h('button', { class: 'btn', onclick: act('restart') }, icon('power'), 'Перезапустить'),
    can('admin') ? h('button', { class: 'btn ghost', onclick: act('stop') }, icon('pause'), 'Остановить') : null]
    : h('button', { class: 'btn primary', onclick: act('start') }, icon('play'), 'Запустить');
}

function stateBanner(st) {
  if (st.instances > 1) {
    return h('div', { class: 'alert warn mb' }, h('b', {}, `Запущено экземпляров Suricata: ${st.instances}. `), 'Каждое событие записывается несколько раз. Нажмите «Перезапустить» — панель остановит все и запустит один.');
  }
  if (!st.installed) {
    return h('div', { class: 'alert warn mb' }, h('b', {}, 'Suricata не установлена. '), 'Установите её — панель настроит сеть, скачает правила и запустит проверку. ',
      can('admin') ? h('button', { class: 'btn sm primary', onclick: async (e) => {
        e.target.disabled = true;
        toast('Установка Suricata… (до нескольких минут)', 'info');
        const r = await api('/ids/install', { method: 'POST' });
        toast(r.ok ? 'Suricata установлена — включите IDS во вкладке «Настройки»' : 'Не установлена: ' + r.output.slice(-300), r.ok ? 'good' : 'bad', '', 12000);
        go('settings');
      } }, icon('download'), 'Установить Suricata') : null);
  }
  if (st.enabled && !st.running) return h('div', { class: 'alert bad mb' }, h('b', {}, 'IDS/IPS включена, но Suricata не работает — трафик не проверяется. '), 'Нажмите «Запустить» или посмотрите ошибки в «Диагностике».');
  if (!st.enabled) return h('div', { class: 'alert info mb' }, 'IDS/IPS выключена. Включите во вкладке «Настройки»: режим IDS (только запись) безопасен — трафик не задерживается.');
  if (st.update && st.update.ts && !st.update.test_ok) return h('div', { class: 'alert warn mb' }, 'Последнее обновление правил Suricata не приняла — работают прежние правила. Подробности во вкладке «Источники и обновление».');
  return null;
}

// ---------------------------------------------------------------- обзор
async function overview(view, ctx) {
  const { st, charts } = ctx;
  mount(view, loading());
  const per = periodPicker('ids', '24', () => overview(view, ctx));
  const s = await api('/ids/stats', { query: periodQuery(per.hours) });
  destroyAll(charts);
  const t = s.tops.totals || {};
  const rs = st.ruleset || {};
  const p = st.perf || {};
  const cc = chartCard('Срабатывания', { sub: `за ${stepLabel(s.series.step)}, по важности` });
  const sc = SEV_COLORS();
  mount(view,
    h('div', { class: 'row mb', style: { justifyContent: 'space-between', flexWrap: 'wrap' } }, per.el,
      h('span', { class: 'small muted' }, st.installed ? `Suricata ${st.version} · ${st.mode.toUpperCase()} · ${st.interface}${st.uptime ? ' · работает ' + fmtDurShort(st.uptime) : ''}` : '')),
    h('div', { class: 'grid kpi5' },
      kpi('Состояние', st.running ? (st.mode === 'ips' ? 'IPS: блокирует' : 'IDS: записывает') : st.enabled ? 'не работает' : 'выключена', { cls: st.running ? 'good' : st.enabled ? 'bad' : 'warn', foot: st.running ? `интерфейс ${st.interface}` : '' }),
      kpi('Срабатываний', fmtInt(t.n || 0), { foot: `сигнатур: ${fmtInt(t.sigs || 0)}`, cls: t.n ? 'warn' : '' }),
      kpi('Высокой важности', fmtInt(t.high || 0), { cls: t.high ? 'bad' : '', foot: `заблокировано: ${fmtInt(t.blocked || 0)}` }),
      kpi('Атакующих', fmtInt(s.tops.attackers_n || 0), { foot: `стран: ${fmtInt(s.tops.countries.length)}` }),
      kpi('Правил', `${fmtInt(rs.enabled || 0)}`, { foot: `из ${fmtInt(rs.total || 0)}; ${st.update && st.update.ts ? 'обновлены ' + fmtAgo(st.update.ts) : 'ещё не загружены'}` })),
    cc.el,
    h('div', { class: 'grid g2 mt' },
      card('Сигнатуры', s.tops.signatures.length ? table([
        { title: 'Правило', render: (r) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); openRule(r.sid); } }, r.msg) },
        { title: 'Важность', render: (r) => sevBadge(r.severity) }, { title: 'Раз', num: true, render: (r) => fmtInt(r.n) },
      ], s.tops.signatures.slice(0, 10)) : empty('Срабатываний не было', st.running ? 'За период атаки не обнаружены' : 'Suricata не работает', null, 'radar'), { flush: !!s.tops.signatures.length, actions: h('a', { class: 'btn sm', href: '#/ids?tab=analytics' }, icon('chart'), 'Аналитика') }),
      card('Атакующие', s.tops.attackers.length ? table([
        { title: 'Адрес', render: (r) => ipLink(r.key) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
        { title: 'Важность', render: (r) => sevBadge(r.severity) }, { title: 'Раз', num: true, render: (r) => fmtInt(r.n) },
      ], s.tops.attackers.slice(0, 10)) : h('p', { class: 'muted small' }, 'Нет'), { flush: !!s.tops.attackers.length, actions: h('a', { class: 'btn sm', href: '#/ids?tab=alerts' }, 'Все срабатывания') })),
    h('div', { class: 'grid g3 mt' },
      card('Категории', hbars(s.tops.categories.slice(0, 8).map(r => ({ label: r.key || '—', value: r.n })))),
      card('Тактики MITRE ATT&CK', hbars(s.tops.mitre.slice(0, 8).map(r => ({ label: (r.key || '').replace(/_/g, ' '), value: r.n })))),
      card('Движок', h('dl', { class: 'facts' },
        h('dt', {}, 'Пакетов'), h('dd', {}, fmtInt(p.pkts || 0)), h('dt', {}, 'Потеряно ядром'), h('dd', { class: (p.drop_pct || 0) > 1 ? 'bad-text' : '' }, `${fmtInt(p.kdrops || 0)} (${p.drop_pct || 0}%)`),
        h('dt', {}, 'Потоков'), h('dd', {}, fmtInt(p.flows || 0)), h('dt', {}, 'Память потоков'), h('dd', {}, fmtBytes(p.memuse || 0)),
        st.mode === 'ips' ? [h('dt', {}, 'Заблокировано пакетов'), h('dd', {}, fmtInt(p.ips_blocked || 0))] : null), { sub: 'счётчики Suricata с запуска' })));
  const ch = timeChart(cc.canvas, [{ key: '1', label: 'высокая', color: sc[1], fill: true, first: true }, { key: '2', label: 'средняя', color: sc[2], fill: true }, { key: '3', label: 'низкая', color: sc[3], fill: true }],
    { type: 'bar', stacked: true, yFmt: fmtInt, int: true, legendEl: cc.legendEl, seconds: false, xFmt: xFmt(s.series.step) });
  setData(ch, s.series.ts, ['1', '2', '3'].map(k => s.series.severity[k]));
  charts.push(ch);
}

// ---------------------------------------------------------------- срабатывания
async function alerts(view, ctx) {
  const p = ctx.c.params || {};
  const q = h('input', { type: 'search', placeholder: 'Текст, сайт, URL', value: p.q || '', 'aria-label': 'Поиск' });
  const ip = h('input', { type: 'search', placeholder: 'Адрес', value: p.ip || '', 'aria-label': 'Адрес', style: { width: '150px' } });
  const sid = h('input', { type: 'search', placeholder: 'sid', value: p.sid || '', 'aria-label': 'Номер правила', style: { width: '100px' } });
  const sev = h('select', { 'aria-label': 'Важность' }, [['', 'Любая важность'], ['1', 'Высокая'], ['2', 'Средняя'], ['3', 'Низкая']].map(([v, l]) => h('option', { value: v }, l)));
  const act = h('select', { 'aria-label': 'Действие' }, [['', 'Все'], ['blocked', 'Заблокировано'], ['allowed', 'Записано']].map(([v, l]) => h('option', { value: v }, l)));
  const per = periodPicker('ids-alerts', '24', () => load(0));
  const box = h('div', {}, loading());
  let offset = 0;
  const load = async (off = offset) => {
    offset = off;
    const r = await api('/ids/alerts', { query: { ...periodQuery(Number(localStorage.getItem('nm-period-ids-alerts') || 24)), q: q.value.trim(), ip: ip.value.trim(), sid: Number(sid.value) || 0, severity: Number(sev.value) || 0, action: act.value, limit: 200, offset } });
    mount(box, h('div', {},
      table([
        { title: 'Время', render: (a) => h('span', { class: 'small', style: { whiteSpace: 'nowrap' } }, fmtDate(a.ts, { sec: true })) },
        { title: 'Важность', render: (a) => sevBadge(a.severity) },
        { title: 'Сигнатура', render: (a) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); openAlert(a); } }, a.msg) },
        { title: 'Откуда', render: (a) => h('span', {}, ipLink(a.src_ip), a.src_port ? h('span', { class: 'muted small' }, ':' + a.src_port) : null, ' ', countryTag(a.country)) },
        { title: 'Куда', render: (a) => h('span', { class: 'small' }, `${a.dst_ip}:${a.dst_port}`) },
        { title: 'Протокол', render: (a) => h('span', { class: 'small' }, (a.app_proto || a.proto || '').toUpperCase()) },
        { title: 'Цель', render: (a) => h('span', { class: 'small ellipsis', style: { maxWidth: '260px', display: 'inline-block' }, title: a.host + a.url }, a.host ? a.host + (a.url || '') : '—') },
        { title: 'Итог', render: (a) => a.action === 'blocked' ? badge('заблокировано', 'bad') : badge('записано', '') },
      ], r.items, { empty: 'Срабатываний нет', onRow: (a) => openAlert(a) }),
      h('div', { class: 'row mt', style: { justifyContent: 'space-between' } }, h('span', { class: 'muted small' }, `Показано ${offset + 1}–${offset + r.items.length} из ${fmtInt(r.total)}`),
        h('span', { class: 'row' }, h('button', { class: 'btn sm', disabled: offset === 0, onclick: () => load(Math.max(0, offset - 200)) }, '← Назад'),
          h('button', { class: 'btn sm', disabled: offset + r.items.length >= r.total, onclick: () => load(offset + 200) }, 'Дальше →')))));
  };
  [q, ip, sid].forEach(i => i.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(0); }));
  [sev, act].forEach(s => s.addEventListener('change', () => load(0)));
  mount(view, h('div', { class: 'toolbar' }, per.el, q, ip, sid, sev, act, h('button', { class: 'btn sm', onclick: () => load(0) }, icon('search'), 'Показать')), card('Срабатывания', box, { flush: true }));
  load(0);
}

function openAlert(a) {
  const x = a.extra || {};
  const m = modal({ title: a.msg, size: 'lg', body: h('div', {},
    h('dl', { class: 'facts' },
      h('dt', {}, 'Время'), h('dd', {}, fmtDate(a.ts, { sec: true })), h('dt', {}, 'Важность'), h('dd', {}, sevBadge(a.severity)),
      h('dt', {}, 'Итог'), h('dd', {}, a.action === 'blocked' ? badge('пакет заблокирован (IPS)', 'bad') : badge('записано (пропущено)', '')),
      h('dt', {}, 'Правило'), h('dd', {}, `sid ${a.sid}, ревизия ${a.rev}`, a.category ? ` · ${a.category}` : ''),
      h('dt', {}, 'Откуда'), h('dd', {}, ipLink(a.src_ip), `:${a.src_port} `, countryTag(a.country)),
      h('dt', {}, 'Куда'), h('dd', {}, `${a.dst_ip}:${a.dst_port} (${(a.app_proto || a.proto || '').toUpperCase()})`),
      a.host ? [h('dt', {}, 'Сайт'), h('dd', {}, a.host)] : null, a.url ? [h('dt', {}, 'URL'), h('dd', { class: 'mono small', style: { wordBreak: 'break-all' } }, a.url)] : null,
      x.method ? [h('dt', {}, 'Метод'), h('dd', {}, x.method + (x.status ? ` → ${x.status}` : ''))] : null,
      x.ua ? [h('dt', {}, 'User-Agent'), h('dd', { class: 'small' }, x.ua)] : null,
      x.mitre ? [h('dt', {}, 'MITRE ATT&CK'), h('dd', {}, x.mitre.replace(/_/g, ' '))] : null,
      x.cve ? [h('dt', {}, 'CVE'), h('dd', {}, x.cve.replace(/_/g, '-'))] : null,
      x.community_id ? [h('dt', {}, 'Community ID'), h('dd', { class: 'mono small' }, x.community_id)] : null)),
  footer: [
    can('operator') ? h('button', { class: 'btn', onclick: async () => { m.close(); suppressDialog(a.sid, a.src_ip); } }, icon('eye'), 'Не показывать для адреса') : null,
    can('operator') ? h('button', { class: 'btn', onclick: async () => { await setRule(a.sid, 'off'); m.close(); } }, icon('power'), 'Выключить правило') : null,
    can('operator') ? h('button', { class: 'btn danger', onclick: async () => {
      await api('/bans', { method: 'POST', body: { nets: [a.src_ip], minutes: 1440, reason: `IDS/IPS: ${a.msg.slice(0, 150)}` } }); toast(`${a.src_ip} заблокирован на сутки`, 'good'); m.close();
    } }, icon('ban'), 'Заблокировать адрес') : null,
    h('button', { class: 'btn', onclick: () => { m.close(); openRule(a.sid); } }, 'Правило'), h('button', { class: 'btn primary', onclick: () => m.close() }, 'Закрыть')] });
}

async function setRule(sid, state) {
  try {
    await api(`/ids/rules/${sid}`, { method: 'POST', body: { state } });
    toast(`Правило ${sid}: ${STATE_LABEL[state] || 'как в источнике'} — правила пересобираются`, 'good');
  } catch { /* ошибку показал api() */ }
}

function suppressDialog(sid, ip = '') {
  const obj = { sid, track: ip ? 'by_src' : 'none', ip, comment: '' };
  const fields = model('ids_suppress');
  const box = h('div', {});
  let errors = {};
  const draw = () => { mount(box); renderFields(box, fields, obj, { root: obj, advanced: true, errors, rerender: draw }); };
  draw();
  const m = modal({ title: 'Подавить срабатывания', body: h('div', {}, h('p', { class: 'small muted' }, 'Правило продолжает работать, но срабатывания с выбранного адреса (или все) не записываются и не блокируются. Для ложных срабатываний на своих сканерах, мониторинге, партнёрах.'), box),
    footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Отмена'), h('button', { class: 'btn primary', onclick: async () => {
      try { await api('/ids/suppress', { method: 'POST', body: obj }); m.close(); toast('Подавление добавлено', 'good'); } catch (e) { errors = errorsToMap(e); draw(); }
    } }, icon('check'), 'Добавить')] });
}

async function openRule(sid) {
  const body = h('div', {}, loading());
  const m = modal({ title: `Правило ${sid}`, size: 'lg', body, footer: [h('button', { class: 'btn primary', onclick: () => m.close() }, 'Закрыть')] });
  let r;
  try { r = await api(`/ids/rules/${sid}`); } catch (e) { mount(body, h('div', { class: 'alert warn' }, 'Правила нет в загруженных наборах (удалено из источника или источник выключен)')); return; }
  const state = r.final_action === 'drop' ? 'drop' : r.enabled ? 'on' : 'off';
  const btns = can('operator') ? segmented([['off', 'Выключено'], ['on', 'Записывать'], ['drop', 'Блокировать (IPS)']], state, async (v) => { await setRule(sid, v); }) : null;
  const canvas = h('canvas');
  mount(body,
    h('h3', {}, r.msg),
    h('div', { class: 'row mb', style: { gap: '6px', flexWrap: 'wrap' } }, sevBadge(r.severity), badge(r.category, ''), badge(r.source_name, 'info'), r.broken ? badge('не разбирается Suricata — выключено', 'bad') : null,
      r.enabled !== r.default_enabled ? badge('изменено вами', 'warn') : null),
    btns ? h('div', { class: 'row mb' }, btns, h('button', { class: 'btn sm', onclick: async () => { await setRule(sid, 'default'); m.close(); } }, 'Как в источнике'),
      h('button', { class: 'btn sm', onclick: () => { m.close(); suppressDialog(sid); } }, icon('eye'), 'Подавить…')) : null,
    h('dl', { class: 'facts' }, h('dt', {}, 'Класс'), h('dd', {}, r.classtype || '—'), h('dt', {}, 'Протокол'), h('dd', {}, r.proto),
      r.cve ? [h('dt', {}, 'CVE'), h('dd', {}, r.cve)] : null, r.mitre ? [h('dt', {}, 'MITRE ATT&CK'), h('dd', {}, r.mitre.replace(/_/g, ' '))] : null,
      h('dt', {}, 'Создано / обновлено'), h('dd', {}, `${r.created || '—'} / ${r.updated || '—'}`), h('dt', {}, 'Файл'), h('dd', {}, r.file),
      r.suppressed.length ? [h('dt', {}, 'Подавлено'), h('dd', {}, r.suppressed.map(s => s.track === 'none' ? 'полностью' : `${s.ip} (${s.track})`).join(', '))] : null),
    h('div', { class: 'rule-raw' }, r.raw),
    r.hits.total ? h('div', { class: 'mt' }, h('b', { class: 'small' }, `Срабатывания за неделю по часам: ${fmtInt(r.hits.total)}`), h('div', { class: 'chart-box short' }, canvas)) : h('p', { class: 'small muted mt' }, 'За неделю не срабатывало'));
  if (r.hits.total) { const ch = timeChart(canvas, [{ key: 'n', label: 'срабатываний', color: seriesColor(1) }], { type: 'bar', yFmt: fmtInt, int: true, seconds: false, xFmt: xFmt(3600) }); setData(ch, r.hits.ts, [r.hits.n]); }
}

// ---------------------------------------------------------------- аналитика
async function analytics(view, ctx) {
  const { charts } = ctx;
  mount(view, loading());
  const per = periodPicker('ids-an', '168', () => analytics(view, ctx));
  const s = await api('/ids/stats', { query: periodQuery(per.hours) });
  destroyAll(charts);
  const t = s.tops;
  const tot = t.totals || {};
  const c1 = chartCard('Записано и заблокировано', { sub: `за ${stepLabel(s.series.step)}` });
  const c2 = chartCard('Порты-цели', { legend: false });
  const blockedPct = tot.n ? Math.round((tot.blocked || 0) / tot.n * 100) : 0;
  mount(view, h('div', { class: 'row mb' }, per.el),
    h('div', { class: 'grid kpi5' },
      kpi('Срабатываний', fmtInt(tot.n || 0)), kpi('Заблокировано', `${blockedPct}%`, { foot: fmtInt(tot.blocked || 0) + ' срабатываний' }),
      kpi('Сигнатур', fmtInt(tot.sigs || 0), { foot: `новых за период: ${fmtInt(t.new_signatures.length)}` }),
      kpi('Атакующих', fmtInt(t.attackers_n || 0)), kpi('Главная категория', t.categories[0] && tot.n ? Math.round(t.categories[0].n / tot.n * 100) + '%' : '—', { foot: t.categories[0] ? t.categories[0].key : '' })),
    h('div', { class: 'grid g2' }, c1.el, c2.el),
    h('div', { class: 'grid g3 mt' },
      card('Сигнатуры', hbars(t.signatures.slice(0, 12).map(r => ({ label: r.msg, value: r.n, title: `sid ${r.sid}` })), { labelFmt: (x) => x }), { sub: 'чаще всего' }),
      card('Категории', hbars(t.categories.map(r => ({ label: r.key || '—', value: r.n })))),
      card('Тактики MITRE ATT&CK', hbars(t.mitre.map(r => ({ label: (r.key || '').replace(/_/g, ' '), value: r.n }))), { sub: 'по метаданным правил' })),
    h('div', { class: 'grid g3 mt' },
      card('Атакующие', hbars(t.attackers.map(r => ({ label: r.key, value: r.n, extra: r.country || '' })), { labelFmt: (x) => ipLink(x) })),
      card('Страны', hbars(t.countries.map(r => ({ label: r.key, value: r.n, extra: `${r.ips} адр.` })))),
      card('Сайты и домены', hbars(t.hosts.map(r => ({ label: r.key, value: r.n }))), { sub: 'HTTP Host, TLS SNI, DNS' })),
    h('div', { class: 'grid g2 mt' },
      card('Протоколы', hbars(t.protocols.map(r => ({ label: (r.key || '').toUpperCase(), value: r.n })))),
      card('Новые сигнатуры', t.new_signatures.length ? table([
        { title: 'Правило', render: (r) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); openRule(r.sid); } }, r.msg || `sid ${r.sid}`) },
        { title: 'Впервые', render: (r) => fmtDate(r.first) }, { title: 'Раз', num: true, render: (r) => fmtInt(r.n) },
      ], t.new_signatures) : h('p', { class: 'muted small' }, 'Нет — всё уже встречалось раньше'), { flush: !!t.new_signatures.length, sub: 'впервые сработали за период — новые угрозы или изменения' })),
    card('Когда атакуют', dowHeatmap(t.heatmap, 'срабатывания'), { cls: 'mt', sub: 'день недели × час (время браузера)' }));
  const ch = timeChart(c1.canvas, [{ key: 'a', label: 'записано', color: seriesColor(0), fill: true, first: true }, { key: 'b', label: 'заблокировано', color: css('--critical'), fill: true }], { type: 'bar', stacked: true, yFmt: fmtInt, int: true, legendEl: c1.legendEl, seconds: false, xFmt: xFmt(s.series.step) });
  const total = s.series.ts.map((_, i) => s.series.severity['1'][i] + s.series.severity['2'][i] + s.series.severity['3'][i]);
  setData(ch, s.series.ts, [total.map((v, i) => v - s.series.blocked[i]), s.series.blocked]);
  charts.push(ch, barChart(c2.canvas, t.ports.slice(0, 12).map(r => `${r.key}/${(r.proto || '').toLowerCase()}`), t.ports.slice(0, 12).map(r => r.n), { fmt: fmtInt, int: true, color: seriesColor(2) }));
}

// ---------------------------------------------------------------- трафик: JA3, SNI, DNS и исходящий TLS сервера, аномалии
async function traffic(view, ctx) {
  mount(view, loading());
  const per = periodPicker('ids-tr', '24', () => traffic(view, ctx));
  const t = await api('/ids/traffic', { query: periodQuery(per.hours) });
  const need = ['tls', 'dns', 'anomaly'].filter(x => !(t.enabled_types || []).includes(x));
  const bars = (rows, opts = {}) => rows.length ? hbars(rows.map(r => ({ label: r.key, value: r.n, extra: opts.extra ? opts.extra(r) : '', title: opts.title ? opts.title(r) : '' })), { labelFmt: opts.labelFmt || ((x) => x) })
    : h('p', { class: 'muted small' }, opts.empty || 'Нет данных за период');
  const share = (k) => t[k + '_total'] ? `${fmtInt(t[k + '_total'])} событий, ${fmtInt(t[k + '_keys'])} разных` : 'нет событий';
  mount(view, h('div', { class: 'row mb' }, per.el),
    need.length ? h('div', { class: 'alert info mb' }, `Для полной картины включите журналы EVE: ${need.join(', ')} (вкладка «Настройки» → «Журналы и хранение»). Отпечатки JA3 собираются, когда включён журнал TLS.`) : null,
    h('div', { class: 'grid kpi5' },
      kpi('TLS-клиентов (JA3)', fmtInt(t.ja3_keys || 0), { foot: `новых за период: ${fmtInt((t.new_ja3 || []).length)}` }),
      kpi('Имён SNI', fmtInt(t.sni_keys || 0), { foot: `чужих: ${fmtInt(t.sni.filter(r => !r.ours && r.key !== '(без SNI)').length)} из первых ${t.sni.length}` }),
      kpi('DNS-запросов сервера', fmtInt(t.dns_total || 0), { foot: `${fmtInt(t.dns_keys || 0)} доменов` }),
      kpi('NXDOMAIN', fmtInt(t.nxdomain_total || 0), { cls: t.nxdomain_total > 100 ? 'warn' : '' }),
      kpi('Похожи на DGA', fmtInt(t.dga.length), { cls: t.dga.length ? 'warn' : '', foot: 'сгенерированные имена доменов' })),
    h('div', { class: 'grid g3 mt' },
      card('Отпечатки TLS-клиентов (JA3)', bars(t.ja3, { labelFmt: (x) => { const r = t.ja3.find(y => y.key === x); return h('span', {}, h('span', { class: 'mono small' }, x.slice(0, 16) + '…'), r && r.bad ? h('span', { style: { marginLeft: '6px' } }, badge(badVerdict(r.bad), 'bad')) : null); }, extra: (r) => r.extra.sni || '', title: (r) => r.extra.string || '' }), { sub: share('ja3') + ' — одинаковый отпечаток у одного инструмента (браузер, curl, сканер); отпечатки из списков вредоносов помечены' }),
      card('Запрошенные имена (SNI)', t.sni.length ? table([
        { title: 'Имя', render: (r) => h('span', {}, r.key, r.ours ? null : h('span', { style: { marginLeft: '6px' } }, badge(r.key === '(без SNI)' ? 'по IP' : 'не наш', 'warn'))) },
        { title: 'Раз', num: true, render: (r) => fmtInt(r.n) },
      ], t.sni.slice(0, 15)) : bars([]), { flush: !!t.sni.length, sub: 'чужие имена и обращения по IP — обычно сканеры' }),
      card('Аномалии протоколов', bars(t.anomaly, { extra: (r) => r.extra.type || '' }), { sub: share('anomaly') })),
    h('div', { class: 'grid g3 mt' },
      card('DNS-запросы сервера', bars(t.dns, { extra: (r) => r.extra.rrtype || '' }), { sub: 'какие домены запрашивает сам сервер' }),
      card('Несуществующие домены (NXDOMAIN)', bars(t.nxdomain), { sub: 'много NXDOMAIN — опечатка в настройках или вредонос перебирает адреса' }),
      card('Исходящие TLS-соединения', bars(t.tls_out, { extra: (r) => (r.bad ? '⚠ отпечаток вредоноса · ' : '') + (r.extra.dst || '') }), { sub: 'куда сервер подключается по TLS' })),
    h('div', { class: 'grid g2 mt' },
      card('Похожие на сгенерированные домены (DGA)', t.dga.length ? table([
        { title: 'Домен', render: (r) => h('span', { class: 'mono small' }, r.key) },
        { title: 'Что видно', render: (r) => r.kinds.map(k => k === 'nxdomain' ? 'NXDOMAIN' : 'запрос сервера').join(', ') },
        { title: 'Похожесть', num: true, render: (r) => badge(String(r.score), r.score >= 80 ? 'bad' : 'warn') }, { title: 'Раз', num: true, render: (r) => fmtInt(r.n) },
      ], t.dga) : h('p', { class: 'muted small' }, 'Не найдено'), { flush: !!t.dga.length, sub: 'длинные случайные имена — признак вредоноса на сервере; проверьте процессы, которые их запрашивают' }),
      card('Впервые за период', (t.new_out || []).length || (t.new_ja3 || []).length ? table([
        { title: 'Что', render: (r) => r.kind ? (r.kind === 'dns' ? 'DNS-запрос' : 'TLS наружу') : 'отпечаток JA3' },
        { title: 'Значение', render: (r) => h('span', { class: 'mono small' }, r.key) }, { title: 'Впервые', render: (r) => fmtDate(r.first) },
      ], [...(t.new_out || []), ...(t.new_ja3 || []).map(x => ({ ...x, kind: '' }))].slice(0, 20)) : h('p', { class: 'muted small' }, 'Ничего нового'), { flush: !!((t.new_out || []).length || (t.new_ja3 || []).length), sub: 'новые адресаты сервера и новые TLS-клиенты' })),
    filesCard(per.hours));
}

function filesCard(hours) {
  const box = h('div', {}, loading());
  api('/ids/files', { query: periodQuery(hours), silent: true }).then((f) => mount(box,
    h('p', { class: 'small muted', style: { padding: '0 12px' } }, `В списках: отпечатков JA3 — ${fmtInt(f.reputation.ja3)}, хешей файлов вредоносов — ${fmtInt(f.reputation.files)}. `,
      f.enabled ? `Файлов за период: ${fmtInt(f.total)}.` : 'Журнал файлов выключен — включите «fileinfo» в «Настройки → Журналы и хранение».'),
    f.files.length ? table([
      { title: 'Файл', render: (x) => h('div', {}, h('b', {}, x.filename || '(без имени)'), x.verdict ? h('span', { style: { marginLeft: '6px' } }, badge(badVerdict(x.verdict), 'bad')) : null,
        h('div', { class: 'small muted mono', title: x.sha256 }, x.sha256.slice(0, 24) + '…')) },
      { title: 'Тип', render: (x) => h('span', { class: 'small' }, x.magic || '—') }, { title: 'Протокол', render: (x) => (x.app_proto || '').toUpperCase() || '—' },
      { title: 'Размер', num: true, render: (x) => fmtBytes(x.size || 0) }, { title: 'Раз', num: true, render: (x) => fmtInt(x.n) },
      { title: 'Последний', render: (x) => fmtAgo(x.last) },
    ], f.files) : null))
    .catch((e) => mount(box, h('div', { class: 'alert bad' }, e.message)));
  return card('Файлы в трафике', box, { cls: 'mt', flush: true, sub: 'Suricata видит файлы только без шифрования (HTTP, SMTP, FTP, SMB); хеши сверяются со списками вредоносов' });
}

// ---------------------------------------------------------------- шум: правила, дающие больше всего срабатываний
async function noise(view, ctx) {
  mount(view, loading());
  const days = Number((ctx.c.params || {}).days) || 7;
  const r = await api('/ids/noise', { query: { days } });
  const ro = !can('operator');
  const act = async (x, a) => {
    try {
      if (a.action === 'suppress') await api('/ids/suppress', { method: 'POST', body: { sid: x.sid, track: 'by_src', ip: a.ip, comment: 'по совету вкладки «Шум»' } });
      else if (a.action === 'off') await api(`/ids/rules/${x.sid}`, { method: 'POST', body: { state: 'off' } });
      else if (a.action === 'drop') await api(`/ids/rules/${x.sid}`, { method: 'POST', body: { state: 'drop' } });
      else if (a.action === 'category_off') await api('/ids/categories', { method: 'POST', body: { category: a.category, state: 'off' } });
      toast('Готово — правила обновятся в течение минуты', 'good');
      go('noise', `&days=${days}`);
    } catch { /* ошибку показал api() */ }
  };
  const LBL = { suppress: (a) => `Подавить для ${a.ip}`, off: () => 'Выключить правило', category_off: () => 'Выключить категорию', drop: () => 'Блокировать' };
  mount(view, h('div', { class: 'row mb', style: { justifyContent: 'space-between', flexWrap: 'wrap' } },
    segmented([['1', 'Сутки'], ['7', 'Неделя'], ['30', 'Месяц']], String(days), (v) => go('noise', `&days=${v}`)),
    h('span', { class: 'small muted' }, r.total ? `Всего срабатываний: ${fmtInt(r.total)}; три самых частых правила — ${Math.round(r.top_share * 100)}%` : '')),
  r.top_share >= 0.6 && r.total >= 100 ? h('div', { class: 'alert warn mb' }, 'Несколько правил дают большую часть срабатываний: важные события теряются в шуме. Посмотрите советы ниже — подавление для своих адресов или выключение информационных правил обычно убирает шум без потери защиты.') : null,
  card('Самые частые правила', r.rules.length ? table([
    { title: 'Правило', render: (x) => h('div', {}, h('a', { href: '#', onclick: (e) => { e.preventDefault(); openRule(x.sid); } }, x.msg), h('div', { class: 'small muted' }, `sid ${x.sid} · ${x.category || '—'}`), x.disabled ? badge('выключено', '') : null) },
    { title: 'Важность', render: (x) => sevBadge(x.severity) },
    { title: 'Доля', num: true, render: (x) => h('b', {}, `${(x.share * 100).toFixed(1)}%`) },
    { title: 'Раз', num: true, render: (x) => fmtInt(x.n) },
    { title: 'Источников', num: true, render: (x) => h('span', { title: x.top_sources.map(s => `${s.ip}: ${s.n}`).join('\n') }, fmtInt(x.sources)) },
    { title: 'Совет', render: (x) => x.advice.length ? h('div', {}, x.advice.map(a => h('div', { class: 'small', style: { marginBottom: '4px' } }, a.text,
      ro ? null : h('button', { class: 'btn sm', style: { marginLeft: '6px' }, onclick: () => act(x, a) }, LBL[a.action](a))))) : h('span', { class: 'muted small' }, '—') },
  ], r.rules) : empty('Срабатываний нет', 'За период правила не срабатывали', null, 'shield'), { flush: !!r.rules.length, sub: 'по числу срабатываний; советы — что можно сделать, не теряя защиты' }));
}

// ---------------------------------------------------------------- профили правил
async function profileDialog(ctx) {
  const body = h('div', {}, loading());
  const m = modal({ title: 'Профиль правил', size: 'lg', body, footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Закрыть')] });
  let plans;
  try { plans = await api('/ids/profiles', { silent: true }); } catch (e) { mount(body, h('div', { class: 'alert bad' }, e.data?.detail || e.message)); return; }
  const CH = { drop_severity: 'блокировать в IPS по важности', autoban_severity: 'важность для автоблокировки', autoban_count: 'срабатываний до автоблокировки', notify_severity: 'уведомлять о важности' };
  mount(body, h('p', { class: 'small muted' }, 'Профиль меняет набор включённых и блокирующих категорий и пороги автоматики. Правила, которые вы включили или выключили вручную, и подавления остаются.'),
    plans.map(p => h('div', { class: 'card mb', style: { padding: '12px 14px' } },
      h('div', { class: 'row', style: { justifyContent: 'space-between', alignItems: 'flex-start', gap: '12px' } },
        h('div', {}, h('h3', { style: { margin: '0 0 4px' } }, p.title), h('p', { class: 'small', style: { margin: 0 } }, p.description)),
        can('operator') ? h('button', { class: 'btn primary', onclick: async (e) => {
          e.currentTarget.disabled = true;
          try { await api('/ids/profile', { method: 'POST', body: { profile: p.profile } }); toast(`Профиль «${p.title}» применён — правила пересобираются`, 'good'); m.close(); go('categories'); }
          catch { e.currentTarget.disabled = false; }
        } }, 'Применить') : null),
      h('div', { class: 'small muted mt' },
        p.disable.length || p.enable.length || p.drop.length || p.sources_on.length || Object.keys(p.changes).length ? [
          p.disable.length ? h('div', {}, `Выключит категорий: ${p.disable.length} (${fmtInt(p.rules_off)} правил${p.alerts_7d_removed ? `, за неделю они сработали ${fmtInt(p.alerts_7d_removed)} раз` : ''})`) : null,
          p.enable.length ? h('div', {}, `Включит категорий: ${p.enable.length} (${fmtInt(p.rules_on)} правил)`) : null,
          p.drop.length ? h('div', {}, `Блокирующих категорий добавит: ${p.drop.length}`) : null,
          p.sources_on.length ? h('div', {}, `Включит источники: ${p.sources_on.join(', ')}`) : null,
          Object.entries(p.changes).map(([k, [a, b]]) => h('div', {}, `${CH[k] || k}: ${a} → ${b}`))]
          : h('div', { class: 'good-text' }, 'Совпадает с текущими настройками')))));
}

// ---------------------------------------------------------------- правила
async function rules(view, ctx) {
  const p = ctx.c.params || {};
  const cats = await api('/ids/categories').catch(() => []);
  const q = h('input', { type: 'search', placeholder: 'Текст, CVE, класс или номер (sid)', value: p.sid || p.q || '', 'aria-label': 'Поиск правил', style: { width: '300px' } });
  const cat = h('select', { 'aria-label': 'Категория' }, h('option', { value: '' }, 'Все категории'), cats.map(c => h('option', { value: c.category, selected: p.category === c.category }, `${c.title} (${c.total})`)));
  const srcs = [...new Set(cats.map(c => c.source))];
  const src = h('select', { 'aria-label': 'Источник' }, h('option', { value: '' }, 'Все источники'), ctx.st.sources.map(s => h('option', { value: s.id }, s.name)), h('option', { value: 'local' }, 'Свои правила'), srcs.includes('suricata/events') ? h('option', { value: 'suricata/events' }, 'События декодера Suricata') : null);
  const stSel = h('select', { 'aria-label': 'Состояние' }, [['', 'Любое состояние'], ['on', 'Включённые'], ['off', 'Выключенные'], ['drop', 'Блокируют'], ['changed', 'Изменённые вами'], ['broken', 'Неразбираемые']].map(([v, l]) => h('option', { value: v, selected: p.state === v }, l)));
  const sev = h('select', { 'aria-label': 'Важность' }, [['', 'Любая важность'], ['1', 'Высокая'], ['2', 'Средняя'], ['3', 'Низкая']].map(([v, l]) => h('option', { value: v }, l)));
  const sort = h('select', { 'aria-label': 'Порядок' }, [['severity', 'Сначала важные'], ['updated', 'Сначала обновлённые'], ['sid', 'По номеру'], ['msg', 'По названию']].map(([v, l]) => h('option', { value: v }, l)));
  const box = h('div', {}, loading());
  let offset = 0;
  const ro = !can('operator');
  const load = async (off = 0) => {
    offset = off;
    const r = await api('/ids/rules', { query: { q: q.value.trim(), category: cat.value, source: src.value, state: stSel.value, severity: Number(sev.value) || 0, sort: sort.value, limit: 100, offset } });
    const row = (x) => {
      const state = x.final_action === 'drop' ? 'drop' : x.enabled ? 'on' : 'off';
      const sel = h('select', { 'aria-label': `Правило ${x.sid}`, disabled: ro, style: { width: 'auto', minWidth: '130px' }, onchange: async () => { await setRule(x.sid, sel.value); } },
        [['off', 'выключено'], ['on', 'записывать'], ['drop', 'блокировать']].map(([v, l]) => h('option', { value: v, selected: v === state }, l)));
      return sel;
    };
    mount(box, h('div', {},
      table([
        { title: 'sid', render: (x) => h('a', { href: '#', class: 'mono small', onclick: (e) => { e.preventDefault(); openRule(x.sid); } }, String(x.sid)) },
        { title: 'Правило', render: (x) => h('div', {}, h('a', { href: '#', onclick: (e) => { e.preventDefault(); openRule(x.sid); } }, x.msg),
          h('div', { class: 'small muted' }, [x.category, x.classtype, x.cve].filter(Boolean).join(' · '))) },
        { title: 'Важность', render: (x) => sevBadge(x.severity) },
        { title: 'Источник', render: (x) => h('span', { class: 'small' }, x.source_name) },
        { title: 'За 7 дней', num: true, render: (x) => x.hits7d ? h('b', {}, fmtInt(x.hits7d)) : '—' },
        { title: 'Состояние', render: (x) => h('span', { class: 'row', style: { gap: '4px' } }, row(x), x.enabled !== x.default_enabled || x.final_action === 'drop' ? badge('изм.', 'warn') : null, x.broken ? badge('ошибка', 'bad') : null) },
      ], r.items, { empty: 'Правил не найдено (загрузите их во вкладке «Источники и обновление»)' }),
      h('div', { class: 'row mt', style: { justifyContent: 'space-between' } }, h('span', { class: 'muted small' }, r.total ? `Показано ${offset + 1}–${offset + r.items.length} из ${fmtInt(r.total)}` : ''),
        h('span', { class: 'row' }, h('button', { class: 'btn sm', disabled: offset === 0, onclick: () => load(Math.max(0, offset - 100)) }, '← Назад'),
          h('button', { class: 'btn sm', disabled: offset + r.items.length >= r.total, onclick: () => load(offset + 100) }, 'Дальше →')))));
  };
  q.addEventListener('input', debounce(() => load(0), 350));
  [cat, src, stSel, sev, sort].forEach(s => s.addEventListener('change', () => load(0)));
  const rs = ctx.st.ruleset || {};
  mount(view, h('div', { class: 'grid kpi5 mb' },
    kpi('Всего правил', fmtInt(rs.total || 0)), kpi('Включено', fmtInt(rs.enabled || 0)), kpi('Блокируют', fmtInt(rs.drop || 0), { foot: ctx.st.mode === 'ips' ? 'в режиме IPS' : 'только в режиме IPS' }),
    kpi('Повторы', fmtInt(rs.duplicates || 0), { foot: 'одинаковые sid в разных наборах (берётся новее)' }), kpi('Неразбираемые', fmtInt(rs.broken || 0), { foot: 'выключены автоматически', cls: rs.broken ? 'warn' : '' })),
  h('div', { class: 'toolbar' }, q, cat, src, stSel, sev, sort),
  h('p', { class: 'small muted' }, 'Изменения действуют после пересборки правил (идёт сама, около минуты) — Suricata перечитывает правила без перезапуска. «Блокировать» работает в режиме IPS; в режиме IDS такие правила только записывают.'),
  card('Правила', box, { flush: true }));
  load(0);
}

// ---------------------------------------------------------------- категории
async function categories(view, ctx) {
  mount(view, loading());
  const rows = await api('/ids/categories');
  const ro = !can('operator');
  const setCat = async (c, state) => {
    try { await api('/ids/categories', { method: 'POST', body: { category: c.category, state } }); toast(`${c.title}: ${STATE_LABEL[state]} — правила пересобираются`, 'good'); go('categories'); }
    catch { /* ошибку показал api() */ }
  };
  const total = rows.reduce((a, r) => a + r.total, 0);
  mount(view, h('div', { class: 'row mb', style: { justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' } },
    h('p', { class: 'small muted', style: { margin: 0 } }, `Категорий: ${rows.length}, правил: ${fmtInt(total)}. Выключенная категория не проверяется совсем (экономит память и процессор); «блокировать» — все её правила блокируют в режиме IPS.`),
    h('button', { class: 'btn', onclick: () => profileDialog(ctx) }, icon('sliders'), 'Профиль правил…')),
    card('Категории правил', table([
      { title: 'Категория', render: (c) => h('div', {}, h('a', { href: `#/ids?tab=rules&category=${encodeURIComponent(c.category)}` }, c.title), h('div', { class: 'small muted' }, c.category)) },
      { title: 'Правил', num: true, render: (c) => `${fmtInt(c.enabled)} / ${fmtInt(c.total)}` },
      { title: 'Блокируют', num: true, render: (c) => c.drop_n ? fmtInt(c.drop_n) : '—' },
      { title: 'Важнейшие', render: (c) => sevBadge(c.top_sev) },
      { title: 'За 7 дней', num: true, render: (c) => c.hits7d ? h('b', {}, fmtInt(c.hits7d)) : '—' },
      { title: 'Состояние', render: (c) => ro ? (c.disabled ? 'выключена' : c.drop ? 'блокировать' : 'как в источнике')
        : segmented([['off', 'Выкл'], ['on', 'Вкл'], ['drop', 'Блок']], c.disabled ? 'off' : c.drop ? 'drop' : 'on', (v) => setCat(c, v === 'on' ? (c.drop ? 'alert' : 'on') : v)) },
    ], rows, { empty: 'Правила ещё не загружены' }), { flush: true }));
}

// ---------------------------------------------------------------- источники
async function sources(view, ctx) {
  const { st, cfg } = ctx;
  const up = st.update || {};
  const ro = !can('admin');
  const updBtn = (only, force) => async (e) => {
    const b = e.currentTarget; b.disabled = true;
    toast('Обновление правил… Suricata проверит их перед загрузкой', 'info');
    try {
      const r = await api('/ids/update', { method: 'POST', body: { only, force } });
      const failed = Object.entries(r.sources).filter(([, v]) => !v.ok);
      toast(r.test_ok ? `Правил включено: ${fmtInt(r.stats.enabled)} из ${fmtInt(r.stats.total)}` + (failed.length ? `; с ошибкой: ${failed.map(([k]) => k).join(', ')}` : '') : 'Suricata не приняла правила — работают прежние', r.test_ok && !failed.length ? 'good' : 'warn', '', 10000);
    } catch { /* ошибку показал api() */ }
    go('sources');
  };
  const toggle = async (s, enabled) => {
    await api(`/ids/sources/${s.id}`, { method: 'PUT', body: { enabled } });
    toast(enabled ? `«${s.name}» включён — нажмите «Обновить сейчас»` : `«${s.name}» выключен`, 'good'); go('sources');
  };
  const secret = async (s) => {
    const v = prompt(`Ключ (oinkcode) для «${s.name}»`, '');
    if (v == null) return;
    await api(`/ids/sources/${s.id}`, { method: 'PUT', body: { secret: v.trim() } }); toast('Ключ сохранён', 'good'); go('sources');
  };
  const add = () => {
    const obj = { name: '', url: '', description: '', enabled: true, secret: '', license: '' };
    const fields = model('ids_source').filter(f => !['id', 'builtin'].includes(f.key));
    const box = h('div', {});
    let errors = {};
    const draw = () => { mount(box); renderFields(box, fields, obj, { root: obj, advanced: true, errors, rerender: draw }); };
    draw();
    const m = modal({ title: 'Свой источник правил', size: 'lg', body: h('div', {}, h('p', { class: 'small muted' }, 'Адрес архива .tar.gz с файлами .rules или одиночного файла .rules (http/https). %(version)s подставит версию Suricata, %(secret)s — ключ. Например, зеркало ET Open в вашей сети или коммерческий набор.'), box),
      footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Отмена'), h('button', { class: 'btn primary', onclick: async () => {
        try { const s = await api('/ids/sources', { method: 'POST', body: obj }); m.close(); toast('Источник добавлен — загружаю правила', 'good'); await api('/ids/update', { method: 'POST', body: { only: s.id } }).catch(() => {}); go('sources'); }
        catch (e) { errors = errorsToMap(e); draw(); }
      } }, icon('plus'), 'Добавить')] });
  };
  const upload = () => {
    const inp = h('input', { type: 'file', accept: '.rules,.tar.gz,.tgz', hidden: true, 'aria-label': 'Файл правил', onchange: async () => {
      const f = inp.files[0];
      if (!f) return;
      toast(`Загрузка «${f.name}»…`, 'info');
      try {
        const res = await fetch(`/api/ids/upload?filename=${encodeURIComponent(f.name)}`, { method: 'POST', body: f, headers: { 'X-NM-CSRF': '1' }, credentials: 'same-origin' });
        const j = await res.json();
        if (!res.ok) throw new Error(j.detail || res.statusText);
        toast(`Загружено; правил включено: ${fmtInt(j.stats.enabled)}`, 'good');
      } catch (e) { toast(e.message, 'bad', 'Не загружено', 10000); }
      go('sources');
    } });
    document.body.appendChild(inp); inp.click(); setTimeout(() => inp.remove(), 60000);
  };
  mount(view,
    h('div', { class: 'grid split' },
      card('Последнее обновление', up.ts ? h('div', {},
        h('dl', { class: 'facts' }, h('dt', {}, 'Когда'), h('dd', {}, `${fmtDate(up.ts)} (${fmtAgo(up.ts)}), ${up.user}, ${up.duration} с`),
          h('dt', {}, 'Итог'), h('dd', {}, up.test_ok ? badge('Suricata приняла правила', 'good') : badge('не принято — работают прежние', 'bad'), ' ', up.reloaded ? badge('перечитаны без перезапуска', 'info') : null),
          h('dt', {}, 'Правил'), h('dd', {}, `включено ${fmtInt(up.stats.enabled)} из ${fmtInt(up.stats.total)}, блокируют ${fmtInt(up.stats.drop)}`),
          up.auto_disabled && up.auto_disabled.length ? [h('dt', {}, 'Выключены'), h('dd', {}, `${up.auto_disabled.length} неразбираемых правил: `, up.auto_disabled.slice(0, 12).map(x => [h('a', { href: '#', onclick: (e) => { e.preventDefault(); openRule(x); } }, String(x)), ' ']))] : null),
        up.test_errors ? h('details', {}, h('summary', { class: 'small' }, 'Ошибки Suricata'), codeBlock(up.test_errors, { maxHeight: '200px' })) : null)
        : h('p', { class: 'muted' }, 'Правила ещё не загружались'),
      { sub: cfg.update_hours ? `автоматически каждые ${cfg.update_hours} ч (Настройки → Правила и обновление)` : 'автоматическое обновление выключено',
        actions: can('operator') ? h('span', { class: 'row' }, h('button', { class: 'btn primary sm', disabled: st.updating, onclick: updBtn(null, false) }, icon('download'), st.updating ? 'Идёт обновление…' : 'Обновить сейчас'),
          h('button', { class: 'btn sm', title: 'Скачать заново, даже если на сервере не изменились', onclick: updBtn(null, true) }, 'Заново')) : null }),
      card('Добавить правила', h('div', { class: 'col' },
        h('p', { class: 'small muted' }, 'Свой источник по ссылке (обновляется вместе с остальными) или файл с компьютера (.rules или .tar.gz).'),
        ro ? h('p', { class: 'small muted' }, 'Доступно администратору') : h('div', { class: 'row' }, h('button', { class: 'btn sm', onclick: add }, icon('plus'), 'Источник по ссылке'), h('button', { class: 'btn sm', onclick: upload }, icon('upload'), 'Загрузить файл'))))),
    h('h2', { class: 'mt' }, 'Источники'),
    h('div', { class: 'jail-cards' }, st.sources.map(s => h('div', { class: 'src-card' + (s.enabled ? '' : ' off') },
      h('div', { class: 'row', style: { justifyContent: 'space-between', gap: '6px' } }, h('b', {}, s.name),
        ro ? badge(s.enabled ? 'включён' : 'выключен', s.enabled ? 'good' : '') : h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: s.enabled, 'aria-label': `Источник «${s.name}» включён`, onchange: (e) => toggle(s, e.target.checked) }), h('span', { class: 'track' }))),
      h('div', { class: 'small muted' }, s.description || s.url),
      h('div', { class: 'row', style: { gap: '6px', flexWrap: 'wrap' } }, s.builtin ? badge('встроенный', 'info') : badge('свой', ''), s.license ? badge(s.license, '') : null,
        s.rules ? badge(`${fmtInt(s.rules)} правил`, 'good') : null, s.error ? badge('ошибка', 'bad') : null),
      s.error ? h('div', { class: 'small bad-text' }, s.error) : null,
      h('div', { class: 'small muted' }, s.checked ? `проверен ${fmtAgo(s.checked)}` + (s.updated ? `, изменился ${fmtAgo(s.updated)}` : '') + (s.size ? `, ${fmtBytes(s.size)}` : '') : 'ещё не загружался'),
      can('operator') ? h('div', { class: 'row', style: { gap: '4px', flexWrap: 'wrap' } },
        s.enabled ? h('button', { class: 'btn sm', onclick: updBtn(s.id, true) }, icon('download'), 'Обновить') : null,
        !ro && s.url.includes('%(secret)s') ? h('button', { class: 'btn sm', onclick: () => secret(s) }, icon('key'), s.has_secret ? 'Ключ задан' : 'Указать ключ') : null,
        !ro && !s.builtin ? h('button', { class: 'btn sm ghost', onclick: async () => {
          if (!await confirmDlg(`Удалить источник «${s.name}» и его правила?`, { danger: true, ok: 'Удалить' })) return;
          await api(`/ids/sources/${s.id}`, { method: 'DELETE' }); toast('Удалён', 'good'); go('sources');
        } }, icon('trash'), 'Удалить') : null) : null))),
    updatesCard());
}

// ---------------------------------------------------------------- что изменилось при обновлениях правил
function updatesCard() {
  const box = h('div', {}, loading());
  api('/ids/updates', { silent: true }).then((list) => mount(box, list.length ? table([
    { title: 'Когда', render: (u) => h('span', { title: fmtDate(u.ts) }, fmtAgo(u.ts)) },
    { title: 'Новых', num: true, render: (u) => fmtInt(u.added_n || 0) }, { title: 'Изменено', num: true, render: (u) => fmtInt(u.changed_n || 0) },
    { title: 'Удалено', num: true, render: (u) => fmtInt(u.removed_n || 0) },
    { title: 'Стали блокировать', num: true, render: (u) => u.drop_n ? h('b', {}, fmtInt(u.drop_n)) : '—' },
    { title: 'Сработали бы', num: true, render: (u) => u.replay_fired ? badge(fmtInt(u.replay_fired), 'warn') : '—' },
    { title: '', srTitle: 'Действия', render: (u) => h('button', { class: 'btn sm', onclick: () => updateReport(u.id) }, 'Подробно') },
  ], list) : h('p', { class: 'muted small' }, 'Отчёт появится после следующего обновления правил из источников')))
    .catch((e) => mount(box, h('div', { class: 'alert bad' }, e.message)));
  return card('Что изменилось при обновлениях', box, { cls: 'mt', flush: true, sub: 'новые, изменённые и удалённые правила; с записью трафика — какие новые правила сработали бы' });
}

async function updateReport(id) {
  const body = h('div', {}, loading());
  const m = modal({ title: 'Обновление правил', size: 'lg', body, footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Закрыть')] });
  const r = await api(`/ids/updates/${id}`);
  const rl = (xs) => table([
    { title: 'Правило', render: (x) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); m.close(); openRule(x.sid); } }, x.msg || `sid ${x.sid}`) },
    { title: 'Категория', render: (x) => h('span', { class: 'small' }, x.category || '—') }, { title: 'Важность', render: (x) => sevBadge(x.severity) },
    { title: 'Состояние', render: (x) => x.final_action === 'drop' ? badge('блокирует', 'bad') : x.enabled ? badge('записывает', 'info') : badge('выключено', '') },
  ], xs);
  const rp = r.replay;
  mount(body,
    h('div', { class: 'grid kpi5 mb' }, kpi('Новых', fmtInt(r.added_n)), kpi('Изменено', fmtInt(r.changed_n)), kpi('Удалено', fmtInt(r.removed_n)),
      kpi('Включено', fmtInt(r.enabled_n), { foot: `высокой важности: ${fmtInt(r.high_enabled || 0)}` }), kpi('Стали блокировать', fmtInt(r.drop_n), { cls: r.drop_n ? 'warn' : '' })),
    h('p', { class: 'small muted' }, `${fmtDate(r.ts)}, ${r.user}`),
    rp ? h('div', { class: `alert ${rp.fired && rp.fired.length ? 'warn' : rp.ok ? 'good' : 'info'} mb` }, rp.ok
      ? (rp.fired.length ? `На записанном трафике (${rp.pcap_mb} МБ, проверка ${rp.duration} с) сработали бы новые и изменённые правила: ${rp.fired.length}. Проверьте их до того, как они начнут блокировать.`
        : `На записанном трафике (${rp.pcap_mb} МБ) новые и изменённые правила не сработали бы`) : `Проверка на записанном трафике: ${rp.error}`) : null,
    rp && rp.fired && rp.fired.length ? card('Сработали бы на записанном трафике', table([
      { title: 'Правило', render: (x) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); m.close(); openRule(x.sid); } }, x.msg) },
      { title: 'Важность', render: (x) => sevBadge(x.severity) }, { title: 'Раз', num: true, render: (x) => fmtInt(x.n) },
      { title: 'Действие', render: (x) => x.final_action === 'drop' ? badge('блокирует', 'bad') : badge('записывает', 'info') },
    ], rp.fired), { flush: true, cls: 'mb' }) : null,
    (r.categories || []).length ? h('div', { class: 'small mb' }, h('b', {}, 'Новые по категориям: '), r.categories.map(([c, n]) => `${c} — ${n}`).join(', ')) : null,
    (r.cves || []).length ? h('div', { class: 'small mb' }, h('b', {}, 'CVE в новых правилах: '), r.cves.slice(0, 40).join(', ')) : null,
    (r.drop || []).length ? card('Стали блокировать', rl(r.drop), { flush: true, cls: 'mb' }) : null,
    (r.added || []).length ? card(`Новые правила${r.added_n > r.added.length ? ` (первые ${r.added.length} из ${fmtInt(r.added_n)})` : ''}`, rl(r.added), { flush: true, cls: 'mb' }) : null,
    (r.changed || []).length ? card('Изменённые правила', rl(r.changed), { flush: true }) : null);
}

// ---------------------------------------------------------------- свои правила и подавления
async function custom(view, ctx) {
  const { st, cfg } = ctx;
  const ro = !can('admin');
  const ta = h('textarea', { rows: 14, class: 'mono', value: st.local_rules || '', placeholder: 'alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"Свое правило: доступ к /admin"; flow:established,to_server; http.uri; content:"/admin"; startswith; classtype:web-application-attack; sid:1000001; rev:1;)', 'aria-label': 'Свои правила' });
  const out = h('div', { class: 'mt' });
  const save = async () => {
    mount(out, loading('Проверка правил Suricata…'));
    try {
      const r = await api('/ids/local-rules', { method: 'PUT', body: { text: ta.value }, silent: true });
      mount(out, h('div', { class: 'alert ' + (r.test_ok ? 'good' : 'bad') }, r.test_ok ? `Сохранено: ${r.rules} правил, Suricata их приняла` : 'Suricata не приняла правила: ', r.test_ok ? null : h('pre', { class: 'pre-wrap small' }, r.test_errors)));
    } catch (e) { mount(out, h('div', { class: 'alert bad' }, e.data?.detail || e.message)); }
  };
  const sup = cfg.suppress || [];
  mount(view, h('div', { class: 'grid split' },
    card('Свои правила', h('div', {}, h('p', { class: 'small muted' }, 'Синтаксис Suricata, по правилу на строку; номера (sid) — от 1000000 до 1999999, чтобы не пересечься с наборами. В режиме IDS правила «drop» тоже только записывают.'), ta,
      ro ? null : h('div', { class: 'row mt' }, h('button', { class: 'btn primary', onclick: save }, icon('check'), 'Проверить и сохранить')), out),
    { sub: 'local.rules — подключаются вместе с наборами' }),
    card('Подавления', h('div', {},
      can('operator') ? h('div', { class: 'toolbar' }, h('button', { class: 'btn sm', onclick: async () => {
        const v = prompt('Номер правила (sid)', '');
        if (v && /^\d+$/.test(v.trim())) suppressDialog(Number(v.trim()));
      } }, icon('plus'), 'Добавить')) : null,
      table([
        { title: 'Правило', render: (s) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); openRule(s.sid); } }, String(s.sid)) },
        { title: 'Для', render: (s) => s.track === 'none' ? 'всех' : `${s.ip} (${{ by_src: 'источник', by_dst: 'получатель', by_either: 'любой' }[s.track]})` },
        { title: 'Комментарий', render: (s) => h('span', { class: 'small' }, s.comment || '—') },
        { title: '', srTitle: 'Действия', render: (s) => can('operator') ? h('button', { class: 'btn icon sm', title: 'Удалить', onclick: async () => { await api(`/ids/suppress/${sup.indexOf(s)}`, { method: 'DELETE' }); toast('Удалено', 'good'); go('custom'); } }, icon('trash')) : null },
      ], sup, { empty: 'Нет подавлений' })), { sub: 'правило работает, но срабатывания для адреса не записываются и не блокируются' })));
}

// ---------------------------------------------------------------- производительность
async function perf(view, ctx) {
  const { st, charts } = ctx;
  mount(view, loading());
  const per = periodPicker('ids-perf', '24', () => perf(view, ctx));
  const s = await api('/ids/stats', { query: periodQuery(per.hours) });
  destroyAll(charts);
  const p = st.perf || {};
  const c1 = chartCard('Пакетов и потерь', { sub: `за ${stepLabel(s.series.step)}` });
  const c2 = chartCard('Трафик', { sub: 'проверено байт', legend: false });
  const c3 = chartCard('Новые потоки', { legend: false });
  mount(view, h('div', { class: 'row mb' }, per.el),
    h('div', { class: 'grid kpi5' },
      kpi('Работает', st.uptime ? fmtDurShort(st.uptime) : '—', { foot: st.running ? `${st.mode.toUpperCase()}, ${st.interface}` : 'остановлена' }),
      kpi('Пакетов', fmtInt(p.pkts || 0)), kpi('Потеряно', `${p.drop_pct || 0}%`, { cls: (p.drop_pct || 0) > 1 ? 'bad' : '', foot: `${fmtInt(p.kdrops || 0)} пакетов — Suricata не успевала` }),
      kpi('Потоков', fmtInt(p.flows || 0)), kpi('Память', fmtBytes(p.memuse || 0), { foot: 'потоки и сборка TCP' })),
    c1.el, h('div', { class: 'grid g2 mt' }, c2.el, c3.el),
    card('Совет', h('ul', { class: 'small' },
      h('li', {}, 'Потери больше 1% — Suricata не справляется: выключите ненужные категории (POLICY, INFO, GAMES, CHAT…) или увеличьте ресурсы.'),
      h('li', {}, 'Профиль проверки «Мало памяти» снижает потребление в 2–3 раза ценой скорости.'),
      h('li', {}, 'В режиме IPS очереди NFQUEUE распределяют нагрузку по ядрам процессора — увеличьте число очередей.')), { cls: 'mt' }));
  const ch1 = timeChart(c1.canvas, [{ key: 'p', label: 'пакетов', color: seriesColor(0) }, { key: 'd', label: 'потеряно', color: css('--critical') }], { yFmt: fmtInt, int: true, legendEl: c1.legendEl, seconds: false, xFmt: xFmt(s.series.step) });
  setData(ch1, s.series.ts, [s.series.perf.pkts, s.series.perf.kdrops]);
  const ch2 = timeChart(c2.canvas, [{ key: 'b', label: 'байт', color: seriesColor(2), fill: true }], { yFmt: (v) => fmtBytes(v), seconds: false, xFmt: xFmt(s.series.step) });
  setData(ch2, s.series.ts, [s.series.perf.bytes]);
  const ch3 = timeChart(c3.canvas, [{ key: 'f', label: 'потоков', color: seriesColor(4), fill: true }], { yFmt: fmtInt, int: true, seconds: false, xFmt: xFmt(s.series.step) });
  setData(ch3, s.series.ts, [s.series.perf.flows]);
  charts.push(ch1, ch2, ch3);
}

// ---------------------------------------------------------------- настройки
async function settings(view, ctx) {
  const { st, cfg } = ctx;
  const ro = !can('admin');
  const sections = [['main', 'Режим и сеть', null], ['rules', 'Правила и обновление', ['update_hours', 'drop_severity', 'auto_disable_broken']], ['auto', 'Автоматика', null], ['log', 'Журналы и хранение', null]];
  const status = h('span', {});
  let errors = {};
  const boxes = sections.map(() => h('div', {}));
  const draw = () => sections.forEach(([tab, , only], i) => { mount(boxes[i]); renderFields(boxes[i], model('ids').filter(f => f.tab === tab && (!only || only.includes(f.key))), cfg, { root: cfg, advanced: true, errors, onChange: () => mount(status, badge('не сохранено', 'warn')), rerender: draw }); });
  draw();
  const bi = st.build || {};
  mount(view, h('div', { class: 'grid split' },
    h('div', {}, sections.map(([, title], i) => card(title, boxes[i], { cls: i ? 'mt' : '' })),
      ro ? null : h('div', { class: 'row mt' }, status, h('span', { style: { flex: 1 } }), h('button', { class: 'btn primary', onclick: async (e) => {
        const b = e.currentTarget; b.disabled = true;
        try { const r = await api('/ids', { method: 'PUT', body: cfg, silent: true }); errors = {}; (r.warnings || []).forEach(w => toast(w, 'warn', '', 10000)); toast('Настройки IDS/IPS применены', 'good'); go('settings'); }
        catch (err) { b.disabled = false; errors = errorsToMap(err); draw(); if (!Object.keys(errors).length) modal({ title: 'Не применено', size: 'lg', body: h('pre', { class: 'pre-wrap small' }, err.data?.detail || err.message) }); }
      } }, icon('check'), 'Применить'))),
    h('div', {},
      card('Сервер', h('dl', { class: 'facts' },
        h('dt', {}, 'Suricata'), h('dd', {}, svcState(st.running ? true : st.installed ? false : null, st.installed ? `${st.version}, ${st.running ? 'работает' : 'остановлена'}` : 'не установлена')),
        h('dt', {}, 'Захват AF_PACKET (IDS)'), h('dd', {}, bi.af_packet ? 'есть' : 'нет'),
        h('dt', {}, 'Очередь NFQUEUE (IPS)'), h('dd', {}, bi.nfqueue ? (st.ips_supported ? 'есть' : h('span', { class: 'warn-text' }, 'в Suricata есть, в ядре нет модуля nft_queue')) : 'нет в сборке'),
        h('dt', {}, 'Свои сети (HOME_NET)'), h('dd', { class: 'small' }, (st.home_net || []).join(', ')),
        h('dt', {}, 'Файл настроек'), h('dd', {}, h('code', {}, st.config)), h('dt', {}, 'События'), h('dd', {}, h('code', {}, st.eve)))),
      card('IDS или IPS?', h('div', { class: 'small' },
        h('p', {}, h('b', {}, 'IDS'), ' — Suricata получает копию трафика и только записывает атаки. Сайты не замедляются, остановка Suricata ничего не ломает. Подходит для начала: посмотрите, что срабатывает, отключите лишнее.'),
        h('p', {}, h('b', {}, 'IPS'), ' — трафик идёт через Suricata (NFQUEUE из таблицы защиты брандмауэра панели), правила «блокировать» отбрасывают пакеты атаки. Нужен включённый брандмауэр панели и модуль ядра nft_queue. «Обход при остановке» пропускает трафик без проверки, если Suricata упала.'),
        h('p', {}, h('b', {}, 'Автоблокировка'), ' — адрес, вызвавший несколько серьёзных срабатываний, блокируется на всех портах через «Блокировки IP» (и в IDS-режиме тоже).')), { cls: 'mt' }))));
}
