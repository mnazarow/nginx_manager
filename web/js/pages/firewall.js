// Брандмауэр сервера: карта портов, визуальные правила, защита от сканирования и флуда, статистика, аналитика,
// журнал отброшенных пакетов, соединения, проверка «что будет с пакетом», применение с подтверждением и откатом.
import { api } from '../api.js';
import { h, mount, icon, toast, tabs, modal, loading, card, kpi, badge, table, hbars, fmtInt, fmtDate, fmtAgo, fmtBytes, countryTag,
  confirmDlg, empty, codeBlock, sparkline } from '../ui.js';
import { model, renderFields, errorsToMap, defaults } from '../forms.js';
import { timeChart, setData, chartCard, destroyAll, seriesColor, css } from '../charts.js';
import { can, refreshState } from '../app.js';
import { periodPicker, periodQuery, stepLabel, xFmt, dowHeatmap, svcState, ipLink, tagTitle, TAG_TITLES, filterable } from './netsec-common.js';

const TABS = [['overview', 'Обзор'], ['rules', 'Правила'], ['guard', 'Защита'], ['stats', 'Статистика'], ['analytics', 'Аналитика'],
  ['log', 'Журнал'], ['connections', 'Соединения'], ['outbound', 'Исходящие'], ['check', 'Проверка'], ['settings', 'Настройки']];
const DAYS = { mon: 'пн', tue: 'вт', wed: 'ср', thu: 'чт', fri: 'пт', sat: 'сб', sun: 'вс' };
const ACTION = { allow: ['разрешить', 'good'], deny: ['запретить', 'bad'], reject: ['отклонить', 'bad'], limit: ['ограничить', 'warn'] };
const PROTO = { tcp: 'TCP', udp: 'UDP', 'tcp+udp': 'TCP+UDP', icmp: 'ICMP', any: 'любой' };
const VERDICT = { accept: ['открыт', 'good'], drop: ['закрыт', 'bad'], reject: ['отклоняется', 'bad'], local: ['только локально', ''],
  unmanaged: ['решает сервер', 'warn'], external: ['решает ' , 'warn'] };
const ENGINE = { nftables: 'nftables (панель)', ufw: 'ufw', firewalld: 'firewalld' };
const go = (tab, extra = '') => { location.hash = `#/firewall?tab=${tab}${extra}`; };

export async function render(root, c) {
  const tab = (c.params && c.params.tab) || 'overview';
  const charts = [];
  const d = await api('/firewall');
  const st = d.status;
  const ctx = { d, st, cfg: structuredClone(d.settings), charts, c, presets: d.presets || {}, root };
  const view = h('div', {});
  mount(root,
    h('div', { class: 'page-head' },
      h('div', {}, h('h1', {}, 'Брандмауэр'),
        h('p', {}, 'Какие порты сервера открыты и кому: правила «разрешить / запретить / ограничить», защита от сканирования портов и SYN-флуда, порты-ловушки, блокировка стран и списков угроз на уровне сети. Изменения применяются с подтверждением: если доступ пропадёт, правила вернутся сами.')),
      h('div', { class: 'row' },
        h('a', { class: 'btn ghost', href: '#/docs?p=20-firewall.md' }, icon('book'), 'Как это работает'),
        can('admin') ? h('button', { class: 'btn primary', onclick: () => applyDialog(ctx) }, icon('check'), 'Применить') : null)),
    pendingBanner(st), statusBanner(st),
    tabs(TABS.map(([id, label]) => ({ id, label, badge: id === 'rules' ? String(st.rules_enabled) : '' })), tab, (t) => go(t)), view);
  const R = { overview, rules, guard, stats, analytics, log, connections, outbound, check, settings }[tab] || overview;
  await R(view, ctx);
  return () => destroyAll(charts);
}

// ---------------------------------------------------------------- баннеры и применение
function pendingBanner(st) {
  if (!st.pending) return null;
  const left = h('b', {});
  const tick = () => {
    const s = Math.max(0, Math.round(st.pending.deadline - Date.now() / 1000));
    left.textContent = s + ' с';
    if (s <= 0) { clearInterval(timer); setTimeout(() => go(new URLSearchParams(location.hash.split('?')[1]).get('tab') || 'overview'), 1500); }
  };
  const timer = setInterval(tick, 1000);
  tick();
  return h('div', { class: 'alert warn mb', role: 'status' },
    h('div', { class: 'row', style: { justifyContent: 'space-between', flexWrap: 'wrap', gap: '8px' } },
      h('span', {}, h('b', {}, 'Новые правила ждут подтверждения. '), 'Если доступ к серверу (SSH, панель) сохранился — подтвердите. Без подтверждения через ', left, ' вернутся прежние правила.'),
      can('admin') ? h('span', { class: 'row' },
        h('button', { class: 'btn sm primary', onclick: async () => { await api('/firewall/confirm', { method: 'POST' }); clearInterval(timer); toast('Правила подтверждены', 'good'); go('overview'); } }, icon('check'), 'Подтвердить'),
        h('button', { class: 'btn sm', onclick: async () => { await api('/firewall/rollback', { method: 'POST' }); clearInterval(timer); toast('Возвращены прежние правила', 'info'); go('overview'); } }, icon('history'), 'Вернуть прежние')) : null));
}

function statusBanner(st) {
  if (!st.env.nft) return h('div', { class: 'alert bad mb' }, 'На сервере нет программы nft (пакет nftables) — брандмауэр панели не может работать. Установите: apt install nftables (dnf install nftables).');
  if (st.unapplied) return h('div', { class: 'alert info mb' }, 'Есть сохранённые, но не применённые изменения — нажмите «Применить».');
  if (!st.enabled) return h('div', { class: 'alert info mb' }, 'Брандмауэр панели выключен: порты закрывает только системный брандмауэр (', st.env.ufw.active ? 'ufw активен' : st.env.firewalld.running ? 'firewalld работает' : 'не обнаружен', ') или облако. Включите в «Настройки» → «Брандмауэр панели включён» и нажмите «Применить».');
  return null;
}

async function applyDialog(ctx, cfgOverride) {
  const cfg = cfgOverride || ctx.cfg;
  const body = h('div', {}, loading('Сборка правил…'));
  const btn = h('button', { class: 'btn primary', disabled: true }, icon('check'), 'Применить');
  const m = modal({ title: 'Применить правила брандмауэра', size: 'lg', body, footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Отмена'), btn] });
  let pv;
  try {
    await api('/firewall', { method: 'PUT', body: cfg, silent: true });
    pv = await api('/firewall/preview', { silent: true });
  } catch (e) { mount(body, h('div', { class: 'alert bad' }, e.data?.detail || e.message)); return; }
  const closed = pv.closed || [];
  const confirmSec = cfg.confirm_seconds;
  const msg = h('div', {});
  mount(body,
    h('dl', { class: 'facts' }, h('dt', {}, 'Движок'), h('dd', {}, ENGINE[pv.engine] || pv.engine),
      h('dt', {}, 'Открыты всегда'), h('dd', {}, cfg.anti_lockout ? `TCP ${pv.lockout_ports.join(', ')} (SSH и панель — защита от потери доступа)` : h('span', { class: 'bad-text' }, 'защита от потери доступа выключена')),
      h('dt', {}, 'Подтверждение'), h('dd', {}, cfg.enabled && confirmSec ? `${confirmSec} с — без него вернутся прежние правила` : 'не требуется')),
    (pv.warnings || []).map(w => h('div', { class: 'alert warn small' }, w)),
    closed.length && can('admin') ? h('button', { class: 'btn sm mb', onclick: async () => {
      const add = await api('/firewall/suggest');
      ctx.cfg.rules.push(...add.filter(r => !ctx.cfg.rules.some(x => x.ports === r.ports && x.proto === r.proto && x.action === 'allow' && !x.sources.length)));
      m.close(); applyDialog(ctx);
    } }, icon('plus'), 'Разрешить слушающие порты') : null,
    h('details', { class: 'mt' }, h('summary', {}, 'Правила nftables, которые получит ядро'),
      codeBlock((pv.main || '') + '\n' + (pv.guard || '') + (pv.commands ? '\n# ufw\n' + pv.commands.join('\n') : '') + (pv.rich_rules ? '\n# firewalld\n' + pv.rich_rules.join('\n') : ''), { maxHeight: '360px' })),
    msg);
  btn.disabled = false;
  btn.onclick = async () => {
    btn.disabled = true;
    try {
      const r = await api('/firewall/apply', { method: 'POST', body: { settings: cfg }, silent: true });
      m.close();
      (r.warnings || []).forEach(w => toast(w, 'warn', '', 10000));
      toast(r.confirm_by ? 'Правила применены — подтвердите в течение ' + Math.round(r.confirm_by - Date.now() / 1000) + ' с' : 'Правила применены', 'good');
      refreshState();
      go(new URLSearchParams(location.hash.split('?')[1]).get('tab') || 'overview');
    } catch (e) { btn.disabled = false; mount(msg, h('div', { class: 'alert bad mt' }, h('pre', { class: 'pre-wrap' }, e.data?.detail || e.message))); }
  };
}

async function saveCfg(ctx, msg = 'Сохранено — нажмите «Применить», чтобы правила попали в ядро') {
  await api('/firewall', { method: 'PUT', body: ctx.cfg });
  toast(msg, 'good');
}

// ---------------------------------------------------------------- обзор
async function overview(view, ctx) {
  const { st, charts } = ctx;
  mount(view, loading());
  const per = periodPicker('fw', '24', () => overview(view, ctx));
  const [ports, sts] = await Promise.all([api('/firewall/ports'), api('/firewall/stats', { query: periodQuery(per.hours) })]);
  const open = ports.filter(p => p.verdict === 'accept').length;
  const closed = ports.filter(p => ['drop', 'reject'].includes(p.verdict)).length;
  const drops = Object.values(sts.series.drops).reduce((a, arr) => a + arr.reduce((x, y) => x + y, 0), 0);
  const tags = Object.keys(sts.series.drops).sort();
  const cc = chartCard('Отброшено пакетов', { sub: `за ${stepLabel(sts.series.step)}, по причинам (журнал ядра, с ограничением частоты)` });
  mount(view,
    h('div', { class: 'row mb', style: { justifyContent: 'space-between', flexWrap: 'wrap' } }, per.el,
      h('span', { class: 'muted small' }, st.last_apply.ts ? `Применено ${fmtAgo(st.last_apply.ts)} (${st.last_apply.user})` : 'Ещё не применялся')),
    h('div', { class: 'grid kpi5' },
      kpi('Состояние', st.enabled ? 'включён' : 'выключен', { foot: ENGINE[st.engine] || st.engine, cls: st.enabled ? 'good' : 'warn' }),
      kpi('Правил', `${st.rules_enabled} из ${st.rules}`, { foot: `по умолчанию входящие: ${{ drop: 'запрещены', reject: 'отклоняются', accept: 'разрешены' }[st.default_in]}` }),
      kpi('Открыто портов', String(open), { foot: `закрыто: ${closed}, локальных: ${ports.filter(p => p.verdict === 'local').length}` }),
      kpi('Отброшено', fmtInt(drops), { foot: 'пакетов за период (по журналу)', cls: drops ? 'bad' : '' }),
      kpi('Пойманы ловушками', fmtInt(st.honey_caught.length), { foot: 'адресов сейчас в наборе', cls: st.honey_caught.length ? 'warn' : '' })),
    h('div', { class: 'grid split mt' },
      card('Карта портов', portMap(ports, ctx), { sub: 'что сервер слушает и что брандмауэр сделает с соединением из интернета; щелчок по порту — действия' }),
      quickCard(ctx)),
    cc.el,
    h('div', { class: 'grid g3 mt' },
      card('Источники', hbars(sts.tops.sources.slice(0, 10).map(r => ({ label: r.key, value: r.n, extra: r.country || '' })), { labelFmt: (x) => ipLink(x) }), { sub: 'больше всего отброшенных пакетов' }),
      card('Порты', hbars(sts.tops.ports.slice(0, 10).map(r => ({ label: `${r.key}/${(r.proto || '').toLowerCase()}`, value: r.n, extra: `${r.sources} адр.` }))), { sub: 'куда стучались' }),
      card('Причины', hbars(sts.tops.tags.map(r => ({ label: tagTitle(r.key), value: r.n, extra: `${r.sources} адр.` }))), { sub: 'какое правило отбросило' })),
    st.env.docker ? dockerCard(ctx) : null,
    st.honey_caught.length ? card('Пойманы портами-ловушками', table([
      { title: 'Адрес', render: (r) => ipLink(r.ip) }, { title: 'Заблокирован ещё', render: (r) => r.expires ? fmtDurS(r.expires) : '—' },
    ], st.honey_caught.slice(0, 50)), { cls: 'mt', flush: true, sub: 'обращение к порту-ловушке — признак сканера; адрес отрезан от всех портов' }) : null);
  const ch = timeChart(cc.canvas, tags.map((t, i) => ({ key: t, label: tagTitle(t), color: seriesColor(i), fill: true })),
    { type: 'bar', stacked: true, yFmt: fmtInt, int: true, legendEl: cc.legendEl, seconds: false, xFmt: xFmt(sts.series.step) });
  setData(ch, sts.series.ts, tags.map(t => sts.series.drops[t]));
  charts.push(ch);
}

const fmtDurS = (s) => s < 3600 ? Math.round(s / 60) + ' мин' : s < 86400 ? (s / 3600).toFixed(1) + ' ч' : (s / 86400).toFixed(1) + ' сут';

function portMap(ports, ctx) {
  if (!ports.length) return empty('Нет данных', 'Не удалось получить список слушающих портов (ss)', null, 'globe');
  const pub = ports.filter(p => p.verdict !== 'local');
  const loc = ports.filter(p => p.verdict === 'local');
  const tile = (p) => {
    const [label, kind] = VERDICT[p.verdict] || [p.verdict, ''];
    return h('button', { class: `port-tile v-${p.verdict}`, title: p.reason, onclick: () => portActions(p, ctx) },
      h('div', { class: 'row', style: { justifyContent: 'space-between' } }, h('span', { class: 'pn' }, `${p.port}/${p.proto}`), badge(p.verdict === 'external' ? label + (ctx.st.engine || '') : label, kind)),
      h('div', { class: 'small ellipsis' }, p.service || p.process || '—'),
      h('div', { class: 'small muted ellipsis' }, p.reason));
  };
  return h('div', {},
    h('div', { class: 'portmap' }, pub.map(tile)),
    loc.length ? h('details', { class: 'mt' }, h('summary', { class: 'small muted' }, `Только локальные (${loc.length}) — снаружи недоступны в любом случае`),
      h('div', { class: 'portmap mt' }, loc.map(tile))) : null);
}

function portActions(p, ctx) {
  const m = modal({ title: `Порт ${p.port}/${p.proto}${p.service ? ' — ' + p.service : ''}`, body: h('div', {},
    h('dl', { class: 'facts' }, h('dt', {}, 'Программа'), h('dd', {}, p.process ? `${p.process} (pid ${p.pid})` : '—'),
      h('dt', {}, 'Адрес'), h('dd', {}, p.addr || '—'), h('dt', {}, 'Сейчас'), h('dd', {}, `${(VERDICT[p.verdict] || [p.verdict])[0]} — ${p.reason}`)),
    can('admin') && p.verdict !== 'local' ? h('div', { class: 'row mt' },
      h('button', { class: 'btn sm', onclick: () => { m.close(); quick(ctx, { kind: 'open', ports: String(p.port), proto: p.proto, name: p.service || p.process }); } }, icon('check'), 'Открыть для всех'),
      h('button', { class: 'btn sm', onclick: () => { m.close(); ruleEditor(ctx, { name: (p.service || p.process || 'Порт ' + p.port) + ': только офис', ports: String(p.port), proto: p.proto, sources: [] }); } }, icon('lock'), 'Открыть для адресов…'),
      h('button', { class: 'btn sm danger', onclick: () => { m.close(); quick(ctx, { kind: 'close', ports: String(p.port), proto: p.proto, name: 'Закрыть ' + (p.service || p.port) }); } }, icon('ban'), 'Закрыть')) : null),
  footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Закрыть')] });
}

async function quick(ctx, body) {
  if (!await confirmDlg(`${body.kind === 'close' ? 'Закрыть' : body.kind === 'allow_ip' ? 'Разрешить адрес' : 'Открыть'} ${body.ports || body.ip} и сразу применить? Правило встанет первым в списке.`)) return;
  try {
    const r = await api('/firewall/quick', { method: 'POST', body, silent: true });
    (r.warnings || []).forEach(w => toast(w, 'warn', '', 10000));
    toast('Применено — подтвердите правила в баннере сверху', 'good');
    go('overview');
  } catch (e) { toast(e.data?.detail || e.message, 'bad', 'Не применено', 12000); }
}

function quickCard(ctx) {
  if (!can('admin')) return card('Быстрые действия', h('p', { class: 'muted small' }, 'Доступно администратору'));
  const port = h('input', { type: 'text', placeholder: '8080 или 3000-3010', 'aria-label': 'Порт' });
  const proto = h('select', { 'aria-label': 'Протокол' }, ['tcp', 'udp', 'tcp+udp'].map(x => h('option', { value: x }, PROTO[x])));
  const src = h('input', { type: 'text', placeholder: 'все (или 203.0.113.0/24)', 'aria-label': 'Откуда' });
  const ip = h('input', { type: 'text', placeholder: '203.0.113.10', 'aria-label': 'Адрес' });
  const hours = h('select', { 'aria-label': 'Срок' }, [['1', '1 час'], ['8', '8 часов'], ['24', 'сутки'], ['168', 'неделя'], ['', 'бессрочно']].map(([v, l]) => h('option', { value: v, selected: v === '8' }, l)));
  return card('Быстрые действия', h('div', { class: 'col' },
    h('div', { class: 'field' }, h('label', {}, 'Порт'), h('div', { class: 'row' }, port, proto)),
    h('div', { class: 'field' }, h('label', {}, 'Откуда'), src),
    h('div', { class: 'row' },
      h('button', { class: 'btn sm', onclick: () => port.value.trim() && quick(ctx, { kind: 'open', ports: port.value.trim(), proto: proto.value, sources: src.value.split(/[\s,]+/).filter(Boolean) }) }, icon('check'), 'Открыть'),
      h('button', { class: 'btn sm', onclick: () => port.value.trim() && quick(ctx, { kind: 'close', ports: port.value.trim(), proto: proto.value }) }, icon('ban'), 'Закрыть')),
    h('hr', {}),
    h('div', { class: 'field' }, h('label', {}, 'Пустить адрес ко всем портам'), h('div', { class: 'row' }, ip, hours)),
    h('button', { class: 'btn sm', onclick: () => ip.value.trim() && quick(ctx, { kind: 'allow_ip', ip: ip.value.trim(), hours: hours.value ? Number(hours.value) : null }) }, icon('plus'), 'Разрешить'),
    h('div', { class: 'small muted' }, 'Временное правило удалится само по истечении срока.')),
  { sub: 'правило добавляется первым и применяется сразу (с подтверждением)' });
}

// ---------------------------------------------------------------- правила
function ruleSummary(r) {
  const src = [...(r.sources || []), ...(r.countries || []).map(c => 'страна ' + c), r.source_set ? { trusted: 'доверенные', bans: 'заблокированные', feeds: 'списки угроз' }[r.source_set] : null].filter(Boolean);
  const parts = [];
  parts.push(r.direction === 'out' ? 'исходящие' : 'входящие');
  parts.push(PROTO[r.proto] + (r.ports && !['icmp', 'any'].includes(r.proto) ? ' ' + r.ports : ''));
  parts.push(src.length ? 'от ' + src.slice(0, 4).join(', ') + (src.length > 4 ? ` и ещё ${src.length - 4}` : '') : 'от всех');
  if (r.dests && r.dests.length) parts.push('на ' + r.dests.join(', '));
  if (r.iface) parts.push('интерфейс ' + r.iface);
  if (r.action === 'limit') parts.push(`не чаще ${r.rate} новых соединений в ${{ second: 'секунду', minute: 'минуту', hour: 'час' }[r.per]} с адреса`);
  if ((r.days || []).length || r.time_from || r.time_to) {
    parts.push('по расписанию: ' + [(r.days || []).length ? r.days.map(d => DAYS[d]).join(', ') : 'каждый день',
      r.time_from || r.time_to ? `${r.time_from || '00:00'}–${r.time_to || '24:00'}` : ''].filter(Boolean).join(' '));
  }
  return parts.join(' · ');
}

async function rules(view, ctx) {
  const { cfg, st } = ctx;
  const counters = await api('/firewall/stats', { query: periodQuery(24) }).catch(() => null);
  const hits = {};
  if (counters) for (const k of Object.keys(counters.series.counters)) if (k.startsWith('m:r_')) hits[k.slice(4)] = counters.series.counters[k];
  const live = {};
  if (counters) for (const c of counters.counters) if (c.key.startsWith('m:r_')) live[c.key.slice(4)] = c;
  const list = h('div', { class: 'fw-rules' });
  const ro = !can('admin');
  let dirty = false;
  const status = h('span', {});
  const markDirty = () => { dirty = true; mount(status, badge('есть несохранённые изменения', 'warn')); };
  const draw = () => {
    if (!cfg.rules.length) {
      mount(list, empty('Правил нет', cfg.default_in === 'accept' ? 'Входящие разрешены политикой по умолчанию' : 'Снаружи открыты только SSH и панель (защита от потери доступа). Добавьте правила для сайтов и других служб — или кнопкой «Разрешить слушающие порты».', null, 'shield'));
      return;
    }
    mount(list, cfg.rules.map((r, i) => {
      const [aLabel, aKind] = ACTION[r.action];
      const expired = r.expires && r.expires < Date.now() / 1000;
      return h('div', { class: 'fw-rule' + (r.enabled ? '' : ' off') },
        h('div', { class: 'fw-order' }, h('span', { class: 'muted small' }, String(i + 1)),
          ro ? null : h('button', { class: 'btn icon sm ghost', title: 'Выше', 'aria-label': `Правило ${i + 1} выше`, disabled: i === 0, onclick: () => { [cfg.rules[i - 1], cfg.rules[i]] = [cfg.rules[i], cfg.rules[i - 1]]; markDirty(); draw(); } }, '↑'),
          ro ? null : h('button', { class: 'btn icon sm ghost', title: 'Ниже', 'aria-label': `Правило ${i + 1} ниже`, disabled: i === cfg.rules.length - 1, onclick: () => { [cfg.rules[i + 1], cfg.rules[i]] = [cfg.rules[i], cfg.rules[i + 1]]; markDirty(); draw(); } }, '↓')),
        h('label', { class: 'switch', title: r.enabled ? 'Выключить' : 'Включить' }, h('input', { type: 'checkbox', checked: r.enabled, disabled: ro, 'aria-label': `Правило «${r.name || i + 1}» включено`,
          onchange: (e) => { r.enabled = e.target.checked; markDirty(); draw(); } }), h('span', { class: 'track' })),
        h('div', { class: 'fw-body' },
          h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, badge(aLabel, aKind), h('b', {}, r.name || 'Без названия'),
            r.log ? badge('журнал', 'info') : null, r.expires ? badge(expired ? 'истекло' : 'до ' + fmtDate(r.expires), expired ? 'bad' : 'warn') : null),
          h('div', { class: 'small muted' }, ruleSummary(r)), r.comment ? h('div', { class: 'small' }, r.comment) : null),
        h('div', { class: 'fw-hits' }, hits[r.id] ? sparkline(hits[r.id].slice(-96), { color: css(r.action === 'allow' ? '--s3' : '--s8'), w: 90, hgt: 24 }) : null,
          h('div', { class: 'small muted num' }, live[r.id] ? `${fmtInt(live[r.id].packets)} пак. · ${fmtBytes(live[r.id].bytes)}` : '—')),
        ro ? null : h('div', { class: 'row', style: { gap: '4px' } },
          h('button', { class: 'btn icon sm', title: 'Изменить', onclick: () => ruleEditor(ctx, r, (nr) => { cfg.rules[i] = nr; markDirty(); draw(); }) }, icon('edit')),
          h('button', { class: 'btn icon sm', title: 'Копия', 'aria-label': 'Копировать правило', onclick: () => { cfg.rules.splice(i + 1, 0, { ...structuredClone(r), id: '', name: r.name + ' (копия)' }); markDirty(); draw(); } }, icon('copy')),
          h('button', { class: 'btn icon sm', title: 'Удалить', onclick: () => { cfg.rules.splice(i, 1); markDirty(); draw(); } }, icon('trash'))));
    }));
  };
  const policy = { drop: 'запрещены (пакет молча отбрасывается)', reject: 'отклоняются (отправитель сразу узнаёт об отказе)', accept: 'разрешены' }[cfg.default_in];
  mount(view,
    h('div', { class: 'toolbar' },
      ro ? null : h('button', { class: 'btn primary sm', onclick: () => ruleEditor(ctx, null, (nr) => { cfg.rules.push(nr); markDirty(); draw(); }) }, icon('plus'), 'Добавить правило'),
      ro ? null : presetMenu(ctx, (nr) => { cfg.rules.push(nr); markDirty(); draw(); }),
      ro ? null : h('button', { class: 'btn sm', onclick: async () => {
        const add = await api('/firewall/suggest');
        const fresh = add.filter(r => !cfg.rules.some(x => x.ports === r.ports && x.proto === r.proto && x.action === 'allow'));
        if (!fresh.length) { toast('Все слушающие порты уже разрешены', 'info'); return; }
        cfg.rules.push(...fresh); markDirty(); draw(); toast(`Добавлено правил: ${fresh.length}`, 'good');
      } }, icon('list'), 'Разрешить слушающие порты'),
      h('button', { class: 'btn sm', onclick: () => versionsDialog(ctx) }, icon('history'), 'История применений'),
      h('span', { style: { flex: 1 } }), status,
      ro ? null : h('button', { class: 'btn sm', onclick: async () => { await saveCfg(ctx); dirty = false; mount(status, badge('сохранено', 'good')); } }, 'Сохранить'),
      ro ? null : h('button', { class: 'btn sm primary', onclick: () => applyDialog(ctx) }, icon('check'), 'Сохранить и применить')),
    h('div', { class: 'alert info small mb' }, 'Правила проверяются сверху вниз, срабатывает первое подходящее. ',
      cfg.anti_lockout ? `SSH (${st.ssh_ports.join(', ')}) и панель (${st.panel_ports.join(', ')}) открыты всегда — защита от потери доступа. ` : h('b', {}, 'Защита от потери доступа выключена! '),
      'Ответы на исходящие соединения и уже установленные соединения пропускаются автоматически.'),
    list,
    h('div', { class: 'fw-rule policy' }, h('div', { class: 'fw-order' }, h('span', { class: 'muted small' }, '∞')), h('span', {}),
      h('div', { class: 'fw-body' }, h('b', {}, 'Всё остальное'), h('div', { class: 'small muted' }, `входящие ${policy}; исходящие — ${{ accept: 'разрешены', drop: 'запрещены' }[cfg.default_out] || cfg.default_out}`)),
      h('div', {}), can('admin') ? h('a', { class: 'btn sm', href: '#/firewall?tab=settings' }, icon('gear'), 'Политика') : null));
  draw();
  const before = (e) => { if (dirty) { e.preventDefault(); e.returnValue = ''; } };
  window.addEventListener('beforeunload', before);
  ctx.charts.push({ destroy: () => window.removeEventListener('beforeunload', before) });
}

function presetMenu(ctx, onAdd) {
  const sel = h('select', { 'aria-label': 'Готовое правило', onchange: () => {
    const name = sel.value;
    if (!name) return;
    sel.value = '';
    ruleEditor(ctx, { name, ports: ctx.presets[name], proto: ['DNS', 'NTP', 'SNMP', 'WireGuard', 'OpenVPN'].includes(name) ? 'udp' : name === 'HTTP/3 (QUIC)' ? 'udp' : name === 'DNS' ? 'tcp+udp' : 'tcp' }, onAdd);
  } }, h('option', { value: '' }, 'Готовое правило…'), Object.keys(ctx.presets).map(k => h('option', { value: k }, `${k} (${ctx.presets[k]})`)));
  return sel;
}

function ruleEditor(ctx, rule, onSave) {
  const fields = model('firewall_rule').filter(f => f.key !== 'id');
  const obj = { ...defaults(fields), ...(rule ? structuredClone(rule) : {}) };
  const isNew = !rule || !rule.id;
  const box = h('div', {});
  const pv = h('div', { class: 'small muted mt' });
  let errors = {};
  const draw = () => {
    mount(box);
    renderFields(box, fields, obj, { root: obj, advanced: true, errors, onChange: () => mount(pv, 'Правило: ', ruleSummary(obj)), rerender: draw });
    mount(pv, 'Правило: ', ruleSummary(obj));
  };
  draw();
  const m = modal({ title: isNew ? 'Новое правило' : `Правило «${rule.name}»`, size: 'lg', body: h('div', {}, box, pv),
    footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Отмена'),
      h('button', { class: 'btn primary', onclick: async () => {
        try {
          const res = await api('/firewall/rules/validate', { method: 'POST', body: obj });
          if (onSave) onSave(res);
          else { ctx.cfg.rules.push(res); await saveCfg(ctx); go('rules'); }
          m.close();
        } catch (e) { errors = errorsToMap(e); draw(); }
      } }, icon('check'), isNew ? 'Добавить' : 'Готово')] });
}

// ---------------------------------------------------------------- защита (таблица nm_guard)
async function guard(view, ctx) {
  const st = ctx.st;
  const fields = model('firewall').filter(f => f.tab === 'guard');
  mount(view, h('div', { class: 'grid split' },
    settingsCard(ctx, fields, 'Защита от сканирования, флуда и подмены адресов', 'работает при любом движке (своя таблица nftables перед остальными правилами)'),
    h('div', {},
      card('Что включено', h('ul', { class: 'checklist' }, [
        [ctx.cfg.bans_to_firewall, 'Блокировки IP панели — на всех портах'], [ctx.cfg.feeds_to_firewall, 'Списки угроз — на всех портах'],
        [ctx.cfg.block_countries.length > 0, ctx.cfg.block_countries.length ? 'Запрещены страны: ' + ctx.cfg.block_countries.join(', ') : 'Страны не запрещены'],
        [!!ctx.cfg.honeyports, 'Порты-ловушки: ' + (ctx.cfg.honeyports || 'нет')], [ctx.cfg.syn_rate > 0, ctx.cfg.syn_rate ? `SYN-флуд: не более ${ctx.cfg.syn_rate} новых TCP-соединений в секунду с адреса` : 'SYN-флуд не ограничен'],
        [ctx.cfg.conn_limit > 0, ctx.cfg.conn_limit ? `Не более ${ctx.cfg.conn_limit} одновременных соединений с адреса` : 'Число соединений не ограничено'],
        [ctx.cfg.portscan_ports > 0, ctx.cfg.portscan_ports ? `Сканирование: ${ctx.cfg.portscan_ports} закрытых портов за минуту — блокировка на ${ctx.cfg.portscan_ban_minutes} мин` : 'Сканирование портов не блокируется'],
        [ctx.cfg.drop_invalid, 'Некорректные пакеты и невозможные TCP-флаги отбрасываются'], [ctx.cfg.rpfilter, 'Пакеты с подменённым обратным адресом отбрасываются'],
      ].map(([ok, t]) => h('li', { class: ok ? 'ok' : 'no' }, icon(ok ? 'check' : 'x'), t)))),
      card('Пойманы ловушками', st.honey_caught.length ? table([{ title: 'Адрес', render: (r) => ipLink(r.ip) }, { title: 'Ещё', render: (r) => r.expires ? fmtDurS(r.expires) : '—' }], st.honey_caught.slice(0, 100))
        : h('p', { class: 'muted small' }, 'Пока никого'), { cls: 'mt', flush: !!st.honey_caught.length }))));
}

function settingsCard(ctx, fields, title, sub) {
  const box = h('div', {});
  const status = h('span', {});
  let errors = {};
  const ro = !can('admin');
  const draw = () => { mount(box); renderFields(box, fields, ctx.cfg, { root: ctx.cfg, advanced: true, errors, onChange: () => mount(status, badge('не сохранено', 'warn')), rerender: draw }); };
  draw();
  return card(title, h('div', {}, box, ro ? null : h('div', { class: 'row mt' }, status, h('span', { style: { flex: 1 } }),
    h('button', { class: 'btn', onclick: async () => { try { await saveCfg(ctx); errors = {}; mount(status, badge('сохранено', 'good')); draw(); } catch (e) { errors = errorsToMap(e); draw(); } } }, 'Сохранить'),
    h('button', { class: 'btn primary', onclick: () => applyDialog(ctx) }, icon('check'), 'Применить'))), { sub });
}

// ---------------------------------------------------------------- настройки
async function settings(view, ctx) {
  const st = ctx.st;
  const env = st.env;
  mount(view, h('div', { class: 'grid split' },
    h('div', {},
      settingsCard(ctx, model('firewall').filter(f => f.tab === 'main' && f.key !== 'rules'), 'Брандмауэр и политика', 'применяются кнопкой «Применить» — с подтверждением'),
      settingsCard(ctx, model('firewall').filter(f => f.tab === 'log'), 'Журнал и статистика', 'отброшенные пакеты пишутся в журнал ядра с ограничением частоты')),
    h('div', {},
      card('Сервер', h('dl', { class: 'facts' },
        h('dt', {}, 'nftables'), h('dd', {}, svcState(env.nft, env.nft ? 'есть' : 'нет программы nft')),
        h('dt', {}, 'ufw'), h('dd', {}, env.ufw.installed ? svcState(env.ufw.active ? true : null, env.ufw.active ? 'активен' : 'установлен, неактивен') : 'нет'),
        h('dt', {}, 'firewalld'), h('dd', {}, env.firewalld.installed ? svcState(env.firewalld.running ? true : null, env.firewalld.running ? 'работает' : 'установлен, не запущен') : 'нет'),
        h('dt', {}, 'Docker'), h('dd', {}, env.docker ? 'есть — транзит не запрещайте' : 'нет'),
        h('dt', {}, 'Движок панели'), h('dd', {}, ENGINE[st.engine] || st.engine, st.engine_setting === 'auto' ? h('span', { class: 'muted small' }, ' (выбран автоматически)') : null),
        h('dt', {}, 'Таблицы панели в ядре'), h('dd', {}, st.guard_loaded ? badge('nm_guard', 'good') : badge('nm_guard нет', ''), ' ', st.engine === 'nftables' ? (st.main_loaded ? badge('nginx_manager', 'good') : badge('nginx_manager нет', '')) : null),
        h('dt', {}, 'Журнал ядра'), h('dd', {}, st.kmsg ? 'читается (/dev/kmsg)' : 'не читается — статистика отброшенных недоступна'))),
      card('Как выбирается движок', h('div', { class: 'small' },
        h('p', {}, 'Если работает firewalld — правила пишутся в него (rich rules), если активен ufw — в ufw (с пометкой «nm:»), иначе панель ведёт собственную таблицу nftables с политикой по умолчанию.'),
        h('p', {}, 'Защита (ловушки, флуд, страны, блокировки) всегда работает отдельной таблицей nftables, перед правилами любого движка.')), { cls: 'mt' }))));
}

// ---------------------------------------------------------------- статистика
async function stats(view, ctx) {
  const { charts } = ctx;
  mount(view, loading());
  const per = periodPicker('fw-stats', '24', () => stats(view, ctx));
  const d = await api('/firewall/stats', { query: periodQuery(per.hours) });
  destroyAll(charts);
  const s = d.series;
  const guardKeys = Object.keys(s.counters).filter(k => k.startsWith('g:'));
  const ruleKeys = Object.keys(s.counters).filter(k => k.startsWith('m:r_'));
  const titles = Object.fromEntries(d.counters.map(c => [c.key, c.title]));
  const c1 = chartCard('Защита: отброшено пакетов', { sub: `счётчики таблицы nm_guard, за ${stepLabel(s.step)}` });
  const c2 = chartCard('Правила: совпало пакетов', { sub: `счётчики правил, за ${stepLabel(s.step)}` });
  const c3 = chartCard('Политика по умолчанию и защита доступа', { sub: 'пакетов за интервал' });
  mount(view, h('div', { class: 'row mb' }, per.el), h('div', { class: 'grid g2' }, c1.el, c2.el), c3.el,
    card('Счётчики сейчас', table([
      { title: 'Счётчик', render: (r) => r.title }, { title: 'Таблица', render: (r) => r.key.startsWith('g:') ? 'nm_guard' : 'nginx_manager' },
      { title: 'Пакетов', num: true, render: (r) => fmtInt(r.packets) }, { title: 'Объём', num: true, render: (r) => fmtBytes(r.bytes) },
      { title: 'За период', render: (r) => s.counters[r.key] ? sparkline(s.counters[r.key], { w: 120, hgt: 22 }) : '—' },
    ], d.counters), { cls: 'mt', flush: true, sub: 'с момента последнего применения правил (пересоздание таблицы обнуляет счётчики)' }));
  const mk = (cc, keys) => {
    const ch = timeChart(cc.canvas, keys.map((k, i) => ({ key: k, label: titles[k] || k, color: seriesColor(i), fill: false })), { yFmt: fmtInt, int: true, legendEl: cc.legendEl, seconds: false, xFmt: xFmt(s.step) });
    setData(ch, s.ts, keys.map(k => s.counters[k]));
    charts.push(ch);
  };
  mk(c1, guardKeys);
  mk(c2, ruleKeys.slice(0, 8));
  mk(c3, ['m:policy', 'm:antilock', 'm:essential'].filter(k => s.counters[k]));
}

// ---------------------------------------------------------------- аналитика
async function analytics(view, ctx) {
  const { charts } = ctx;
  mount(view, loading());
  const per = periodPicker('fw-an', '168', () => analytics(view, ctx));
  const d = await api('/firewall/stats', { query: periodQuery(per.hours) });
  destroyAll(charts);
  const t = d.tops;
  const total = t.tags.reduce((a, r) => a + r.n, 0);
  const uniq = new Set(t.sources.map(r => r.key)).size;
  const tags = Object.keys(d.series.drops);
  const cc = chartCard('Отброшено по причинам', { sub: `за ${stepLabel(d.series.step)}` });
  const pc = chartCard('Популярные цели (порты)', { legend: false });
  mount(view, h('div', { class: 'row mb' }, per.el),
    h('div', { class: 'grid kpi5' },
      kpi('Отброшено', fmtInt(total), { foot: 'пакетов (по журналу)' }), kpi('Источников', fmtInt(uniq), { foot: 'в топе за период' }),
      kpi('Сканеров', fmtInt(t.scanners.length), { foot: '5 и более разных портов', cls: t.scanners.length ? 'warn' : '' }),
      kpi('Стран', fmtInt(t.countries.length), { foot: 'откуда стучались' }),
      kpi('Главная причина', t.tags[0] && total ? Math.round(t.tags[0].n / total * 100) + '%' : '—', { foot: t.tags[0] ? tagTitle(t.tags[0].key) : '' })),
    cc.el,
    h('div', { class: 'grid g2 mt' },
      card('Сканеры портов', t.scanners.length ? table([
        { title: 'Адрес', render: (r) => ipLink(r.key) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
        { title: 'Портов', num: true, render: (r) => fmtInt(r.ports) }, { title: 'Пакетов', num: true, render: (r) => fmtInt(r.n) },
      ], t.scanners) : h('p', { class: 'muted small' }, 'Не замечены'), { flush: !!t.scanners.length, sub: 'перебирали 5 и более закрытых портов' }),
      pc.el),
    h('div', { class: 'grid g3 mt' },
      card('Источники', hbars(t.sources.map(r => ({ label: r.key, value: r.n, extra: r.country || '' })), { labelFmt: (x) => ipLink(x) })),
      card('Страны', hbars(t.countries.map(r => ({ label: r.key, value: r.n, extra: `${r.sources} адр.` })))),
      card('Причины', hbars(t.tags.map(r => ({ label: tagTitle(r.key), value: r.n }))))),
    card('Когда стучатся', dowHeatmap(t.heatmap, 'отброшенные пакеты'), { cls: 'mt', sub: 'день недели × час (время браузера)' }));
  const ch = timeChart(cc.canvas, tags.map((k, i) => ({ key: k, label: tagTitle(k), color: seriesColor(i), fill: true })), { type: 'bar', stacked: true, yFmt: fmtInt, int: true, legendEl: cc.legendEl, seconds: false, xFmt: xFmt(d.series.step) });
  setData(ch, d.series.ts, tags.map(k => d.series.drops[k]));
  charts.push(ch);
  const { barChart } = await import('../charts.js');
  charts.push(barChart(pc.canvas, t.ports.slice(0, 12).map(r => `${r.key}/${(r.proto || '').toLowerCase()}`), t.ports.slice(0, 12).map(r => r.n), { fmt: fmtInt, int: true, color: seriesColor(1) }));
}

// ---------------------------------------------------------------- журнал
async function log(view, ctx) {
  const p = ctx.c.params || {};
  const src = h('input', { type: 'search', placeholder: 'Адрес', value: p.src || '', 'aria-label': 'Адрес' });
  const port = h('input', { type: 'search', placeholder: 'Порт', value: p.port || '', 'aria-label': 'Порт', style: { width: '90px' } });
  const tag = h('select', { 'aria-label': 'Причина' }, h('option', { value: '' }, 'Все причины'), Object.entries(TAG_TITLES).map(([k, v]) => h('option', { value: k, selected: p.tag === k }, v)));
  const per = periodPicker('fw-log', '24', () => load());
  const box = h('div', {}, loading());
  const load = async () => {
    mount(box, loading());
    const rows = await api('/firewall/drops', { query: { ...periodQuery(Number(localStorage.getItem('nm-period-fw-log') || 24)), src: src.value.trim(), port: Number(port.value) || 0, tag: tag.value, limit: 2000 } });
    mount(box, table([
      { title: 'Минута', render: (r) => fmtDate(r.ts) }, { title: 'Адрес', render: (r) => ipLink(r.src) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
      { title: 'Порт', render: (r) => r.dport ? `${r.dport}/${(r.proto || '').toLowerCase()}` : (r.proto || '—') }, { title: 'Причина', render: (r) => tagTitle(r.tag) },
      { title: 'Пакетов', num: true, render: (r) => fmtInt(r.n) },
    ], rows, { empty: ctx.cfg.log_dropped ? 'За период ничего не отброшено' : 'Журнал отброшенных пакетов выключен (Настройки → Журнал и статистика)' }));
  };
  [src, port].forEach(i => i.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); }));
  tag.addEventListener('change', load);
  mount(view, h('div', { class: 'toolbar' }, per.el, src, port, tag, h('button', { class: 'btn sm', onclick: load }, icon('search'), 'Показать')),
    h('p', { class: 'small muted' }, 'Отброшенные пакеты из журнала ядра, сгруппированные по минутам. Частота записи ограничена (Настройки → «Записей в секунду»), при флуде видна только часть пакетов — полные числа в «Статистике».'), box);
  load();
}

// ---------------------------------------------------------------- соединения
async function connections(view) {
  const box = h('div', {}, loading());
  const load = async () => {
    const d = await api('/firewall/connections');
    mount(box, h('div', { class: 'grid split' },
      card(`По адресам (${d.groups.length})`, filterable(d.groups, [
        { title: 'Адрес', render: (r) => ipLink(r.ip) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
        { title: 'Соединений', num: true, render: (r) => fmtInt(r.n) }, { title: 'Локальные порты', render: (r) => r.ports.join(', ') },
        { title: 'Программы', render: (r) => r.processes.join(', ') || '—' },
      ], ['ip', 'country'], { placeholder: 'Адрес или страна' }), { flush: true, sub: `установленных соединений: ${fmtInt(d.total)}` }),
      card('Все', filterable(d.items, [
        { title: 'Протокол', render: (r) => r.proto }, { title: 'Локально', render: (r) => `${r.local}:${r.lport}` },
        { title: 'Удалённо', render: (r) => h('span', {}, ipLink(r.remote), `:${r.rport}`) }, { title: 'Программа', render: (r) => r.process || '—' },
      ], ['remote', 'process', 'lport'], { placeholder: 'Адрес, порт, программа' }), { flush: true })));
  };
  mount(view, h('div', { class: 'toolbar' }, h('button', { class: 'btn sm', onclick: () => { mount(box, loading()); load(); } }, icon('refresh'), 'Обновить'),
    h('span', { class: 'muted small' }, 'Снимок установленных соединений (ss); соединение с адреса, который сейчас блокируется, уже установлено раньше')), box);
  load();
}

// ---------------------------------------------------------------- история применённых правил
async function versionsDialog(ctx) {
  const body = h('div', {}, loading());
  const m = modal({ title: 'История применений правил', size: 'lg', body, footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Закрыть')] });
  const list = await api('/firewall/versions');
  const detail = h('div', { class: 'mt' });
  const show = async (v) => {
    const d = await api(`/firewall/versions/${v.id}`);
    const x = d.diff;
    const li = (title, xs, kind) => xs.length ? h('div', { class: 'small mb' }, h('b', {}, title + ': '), h('span', { class: kind }, xs.join(', '))) : null;
    mount(detail, card(`Версия №${v.id} от ${fmtDate(v.ts)}`,
      h('div', {},
        h('p', { class: 'small muted' }, 'Чем версия отличается от сохранённых сейчас настроек:'),
        x.removed.length + x.added.length + x.changed.length + x.fields.length || x.order ? [
          li('Правила, которых сейчас нет (вернутся)', x.removed, 'good-text'),
          li('Правила, которых в версии не было (исчезнут)', x.added, 'bad-text'),
          li('Правила, изменённые после версии', x.changed, ''),
          x.order ? h('div', { class: 'small mb' }, 'Порядок правил был другим') : null,
          li('Настройки', x.fields, '')] : h('p', { class: 'small good-text' }, 'Совпадает с сохранёнными настройками'),
        h('div', { class: 'small muted mb' }, d.settings.rules.map(r => r.name || r.ports || r.id).join(' · ')),
        can('admin') && !v.current ? h('button', { class: 'btn primary sm', onclick: async () => {
          if (!await confirmDlg(`Вернуть правила версии №${v.id}? Применятся с подтверждением: если доступ пропадёт, вернутся нынешние.`, { ok: 'Вернуть' })) return;
          try { await api(`/firewall/versions/${v.id}/restore`, { method: 'POST' }); m.close(); toast('Версия применена — подтвердите её', 'warn'); go('rules'); }
          catch { /* ошибку показал api() */ }
        } }, icon('history'), 'Вернуть эту версию') : null), { cls: 'mt' }));
  };
  mount(body, list.length ? table([
    { title: '№', render: (v) => String(v.id) },
    { title: 'Когда', render: (v) => h('span', { title: fmtDate(v.ts) }, fmtAgo(v.ts)) },
    { title: 'Кто', render: (v) => h('span', { class: 'small' }, v.user, v.note ? h('div', { class: 'muted' }, v.note) : null) },
    { title: 'Правил', num: true, render: (v) => fmtInt(v.rules) },
    { title: '', srTitle: 'Состояние', render: (v) => v.current ? badge('действует', 'good') : v.enabled ? '' : badge('выключен', '') },
    { title: '', srTitle: 'Действия', render: (v) => h('button', { class: 'btn sm', onclick: () => show(v) }, 'Разница') },
  ], list) : empty('Истории пока нет', 'Версия записывается при каждом применении — после подтверждения', null, 'history'), detail);
}

// ---------------------------------------------------------------- Docker: опубликованные порты контейнеров
function dockerCard(ctx) {
  const box = h('div', {}, loading());
  api('/firewall/docker', { silent: true }).then((d) => {
    const V = { accept: ['открыт', 'warn'], drop: ['закрыт снаружи', 'good'], local: ['только localhost', ''] };
    mount(box, h('div', {},
      h('p', { class: 'small' }, d.mode === 'rules' ? 'Порты контейнеров открыты снаружи только по правилам входящих.'
        : h('span', {}, h('b', {}, 'Опубликованные порты контейнеров открыты всем: '), 'Docker пропускает трафик к ним мимо правил входящих. Чтобы закрыть их, включите «Опубликованные порты Docker → Только по правилам входящих» в настройках.'),
      ' ', d.protect ? 'Блокировки IP, списки угроз и запрет стран действуют и на контейнеры.' : h('span', { class: 'warning-text' }, 'Защита (блокировки, списки, страны) на контейнеры не распространяется.')),
      d.ports.length ? table([
        { title: 'Контейнер', render: (x) => h('div', {}, h('b', {}, x.container), h('div', { class: 'small muted' }, x.image)) },
        { title: 'Порт сервера', render: (x) => `${x.host === '0.0.0.0' || x.host === '::' ? '' : x.host + ':'}${x.port}${x.port_to !== x.port ? '-' + x.port_to : ''}/${x.proto}` },
        { title: 'В контейнере', render: (x) => String(x.target) },
        { title: 'Снаружи', render: (x) => h('span', { title: x.reason }, badge(...(V[x.verdict] || [x.verdict, '']))) },
      ], d.ports) : h('p', { class: 'muted small' }, 'Контейнеров с опубликованными портами нет (или нет доступа к docker)')));
  }).catch((e) => mount(box, h('div', { class: 'alert bad' }, e.data?.detail || e.message)));
  return card('Docker', box, { cls: 'mt', sub: 'порты, опубликованные контейнерами (-p), обходят обычные правила входящих' });
}

// ---------------------------------------------------------------- исходящие соединения сервера
async function outbound(view, ctx) {
  const { charts } = ctx;
  mount(view, loading());
  const per = periodPicker('fw-out', '168', () => outbound(view, ctx));
  const d = await api('/firewall/outbound', { query: periodQuery(per.hours) });
  destroyAll(charts);
  const sel = new Set(d.ports.filter(p => !p.allowed && p.n > 0).slice(0, 10).map(p => `${p.dport}/${p.proto}`));
  const addRules = async () => {
    const ports = [...sel].map(k => { const [a, b] = k.split('/'); return [Number(a), b]; });
    if (!ports.length) { toast('Отметьте порты', 'warn'); return; }
    try {
      const r = await api('/firewall/outbound/rules', { method: 'POST', body: { ports } });
      toast(`Добавлено правил: ${r.added.length}. Проверьте их и нажмите «Применить»; затем можно запретить исходящие по умолчанию.`, 'good', '', 9000);
      go('rules');
    } catch { /* ошибку показал api() */ }
  };
  const cc = chartCard('Исходящие соединения', { sub: 'по часам: соединений в замерах и разных адресатов' });
  mount(view, h('div', { class: 'row mb', style: { justifyContent: 'space-between', flexWrap: 'wrap' } }, per.el,
    h('span', { class: 'small muted' }, `Исходящие по умолчанию: ${d.default_out === 'drop' ? 'запрещены' : 'разрешены'}`)),
  !d.watch ? h('div', { class: 'alert info mb' }, 'Сбор исходящих соединений выключен (Настройки → Журнал и статистика).') : null,
  h('div', { class: 'grid kpi5' },
    kpi('Портов', fmtInt(d.ports.length), { foot: `без разрешающего правила: ${d.ports.filter(p => !p.allowed).length}` }),
    kpi('Программ', fmtInt(d.processes.length)), kpi('Адресатов', fmtInt(d.destinations.length) + (d.destinations.length >= 50 ? '+' : '')),
    kpi('Стран', fmtInt(d.countries.length)), kpi('Новых адресатов', fmtInt(d.new.length), { cls: d.new.length ? 'warn' : '', foot: 'впервые за период' })),
  cc.el,
  h('div', { class: 'grid split mt' },
    card('Порты назначения', d.ports.length ? h('div', {}, table([
      { title: '', srTitle: 'Выбрать', render: (p) => can('admin') && !p.allowed ? h('input', { type: 'checkbox', 'aria-label': `Порт ${p.dport}/${p.proto}`, checked: sel.has(`${p.dport}/${p.proto}`), onchange: (e) => { e.target.checked ? sel.add(`${p.dport}/${p.proto}`) : sel.delete(`${p.dport}/${p.proto}`); } }) : null },
      { title: 'Порт', render: (p) => h('span', {}, h('b', {}, `${p.dport}/${p.proto}`), p.name ? h('span', { class: 'muted small' }, ' ' + p.name) : null) },
      { title: 'Программы', render: (p) => h('span', { class: 'small' }, p.processes.join(', ') || '—') },
      { title: 'Адресатов', num: true, render: (p) => fmtInt(p.dsts) }, { title: 'Замеров', num: true, render: (p) => fmtInt(p.n) },
      { title: 'Правило', render: (p) => p.allowed ? badge('разрешён', 'good') : badge('нет правила', d.default_out === 'drop' ? 'bad' : '') },
    ], d.ports), can('admin') ? h('div', { class: 'row mt', style: { padding: '0 12px 12px' } }, h('button', { class: 'btn', onclick: addRules }, icon('plus'), 'Создать разрешающие правила для отмеченных')) : null)
      : empty('Нет данных', 'Исходящие соединения ещё не собраны — замер раз в минуту', null, 'chart'), { flush: !!d.ports.length, sub: 'чтобы запретить исходящие по умолчанию, сначала разрешите нужные порты' }),
    h('div', {},
      card('Программы', hbars(d.processes.map(r => ({ label: r.key || '(неизвестно)', value: r.n, extra: `${r.dsts} адр., ${r.ports} порт.` })))),
      card('Страны', hbars(d.countries.map(r => ({ label: r.key, value: r.n, extra: `${r.dsts} адр.` }))), { cls: 'mt' }))),
  h('div', { class: 'grid g2 mt' },
    card('Адресаты', filterable(d.destinations, [
      { title: 'Адрес', render: (r) => ipLink(r.key) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
      { title: 'Порт', render: (r) => `${r.dport}/${r.proto}` }, { title: 'Программы', render: (r) => h('span', { class: 'small' }, r.processes || '—') },
      { title: 'Последний раз', render: (r) => fmtAgo(r.last) },
    ], ['key', 'processes', 'country'], { placeholder: 'Адрес, программа, страна' }), { flush: true }),
    card('Новые адресаты', d.new.length ? table([
      { title: 'Адрес', render: (r) => ipLink(r.key) }, { title: 'Порт', render: (r) => `${r.dport}/${r.proto}` },
      { title: 'Программа', render: (r) => h('span', { class: 'small' }, r.processes || '—') }, { title: 'Впервые', render: (r) => fmtDate(r.first) },
    ], d.new) : h('p', { class: 'muted small' }, 'Нет — сервер ходит туда же, куда и раньше'), { flush: !!d.new.length, sub: 'неожиданный новый адресат (особенно от веб-сервера или PHP) — повод проверить сервер' })));
  const ch = timeChart(cc.canvas, [{ key: 'n', label: 'соединений', color: seriesColor(0), fill: true, first: true }, { key: 'd', label: 'адресатов', color: seriesColor(1) }],
    { type: 'line', yFmt: fmtInt, int: true, legendEl: cc.legendEl, seconds: false, xFmt: xFmt(3600) });
  setData(ch, d.series.map(r => r.ts), [d.series.map(r => r.n), d.series.map(r => r.dsts)]);
  charts.push(ch);
}

// ---------------------------------------------------------------- проверка
async function check(view, ctx) {
  const ip = h('input', { type: 'text', placeholder: '203.0.113.10', 'aria-label': 'Адрес отправителя' });
  const port = h('input', { type: 'number', min: 0, max: 65535, value: 443, 'aria-label': 'Порт', style: { width: '110px' } });
  const proto = h('select', { 'aria-label': 'Протокол' }, ['tcp', 'udp', 'icmp'].map(x => h('option', { value: x }, x.toUpperCase())));
  const out = h('div', { class: 'mt' });
  const run = async () => {
    try {
      const r = await api('/firewall/simulate', { method: 'POST', body: { ip: ip.value.trim(), port: Number(port.value) || 0, proto: proto.value }, silent: true });
      const [label, kind] = { accept: ['пропустит', 'good'], drop: ['отбросит', 'bad'], reject: ['отклонит', 'bad'], unmanaged: ['не решает — брандмауэр панели выключен', 'warn'], external: ['решает ' + ctx.st.engine, 'warn'] }[r.verdict] || [r.verdict, ''];
      mount(out, h('div', { class: 'alert ' + (kind === 'good' ? 'good' : kind === 'bad' ? 'bad' : 'warn') },
        h('b', {}, `Брандмауэр ${label}. `), r.reason + '.',
        r.rule && !['policy', 'ban', 'feeds', 'geo', 'honey', 'antilock'].includes(r.rule) ? [' ', h('a', { href: '#/firewall?tab=rules' }, 'К правилам')] : null));
    } catch (e) { mount(out, h('div', { class: 'alert bad' }, e.data?.detail || e.message)); }
  };
  [ip, port].forEach(i => i.addEventListener('keydown', (e) => { if (e.key === 'Enter') run(); }));
  const ext = h('div', {}, loading());
  mount(view, h('div', { class: 'grid split' },
    card('Что будет с соединением', h('div', {},
      h('p', { class: 'small muted' }, 'Новое входящее соединение проходит защиту (блокировки, страны, ловушки), затем правила сверху вниз, затем политику по умолчанию. Проверка учитывает сохранённые настройки — даже не применённые.'),
      h('div', { class: 'row' }, ip, port, proto, h('button', { class: 'btn primary', onclick: run }, icon('search'), 'Проверить')), out)),
    card('Правила сервера вне панели', ext, { sub: 'ufw, firewalld и другие таблицы nftables — панель их не меняет' })));
  try {
    const e = await api('/firewall/external', { silent: true });
    mount(ext, h('div', {},
      e.tables && e.tables.length ? h('p', { class: 'small' }, 'Другие таблицы nftables: ', e.tables.map(t => [h('code', {}, t), ' '])) : h('p', { class: 'small muted' }, 'Других таблиц nftables нет'),
      e.ufw ? (e.ufw.length ? h('details', {}, h('summary', {}, `Правила ufw, не из панели (${e.ufw.length})`), codeBlock(e.ufw.map(r => `[${r.num}] ${r.rule}${r.comment ? '  # ' + r.comment : ''}`).join('\n'), { maxHeight: '240px' })) : h('p', { class: 'small muted' }, 'Других правил ufw нет')) : null,
      e.firewalld ? h('details', {}, h('summary', {}, `firewalld, зона ${e.firewalld.zone}`), codeBlock(e.firewalld.text, { maxHeight: '240px' })) : null,
      e.ruleset ? h('details', {}, h('summary', {}, 'Правила панели в ядре сейчас (nft list)'), codeBlock(e.ruleset, { maxHeight: '420px' })) : null));
  } catch (err) { mount(ext, h('div', { class: 'alert bad' }, err.data?.detail || err.message)); }
}
