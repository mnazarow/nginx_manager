// Fail2ban: состояние и jail'ы карточками, каталог готовых jail'ов, заблокированные адреса, аналитика, история банов,
// фильтры и проверка выражений на журнале, журнал fail2ban, общие настройки.
import { api } from '../api.js';
import { h, mount, icon, toast, tabs, modal, loading, card, kpi, badge, table, hbars, fmtInt, fmtDate, countryTag,
  confirmDlg, promptDlg, empty, codeBlock, sparkline } from '../ui.js';
import { model, renderFields, errorsToMap, defaults } from '../forms.js';
import { timeChart, setData, chartCard, destroyAll, seriesColor, css } from '../charts.js';
import { can } from '../app.js';
import { periodPicker, periodQuery, stepLabel, xFmt, dowHeatmap, svcState, ipLink, fmtDurShort, filterable } from './netsec-common.js';

const TABS = [['overview', 'Обзор'], ['jails', 'Jail\'ы'], ['banned', 'Заблокированные'], ['analytics', 'Аналитика'], ['history', 'История'],
  ['filters', 'Фильтры и проверка'], ['log', 'Журнал fail2ban'], ['settings', 'Настройки']];
const go = (tab, extra = '') => { location.hash = `#/fail2ban?tab=${tab}${extra}`; };

export async function render(root, c) {
  const tab = (c.params && c.params.tab) || 'overview';
  const charts = [];
  const d = await api('/fail2ban', { query: { fresh: true } });
  const ov = d.overview;
  const ctx = { d, ov, cfg: structuredClone(d.settings), charts, c };
  const view = h('div', {});
  const banned = ov.totals ? ov.totals.banned : 0;
  mount(root,
    h('div', { class: 'page-head' },
      h('div', {}, h('h1', {}, 'Fail2ban'),
        h('p', {}, 'Блокирует на уровне сети адреса, которые подбирают пароли и ищут уязвимости: SSH, вход в панель, повторные атаки на сайты, 404-сканеры, почта, FTP, базы данных. Панель ведёт свои jail\'ы в отдельном файле, показывает баны, историю и аналитику.')),
      h('div', { class: 'row' }, h('a', { class: 'btn ghost', href: '#/docs?p=21-fail2ban.md' }, icon('book'), 'Как это работает'),
        ov.installed && can('operator') ? h('button', { class: 'btn', onclick: () => control('reload') }, icon('refresh'), 'Перечитать настройки') : null)),
    stateBanner(ov),
    tabs(TABS.map(([id, label]) => ({ id, label, badge: id === 'banned' && banned ? String(banned) : id === 'jails' ? String(ov.jails.length) : '', badgeKind: id === 'banned' ? 'bad' : '' })), tab, (t) => go(t)), view);
  const R = { overview, jails, banned: bannedTab, analytics, history, filters, log, settings }[tab] || overview;
  await R(view, ctx);
  return () => destroyAll(charts);
}

async function control(action, jail = '') {
  if (action === 'stop' && !await confirmDlg(jail ? `Остановить jail «${jail}»? Его баны снимутся.` : 'Остановить fail2ban? Все баны снимутся до запуска.', { danger: true, ok: 'Остановить' })) return;
  try {
    const r = await api('/fail2ban/control', { method: 'POST', body: { action, jail } });
    toast(r.ok ? 'Готово' : 'Не удалось: ' + r.output, r.ok ? 'good' : 'bad');
  } catch { /* ошибку показал api() */ }
  go(new URLSearchParams(location.hash.split('?')[1]).get('tab') || 'overview');
}

function stateBanner(ov) {
  if (!ov.installed) {
    return h('div', { class: 'alert warn mb' }, h('b', {}, 'fail2ban не установлен. '), 'Установите его — панель сразу предложит готовые jail\'ы для SSH, входа в панель и сайтов. ',
      can('admin') ? h('button', { class: 'btn sm primary', onclick: async (e) => {
        e.target.disabled = true;
        const r = await api('/fail2ban/install', { method: 'POST' });
        toast(r.ok ? 'fail2ban установлен' : 'Не установлен: ' + r.output.slice(-300), r.ok ? 'good' : 'bad', '', 10000);
        go('jails');
      } }, icon('download'), 'Установить') : null);
  }
  if (!ov.running) return h('div', { class: 'alert bad mb' }, h('b', {}, 'fail2ban не запущен — адреса не блокируются. '), can('operator') ? h('button', { class: 'btn sm', onclick: () => control('start') }, icon('play'), 'Запустить') : null);
  if (!ov.managed) return h('div', { class: 'alert info mb' }, 'Панель пока не управляет fail2ban: показаны jail\'ы сервера. Чтобы добавить свои — включите «Управлять fail2ban из панели» во вкладке «Jail\'ы» или «Настройки».');
  return null;
}

// ---------------------------------------------------------------- обзор
async function overview(view, ctx) {
  const { ov, charts } = ctx;
  mount(view, loading());
  const per = periodPicker('f2b', '168', () => overview(view, ctx));
  const s = await api('/fail2ban/stats', { query: periodQuery(per.hours) });
  const hist = await api('/fail2ban/history', { query: { ...periodQuery(per.hours), limit: 8 } });
  destroyAll(charts);
  const jailsWithBans = Object.keys(s.series.bans);
  const cc = chartCard('Баны', { sub: `за ${stepLabel(s.series.step)}, по jail'ам` });
  const t = ov.totals || {};
  mount(view,
    h('div', { class: 'row mb', style: { justifyContent: 'space-between', flexWrap: 'wrap' } }, per.el,
      h('span', { class: 'small muted' }, ov.version ? `fail2ban ${ov.version}, действие бана: ${ov.banaction}` : '')),
    h('div', { class: 'grid kpi5' },
      kpi('Состояние', ov.running ? 'работает' : ov.installed ? 'остановлен' : 'не установлен', { cls: ov.running ? 'good' : 'bad', foot: ov.managed ? 'панель управляет' : 'только просмотр' }),
      kpi('Jail\'ов', String(ov.jails.length), { foot: `из панели: ${ov.jails.filter(j => j.ours).length}` }),
      kpi('Забанено сейчас', fmtInt(t.banned || 0), { cls: t.banned ? 'bad' : '', foot: `всего с запуска: ${fmtInt(t.banned_total || 0)}` }),
      kpi('Неудачных попыток', fmtInt(t.failed || 0), { foot: `сейчас в окне; всего: ${fmtInt(t.failed_total || 0)}`, cls: t.failed ? 'warn' : '' }),
      kpi('Банов за период', fmtInt(s.tops.total), { foot: `адресов: ${fmtInt(s.tops.unique)}` })),
    cc.el,
    h('h2', { class: 'mt' }, 'Jail\'ы'),
    ov.jails.length ? h('div', { class: 'jail-cards' }, ov.jails.map(j => jailCard(j, s.series))) : empty('Jail\'ов нет', 'Добавьте готовые во вкладке «Jail\'ы»', can('admin') ? h('a', { class: 'btn primary', href: '#/fail2ban?tab=jails' }, icon('plus'), 'Добавить') : null, 'shield'),
    card('Последние баны', hist.length ? table([
      { title: 'Когда', render: (r) => fmtDate(r.ts) }, { title: 'Адрес', render: (r) => ipLink(r.ip) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
      { title: 'Jail', render: (r) => r.jail }, { title: 'Попыток', num: true, render: (r) => fmtInt(r.failures) }, { title: 'Срок', render: (r) => fmtDurShort(r.bantime) },
      { title: 'Раз подряд', num: true, render: (r) => r.bancount > 1 ? badge(String(r.bancount), 'warn') : '1' },
    ], hist) : h('p', { class: 'muted small' }, 'За период банов не было'), { cls: 'mt', flush: !!hist.length, actions: h('a', { class: 'btn sm', href: '#/fail2ban?tab=history' }, 'Вся история') }));
  const ch = timeChart(cc.canvas, jailsWithBans.map((k, i) => ({ key: k, label: k, color: seriesColor(i), fill: true })), { type: 'bar', stacked: true, yFmt: fmtInt, int: true, legendEl: cc.legendEl, seconds: false, xFmt: xFmt(s.series.step) });
  setData(ch, s.series.ts, jailsWithBans.map(k => s.series.bans[k]));
  charts.push(ch);
}

function jailCard(j, series) {
  const bans = series.bans[j.name];
  return h('div', { class: 'jail-card' },
    h('div', { class: 'row', style: { justifyContent: 'space-between', gap: '6px' } }, h('b', { class: 'ellipsis' }, j.name),
      h('span', { class: 'row', style: { gap: '4px' } }, j.ours ? badge('панель', 'info') : badge('сервер', ''), j.error ? badge('ошибка', 'bad') : null)),
    j.error ? h('div', { class: 'small bad-text' }, j.error) : h('div', { class: 'nums' },
      h('div', {}, h('span', { class: 'small muted' }, 'забанено'), h('b', { class: j.banned ? 'bad-text' : '' }, fmtInt(j.banned))),
      h('div', {}, h('span', { class: 'small muted' }, 'всего банов'), h('b', {}, fmtInt(j.banned_total))),
      h('div', {}, h('span', { class: 'small muted' }, 'попыток'), h('b', {}, fmtInt(j.failed)))),
    bans ? sparkline(bans, { color: css('--s8'), hgt: 26 }) : null,
    h('div', { class: 'small muted' }, `${j.maxretry ?? '—'} попыток за ${fmtDurShort(j.findtime)} → бан на ${fmtDurShort(j.bantime)}`),
    h('div', { class: 'small muted ellipsis', title: j.files }, j.files || '—'),
    can('operator') ? h('div', { class: 'row', style: { gap: '4px', flexWrap: 'wrap' } },
      h('button', { class: 'btn sm', onclick: () => banDialog(j.name) }, icon('ban'), 'Забанить'),
      h('button', { class: 'btn sm', onclick: () => control('reload', j.name) }, icon('refresh'), 'Перечитать'),
      h('button', { class: 'btn sm ghost', onclick: () => control('stop', j.name) }, icon('pause'), 'Остановить')) : null);
}

async function banDialog(jail, jails) {
  const ip = await promptDlg(jail ? `Забанить адрес в jail «${jail}»` : 'Забанить адрес', 'IP-адрес', '', { placeholder: '203.0.113.10' });
  if (!ip) return;
  try {
    await api('/fail2ban/ban', { method: 'POST', body: { jail: jail || (jails || [])[0], ip: ip.trim() } });
    toast(`${ip} забанен`, 'good');
    go('banned');
  } catch { /* ошибку показал api() */ }
}

// ---------------------------------------------------------------- jail'ы
async function jails(view, ctx) {
  const { cfg, ov, d } = ctx;
  const ro = !can('admin');
  const status = h('span', {});
  const box = h('div', {});
  let dirty = false;
  const markDirty = () => { dirty = true; mount(status, badge('есть несохранённые изменения', 'warn')); };
  const running = Object.fromEntries(ov.jails.map(j => [j.name, j]));
  const draw = () => {
    mount(box, cfg.jails.length ? table([
      { title: '', srTitle: 'Включён', render: (j) => h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: j.enabled, disabled: ro, 'aria-label': `Jail ${j.name} включён`, onchange: (e) => { j.enabled = e.target.checked; markDirty(); } }), h('span', { class: 'track' })) },
      { title: 'Jail', render: (j) => h('div', {}, h('b', {}, j.name), j.comment ? h('div', { class: 'small muted' }, j.comment) : null) },
      { title: 'Сейчас', render: (j) => running[j.name] ? (running[j.name].error ? badge('ошибка', 'bad') : h('span', {}, badge('работает', 'good'), ' ', running[j.name].banned ? badge(`${running[j.name].banned} в бане`, 'bad') : null)) : badge(j.enabled ? 'не применён' : 'выключен', '') },
      { title: 'Журнал', render: (j) => h('span', { class: 'small' }, j.backend === 'systemd' ? 'journald' : (j.logpath || '—')) },
      { title: 'Правило', render: (j) => h('span', { class: 'small' }, `${j.maxretry} за ${fmtDurShort(j.findtime)} → ${fmtDurShort(j.bantime)}`) },
      { title: 'Порты', render: (j) => h('span', { class: 'small' }, j.port || 'все') },
      { title: '', srTitle: 'Действия', render: (j) => ro ? null : h('span', { class: 'row', style: { gap: '4px' } },
        h('button', { class: 'btn icon sm', title: 'Изменить', onclick: () => jailEditor(j, (nj) => { Object.assign(j, nj); markDirty(); draw(); }) }, icon('edit')),
        h('button', { class: 'btn icon sm', title: 'Удалить', onclick: () => { cfg.jails.splice(cfg.jails.indexOf(j), 1); markDirty(); draw(); } }, icon('trash'))) },
    ], cfg.jails) : empty('Jail\'ов панели нет', 'Добавьте готовые из каталога ниже — для SSH, панели и сайтов', null, 'shield'));
  };
  const save = async () => {
    try {
      const r = await api('/fail2ban', { method: 'PUT', body: cfg, silent: true });
      dirty = false; mount(status, badge('применено', 'good'));
      (r.warnings || []).forEach(w => toast(w, 'warn', '', 10000));
      toast('Настройки fail2ban применены', 'good');
      go('jails');
    } catch (e) { mount(status, badge('ошибка', 'bad')); modal({ title: 'fail2ban не принял настройки', size: 'lg', body: h('pre', { class: 'pre-wrap small' }, e.data?.detail || e.message) }); }
  };
  const have = new Set(cfg.jails.map(j => j.name));
  const sysJails = ov.jails.filter(j => !j.ours);
  const addTpl = async (t) => {
    const j = await api('/fail2ban/jail-from-template', { method: 'POST', body: { name: t.name } });
    jailEditor(j, (nj) => { cfg.jails.push(nj); cfg.managed = true; markDirty(); draw(); drawCat(); }, true);
  };
  const cat = h('div', {});
  const drawCat = () => mount(cat, h('div', { class: 'tpl-cards' }, d.catalog.map(t => h('div', { class: 'tpl-card' + (t.available ? '' : ' na') },
    h('div', { class: 'row', style: { justifyContent: 'space-between', gap: '6px' } }, h('b', {}, t.title), t.rec ? badge('рекомендуется', 'good') : null),
    h('div', { class: 'small muted' }, t.description || ''),
    h('div', { class: 'small' }, h('code', {}, t.name), t.port ? ` · порты ${t.port}` : ' · все порты'),
    h('div', { class: 'small muted' }, t.available ? (t.present_logs.length ? 'журнал: ' + t.present_logs[0] : 'журнал панели или journald') : 'служба или журнал не найдены на сервере'),
    ro ? null : have.has(t.name) || cfg.jails.some(j => j.name === t.name) ? badge('добавлен', 'info') : h('button', { class: 'btn sm', onclick: () => addTpl(t) }, icon('plus'), 'Добавить')))));
  mount(view,
    h('div', { class: 'toolbar' },
      ro ? null : h('label', { class: 'switch' }, h('input', { type: 'checkbox', checked: cfg.managed, onchange: (e) => { cfg.managed = e.target.checked; markDirty(); } }), h('span', { class: 'track' }), 'Управлять fail2ban из панели'),
      ro ? null : h('button', { class: 'btn sm', onclick: () => jailEditor(null, (nj) => { cfg.jails.push(nj); markDirty(); draw(); }, true) }, icon('plus'), 'Свой jail'),
      h('span', { style: { flex: 1 } }), status,
      ro ? null : h('button', { class: 'btn primary sm', onclick: save }, icon('check'), 'Применить')),
    card('Jail\'ы панели', box, { flush: true, sub: `файл ${ov.files ? ov.files.jail : ''}; настройки панели переопределяют системные jail'ы с тем же именем` }),
    sysJails.length ? card('Jail\'ы сервера (не из панели)', table([
      { title: 'Jail', render: (j) => h('b', {}, j.name) }, { title: 'Забанено', num: true, render: (j) => fmtInt(j.banned) },
      { title: 'Журнал', render: (j) => h('span', { class: 'small' }, j.files || '—') },
      { title: '', srTitle: 'Действия', render: (j) => ro ? null : h('button', { class: 'btn sm', onclick: async () => {
        const tpl = d.catalog.find(t => t.name === j.name);
        const nj = tpl ? await api('/fail2ban/jail-from-template', { method: 'POST', body: { name: j.name } }) : { ...defaults(model('fail2ban_jail')), name: j.name, filter: j.name, maxretry: j.maxretry || 5, findtime: j.findtime || 600, bantime: j.bantime || 3600 };
        jailEditor(nj, (x) => { cfg.jails.push(x); cfg.managed = true; markDirty(); draw(); }, true);
      } }, icon('edit'), 'Управлять из панели') },
    ], sysJails), { cls: 'mt', flush: true, sub: 'заданы в /etc/fail2ban (jail.local, jail.d); панель их не меняет, пока вы не возьмёте jail под управление' }) : null,
    card('Каталог готовых jail\'ов', cat, { cls: 'mt', sub: 'серые — службы или журнала нет на этом сервере; добавить всё равно можно' }));
  draw(); drawCat();
  const before = (e) => { if (dirty) { e.preventDefault(); e.returnValue = ''; } };
  window.addEventListener('beforeunload', before);
  ctx.charts.push({ destroy: () => window.removeEventListener('beforeunload', before) });
}

function jailEditor(j, onSave, isNew = false) {
  const fields = model('fail2ban_jail');
  const obj = { ...defaults(fields), ...(j ? structuredClone(j) : {}) };
  const box = h('div', {});
  let errors = {};
  const draw = () => { mount(box); renderFields(box, fields, obj, { root: obj, advanced: true, errors, rerender: draw }); };
  draw();
  const test = h('div', { class: 'mt' });
  const m = modal({ title: isNew ? 'Новый jail' : `Jail «${obj.name}»`, size: 'lg', body: h('div', {}, box,
    h('div', { class: 'row mt' }, h('button', { class: 'btn sm', onclick: async () => {
      mount(test, loading('fail2ban-regex…'));
      try {
        const r = await api('/fail2ban/test', { method: 'POST', body: { filter: obj.filter || obj.name, logpath: (obj.logpath || '').split(/\s+/)[0] }, silent: true });
        mount(test, regexResult(r));
      } catch (e) { mount(test, h('div', { class: 'alert bad small' }, e.data?.detail || e.message)); }
    } }, icon('search'), 'Проверить фильтр на журнале')), test),
  footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Отмена'),
    h('button', { class: 'btn primary', onclick: async () => {
      try {
        const ok = await api('/fail2ban/jails/validate', { method: 'POST', body: obj });
        onSave(ok); m.close();
      } catch (e) { errors = errorsToMap(e); draw(); }
    } }, icon('check'), 'Готово')] });
}

function regexResult(r) {
  return h('div', {},
    h('div', { class: 'row', style: { gap: '8px', flexWrap: 'wrap' } }, badge(`строк: ${fmtInt(r.lines)}`, ''), badge(`совпало: ${fmtInt(r.matched)}`, r.matched ? 'good' : 'warn'),
      badge(`пропущено: ${fmtInt(r.missed)}`, ''), r.ignored ? badge(`исключено: ${fmtInt(r.ignored)}`, 'info') : null),
    (r.errors || []).map(e => h('div', { class: 'alert bad small mt' }, e)),
    r.ips && r.ips.length ? h('div', { class: 'mt' }, h('b', { class: 'small' }, 'Адреса, которые были бы забанены'), hbars(r.ips.map(x => ({ label: x.ip, value: x.n })), { labelFmt: (x) => ipLink(x) })) : null,
    r.sample && r.sample.length ? h('details', { class: 'mt' }, h('summary', { class: 'small' }, `Совпавшие строки (${r.sample.length})`), codeBlock(r.sample.join('\n'), { maxHeight: '240px' })) : null);
}

// ---------------------------------------------------------------- заблокированные
async function bannedTab(view, ctx) {
  mount(view, loading());
  const rows = await api('/fail2ban/bans');
  const jailNames = ctx.ov.jails.map(j => j.name);
  const unban = async (r) => {
    await api('/fail2ban/unban', { method: 'POST', body: { ip: r.ip, jail: r.jail } });
    toast(`${r.ip} разбанен в ${r.jail}`, 'good'); go('banned');
  };
  mount(view,
    h('div', { class: 'toolbar' },
      can('operator') && jailNames.length ? h('button', { class: 'btn sm', onclick: () => banDialogSel(jailNames) }, icon('ban'), 'Забанить адрес') : null,
      can('admin') && rows.length ? h('button', { class: 'btn sm danger', onclick: async () => {
        if (!await confirmDlg(`Снять все баны fail2ban (${rows.length})?`, { danger: true, ok: 'Снять все' })) return;
        await api('/fail2ban/unban', { method: 'POST', body: { all: true } }); toast('Все баны сняты', 'good'); go('banned');
      } }, icon('check'), 'Снять все') : null,
      h('span', { class: 'muted small' }, `Сейчас в бане: ${rows.length}`)),
    card('Заблокированные адреса', filterable(rows, [
      { title: 'Адрес', render: (r) => ipLink(r.ip) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
      { title: 'Jail', render: (r) => r.jail }, { title: 'С', render: (r) => r.since ? fmtDate(r.since) : '—' },
      { title: 'Осталось', render: (r) => r.until ? fmtDurShort(Math.max(0, r.left)) : 'бессрочно' },
      { title: 'Раз подряд', num: true, render: (r) => r.bancount > 1 ? badge(String(r.bancount), 'warn') : (r.bancount || '—') },
      { title: 'Почему', render: (r) => r.matches && r.matches.length ? h('details', {}, h('summary', { class: 'small' }, `${r.failures || r.matches.length} попыток`), h('pre', { class: 'pre-wrap small' }, r.matches.map(x => x.trim()).join('\n'))) : '—' },
      { title: '', srTitle: 'Действия', render: (r) => can('operator') ? h('button', { class: 'btn sm', onclick: () => unban(r) }, icon('check'), 'Разбанить') : null },
    ], ['ip', 'jail', 'country'], { placeholder: 'Адрес, jail, страна', empty: 'Никто не забанен' }), { flush: true }));
}

async function banDialogSel(jails) {
  const ip = h('input', { type: 'text', placeholder: '203.0.113.10', 'aria-label': 'IP-адрес' });
  const sel = h('select', { 'aria-label': 'Jail' }, jails.map(j => h('option', { value: j }, j)));
  const m = modal({ title: 'Забанить адрес', body: h('div', { class: 'col' }, h('div', { class: 'field' }, h('label', {}, 'IP-адрес'), ip), h('div', { class: 'field' }, h('label', {}, 'Jail'), sel),
    h('p', { class: 'small muted' }, 'Срок — как у jail; доверенные адреса панели не банятся.')),
  footer: [h('button', { class: 'btn', onclick: () => m.close() }, 'Отмена'), h('button', { class: 'btn danger', onclick: async () => {
    try { await api('/fail2ban/ban', { method: 'POST', body: { jail: sel.value, ip: ip.value.trim() } }); m.close(); toast('Забанен', 'good'); go('banned'); } catch { /* ошибку показал api() */ }
  } }, icon('ban'), 'Забанить')] });
}

// ---------------------------------------------------------------- аналитика
async function analytics(view, ctx) {
  const { charts } = ctx;
  mount(view, loading());
  const per = periodPicker('f2b-an', '720', () => analytics(view, ctx));
  const s = await api('/fail2ban/stats', { query: periodQuery(per.hours) });
  destroyAll(charts);
  const t = s.tops;
  const fj = Object.keys(s.series.failures);
  const c1 = chartCard('Неудачные попытки', { sub: `за ${stepLabel(s.series.step)}, по jail'ам (по счётчикам fail2ban)` });
  const c2 = chartCard('Забанено одновременно', { sub: 'сумма по jail\'ам', legend: false });
  const repeat = t.repeat.length;
  mount(view, h('div', { class: 'row mb' }, per.el),
    h('div', { class: 'grid kpi5' },
      kpi('Банов', fmtInt(t.total)), kpi('Адресов', fmtInt(t.unique)),
      kpi('Повторные', fmtInt(repeat), { foot: 'адресов, забаненных не раз', cls: repeat ? 'warn' : '' }),
      kpi('Главный jail', t.jails[0] && t.total ? Math.round(t.jails[0].n / t.total * 100) + '%' : '—', { foot: t.jails[0] ? t.jails[0].key : '' }),
      kpi('Главная страна', t.countries[0] ? t.countries[0].key : '—', { foot: t.countries[0] ? fmtInt(t.countries[0].n) + ' банов' : '' })),
    h('div', { class: 'grid g2' }, c1.el, c2.el),
    h('div', { class: 'grid g3 mt' },
      card('Адреса', hbars(t.ips.map(r => ({ label: r.key, value: r.n, extra: r.country || '' })), { labelFmt: (x) => ipLink(x) }), { sub: 'больше всего банов' }),
      card('Jail\'ы', hbars(t.jails.map(r => ({ label: r.key, value: r.n, extra: `${r.ips} адр.` })))),
      card('Страны', hbars(t.countries.map(r => ({ label: r.key, value: r.n, extra: `${r.ips} адр.` }))))),
    h('div', { class: 'grid g2 mt' },
      card('Неисправимые (повторные баны)', t.repeat.length ? table([
        { title: 'Адрес', render: (r) => ipLink(r.key) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
        { title: 'Банов', num: true, render: (r) => fmtInt(r.n) }, { title: 'Макс. подряд', num: true, render: (r) => fmtInt(r.maxcount) },
      ], t.repeat) : h('p', { class: 'muted small' }, 'Нет — каждый адрес забанен по разу'), { flush: !!t.repeat.length, sub: 'кандидаты на постоянную блокировку (jail recidive или «Блокировки IP»)' }),
      card('Сроки банов', hbars(t.durations.map(r => ({ label: r.key, value: r.n }))), { sub: 'с ростом срока для повторных (bantime.increment)' })),
    card('Когда атакуют', dowHeatmap(t.heatmap, 'баны'), { cls: 'mt', sub: 'день недели × час (время браузера)' }));
  const ch1 = timeChart(c1.canvas, fj.map((k, i) => ({ key: k, label: k, color: seriesColor(i), fill: false })), { yFmt: fmtInt, int: true, legendEl: c1.legendEl, seconds: false, xFmt: xFmt(s.series.step) });
  setData(ch1, s.series.ts, fj.map(k => s.series.failures[k]));
  const ch2 = timeChart(c2.canvas, [{ key: 'b', label: 'забанено', color: seriesColor(7), fill: true }], { yFmt: fmtInt, int: true, seconds: false, xFmt: xFmt(s.series.step) });
  setData(ch2, s.series.ts, [s.series.banned]);
  charts.push(ch1, ch2);
}

// ---------------------------------------------------------------- история
async function history(view, ctx) {
  const p = ctx.c.params || {};
  const jail = h('select', { 'aria-label': 'Jail' }, h('option', { value: '' }, 'Все jail\'ы'), ctx.ov.jails.map(j => h('option', { value: j.name, selected: p.jail === j.name }, j.name)));
  const ip = h('input', { type: 'search', placeholder: 'Адрес', value: p.ip || '', 'aria-label': 'Адрес' });
  const per = periodPicker('f2b-hist', '168', () => load());
  const box = h('div', {}, loading());
  const load = async () => {
    const rows = await api('/fail2ban/history', { query: { ...periodQuery(Number(localStorage.getItem('nm-period-f2b-hist') || 168)), jail: jail.value, ip: ip.value.trim(), limit: 2000 } });
    mount(box, table([
      { title: 'Когда', render: (r) => fmtDate(r.ts) }, { title: 'Адрес', render: (r) => ipLink(r.ip) }, { title: '', srTitle: 'Страна', render: (r) => countryTag(r.country) },
      { title: 'Jail', render: (r) => r.jail }, { title: 'Попыток', num: true, render: (r) => fmtInt(r.failures) },
      { title: 'Срок', render: (r) => fmtDurShort(r.bantime) }, { title: 'Раз подряд', num: true, render: (r) => fmtInt(r.bancount) },
      { title: 'Строки журнала', render: (r) => r.matches && r.matches.length ? h('details', {}, h('summary', { class: 'small' }, 'показать'), h('pre', { class: 'pre-wrap small' }, r.matches.map(x => x.trim()).join('\n'))) : '—' },
    ], rows, { empty: 'Банов за период нет' }));
  };
  jail.addEventListener('change', load);
  ip.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
  mount(view, h('div', { class: 'toolbar' }, per.el, jail, ip, h('button', { class: 'btn sm', onclick: load }, icon('search'), 'Показать')),
    h('p', { class: 'small muted' }, 'Панель копирует баны из базы fail2ban каждые 20 секунд и хранит их дольше (Настройки → «Хранить историю банов»).'), card('История банов', box, { flush: true }));
  load();
}

// ---------------------------------------------------------------- фильтры и проверка
async function filters(view, ctx) {
  mount(view, loading());
  const list = (await api('/fail2ban/filters').catch(() => [])).sort((a, b) => (b.ours - a.ours) || a.name.localeCompare(b.name));
  const fsel = h('select', { 'aria-label': 'Фильтр' }, h('option', { value: '' }, '— своё выражение —'), list.map(f => h('option', { value: f.name, selected: f.name === 'nginx-manager-auth' }, f.name + (f.title ? ' — ' + f.title : ''))));
  const rx = h('input', { type: 'text', placeholder: 'failregex, например: Failed password for .* from <HOST>', 'aria-label': 'Выражение' });
  const logpath = h('input', { type: 'text', placeholder: '/var/log/auth.log', 'aria-label': 'Журнал на сервере' });
  const text = h('textarea', { rows: 6, placeholder: 'или вставьте строки журнала сюда', 'aria-label': 'Строки журнала' });
  const out = h('div', { class: 'mt' });
  const run = async () => {
    mount(out, loading('fail2ban-regex…'));
    try { mount(out, regexResult(await api('/fail2ban/test', { method: 'POST', body: { filter: fsel.value, regex: fsel.value ? '' : rx.value, logpath: logpath.value.trim(), text: text.value }, silent: true }))); }
    catch (e) { mount(out, h('div', { class: 'alert bad' }, e.data?.detail || e.message)); }
  };
  const show = async (f) => {
    const r = await api(`/fail2ban/filters/${encodeURIComponent(f.name)}`);
    const m = modal({ title: `Фильтр ${f.name}`, size: 'lg', body: codeBlock(r.text, { maxHeight: '60vh' }), footer: [
      can('admin') && f.ours ? h('button', { class: 'btn', onclick: () => { m.close(); filterEditor(f.name, r.text); } }, icon('edit'), 'Изменить') : null,
      h('button', { class: 'btn', onclick: () => { fsel.value = f.name; m.close(); } }, 'Проверить'), h('button', { class: 'btn primary', onclick: () => m.close() }, 'Закрыть')] });
  };
  mount(view, h('div', { class: 'grid split' },
    card('Проверка выражений на журнале', h('div', { class: 'col' },
      h('div', { class: 'field' }, h('label', {}, 'Фильтр'), fsel), h('div', { class: 'field' }, h('label', {}, 'Или выражение'), rx),
      h('div', { class: 'field' }, h('label', {}, 'Журнал на сервере'), logpath), text,
      h('div', {}, h('button', { class: 'btn primary', onclick: run }, icon('search'), 'Проверить')), out),
    { sub: 'fail2ban-regex: сколько строк совпало и какие адреса были бы забанены — до включения jail' }),
    card(`Фильтры (${list.length})`, h('div', {},
      can('admin') ? h('div', { class: 'toolbar' }, h('button', { class: 'btn sm', onclick: () => filterEditor('', '') }, icon('plus'), 'Свой фильтр')) : null,
      filterable(list, [
        { title: 'Фильтр', render: (f) => h('a', { href: '#', onclick: (e) => { e.preventDefault(); show(f); } }, f.name) },
        { title: '', srTitle: 'Чей', render: (f) => f.ours ? badge('панель', 'info') : f.local ? badge('.local', '') : null },
        { title: 'Описание', render: (f) => h('span', { class: 'small' }, f.title || '') },
      ], ['name', 'title'], { placeholder: 'Найти фильтр', pad: false })), { flush: false, sub: '/etc/fail2ban/filter.d' })));
}

function filterEditor(name, text) {
  const opt = (key) => {  // значение ключа ini с продолжением на следующих строках (с отступом)
    const lines = text.split('\n');
    const i = lines.findIndex(l => new RegExp(`^${key}\\s*=`).test(l));
    if (i < 0) return '';
    const out = [lines[i].replace(/^[^=]*=\s*/, '')];
    for (let k = i + 1; k < lines.length && /^\s+\S/.test(lines[k]); k++) out.push(lines[k].trim());
    return out.filter(x => x && !x.startsWith('#')).join('\n');
  };
  const fr = opt('failregex'), ig = opt('ignoreregex'), dp = opt('datepattern');
  const n = h('input', { type: 'text', value: name || 'nginx-manager-', disabled: !!name, 'aria-label': 'Имя фильтра' });
  const f = h('textarea', { rows: 5, value: fr, 'aria-label': 'failregex' });
  const i = h('textarea', { rows: 2, value: ig, 'aria-label': 'ignoreregex' });
  const d = h('input', { type: 'text', value: dp, placeholder: 'необязательно', 'aria-label': 'datepattern' });
  const m = modal({ title: name ? `Фильтр ${name}` : 'Свой фильтр', size: 'lg', body: h('div', { class: 'col' },
    h('div', { class: 'field' }, h('label', {}, 'Имя'), n), h('div', { class: 'field' }, h('label', {}, 'failregex — по выражению на строку, адрес обозначается <HOST>'), f),
    h('div', { class: 'field' }, h('label', {}, 'ignoreregex'), i), h('div', { class: 'field' }, h('label', {}, 'datepattern'), d)),
  footer: [name && name.startsWith('nginx-manager-') ? h('button', { class: 'btn danger', onclick: async () => {
    if (!await confirmDlg(`Удалить фильтр ${name}?`, { danger: true, ok: 'Удалить' })) return;
    try { await api(`/fail2ban/filters/${name}`, { method: 'DELETE' }); m.close(); toast('Удалён', 'good'); go('filters'); } catch { /* ошибку показал api() */ }
  } }, icon('trash'), 'Удалить') : null, h('button', { class: 'btn', onclick: () => m.close() }, 'Отмена'),
  h('button', { class: 'btn primary', onclick: async () => {
    try { await api(`/fail2ban/filters/${encodeURIComponent(n.value.trim())}`, { method: 'PUT', body: { failregex: f.value, ignoreregex: i.value, datepattern: d.value } }); m.close(); toast('Фильтр сохранён', 'good'); go('filters'); }
    catch { /* ошибку показал api() */ }
  } }, icon('check'), 'Сохранить')] });
}

// ---------------------------------------------------------------- журнал fail2ban
async function log(view, ctx) {
  const jail = h('select', { 'aria-label': 'Jail' }, h('option', { value: '' }, 'Все jail\'ы'), ctx.ov.jails.map(j => h('option', { value: j.name }, j.name)));
  const ip = h('input', { type: 'search', placeholder: 'Адрес', 'aria-label': 'Адрес' });
  const box = h('div', {}, loading());
  const LV = { ERROR: 'bad', WARNING: 'warn', NOTICE: 'info' };
  const load = async () => {
    const rows = await api('/fail2ban/log', { query: { lines: 500, jail: jail.value, ip: ip.value.trim() } });
    mount(box, table([
      { title: 'Время', render: (r) => h('span', { class: 'small mono' }, r.time) }, { title: 'Уровень', render: (r) => r.level ? badge(r.level, LV[r.level] || '') : '' },
      { title: 'Jail', render: (r) => r.jail }, { title: 'Сообщение', render: (r) => h('span', { class: 'small' }, r.message) },
    ], rows.reverse(), { empty: 'Записей нет' }));
  };
  jail.addEventListener('change', load);
  ip.addEventListener('keydown', (e) => { if (e.key === 'Enter') load(); });
  mount(view, h('div', { class: 'toolbar' }, jail, ip, h('button', { class: 'btn sm', onclick: load }, icon('refresh'), 'Обновить')), card('Журнал fail2ban', box, { flush: true, sub: 'последние записи, новые сверху' }));
  load();
}

// ---------------------------------------------------------------- настройки
async function settings(view, ctx) {
  const { cfg, ov } = ctx;
  const ro = !can('admin');
  const sections = [['main', 'Общие параметры'], ['history', 'История и уведомления']];
  const status = h('span', {});
  let errors = {};
  const boxes = sections.map(() => h('div', {}));
  const draw = () => sections.forEach(([tab], i) => { mount(boxes[i]); renderFields(boxes[i], model('fail2ban').filter(f => f.tab === tab), cfg, { root: cfg, advanced: true, errors, onChange: () => mount(status, badge('не сохранено', 'warn')), rerender: draw }); });
  draw();
  mount(view, h('div', { class: 'grid split' },
    h('div', {}, sections.map(([, title], i) => card(title, boxes[i], { cls: i ? 'mt' : '' })),
      ro ? null : h('div', { class: 'row mt' }, status, h('span', { style: { flex: 1 } }), h('button', { class: 'btn primary', onclick: async () => {
        try { const r = await api('/fail2ban', { method: 'PUT', body: cfg, silent: true }); errors = {}; (r.warnings || []).forEach(w => toast(w, 'warn')); toast('Применено', 'good'); go('settings'); }
        catch (e) { errors = errorsToMap(e); draw(); if (!Object.keys(errors).length) modal({ title: 'fail2ban не принял настройки', size: 'lg', body: h('pre', { class: 'pre-wrap small' }, e.data?.detail || e.message) }); }
      } }, icon('check'), 'Применить'))),
    card('Сервер', h('dl', { class: 'facts' },
      h('dt', {}, 'fail2ban'), h('dd', {}, svcState(ov.running ? true : ov.installed ? false : null, ov.running ? `работает, версия ${ov.version}` : ov.installed ? 'установлен, не запущен' : 'не установлен')),
      h('dt', {}, 'Действие бана'), h('dd', {}, ov.banaction), h('dt', {}, 'Файл jail\'ов панели'), h('dd', {}, h('code', {}, ov.files.jail)),
      h('dt', {}, 'Параметры fail2ban'), h('dd', {}, h('code', {}, ov.files.main)),
      h('dt', {}, 'Журнал безопасности панели'), h('dd', {}, 'неудачные входы и отражённые атаки — для jail\'ов nginx-manager-auth и nginx-manager-attacks')),
    { sub: 'остальные файлы /etc/fail2ban панель не меняет' })));
}
