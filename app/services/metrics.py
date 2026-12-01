"""Экспорт метрик в формате Prometheus (text exposition format 0.0.4) — адрес /metrics.

Счётчики (…_total) накапливаются с момента запуска панели; Prometheus сам корректно обрабатывает их
сброс при перезапуске (функции rate()/increase()). Гистограмма времени ответа использует те же корзины,
что и графики панели, поэтому перцентили в Grafana совпадают с перцентилями в панели.
"""
from __future__ import annotations

import time
from typing import Any, Dict, Iterable, List, Tuple

from ..config import VERSION
from ..stats.parsing import LAT_BOUNDS

CLASSES = ("other", "1xx", "2xx", "3xx", "4xx", "5xx")


def esc(v: Any) -> str:
    return str(v).replace("\\", "\\\\").replace("\n", "\\n").replace('"', '\\"')


def labels(d: Dict[str, Any]) -> str:
    if not d:
        return ""
    return "{" + ",".join(f'{k}="{esc(v)}"' for k, v in d.items()) + "}"


def num(v: float) -> str:
    if v is None or v != v:
        return "NaN"
    if v in (float("inf"), float("-inf")):
        return "+Inf" if v > 0 else "-Inf"
    if isinstance(v, bool):
        return "1" if v else "0"
    if isinstance(v, int) or float(v).is_integer():
        return str(int(v))
    return repr(round(float(v), 6))


class Out:
    def __init__(self) -> None:
        self.lines: List[str] = []

    def metric(self, name: str, kind: str, help_: str, samples: Iterable[Tuple[Dict[str, Any], float]],
               suffix_samples: Iterable[Tuple[str, Dict[str, Any], float]] = ()) -> None:
        self.lines.append(f"# HELP {name} {help_}")
        self.lines.append(f"# TYPE {name} {kind}")
        for lb, v in samples:
            self.lines.append(f"{name}{labels(lb)} {num(v)}")
        for sfx, lb, v in suffix_samples:
            self.lines.append(f"{name}{sfx}{labels(lb)} {num(v)}")

    def text(self) -> str:
        return "\n".join(self.lines) + "\n"


def site_names(app) -> Dict[str, str]:
    names = {"-": "(сервер по умолчанию)", "panel": "(панель)"}
    try:
        state = app.last_applied_state() or app.nginx.load_state()
        for sid, s in state.sites:
            names[str(sid)] = s.name
    except Exception:
        pass
    return names


def render(app) -> str:
    o = Out()
    now = time.time()
    names = site_names(app)
    agg = app.stats.agg

    o.metric("nginx_manager_info", "gauge", "Версия Nginx Manager", [({"version": VERSION}, 1)])
    o.metric("nginx_manager_uptime_seconds", "gauge", "Время работы панели", [({}, now - app.started)])
    o.metric("nginx_up", "gauge", "Мастер-процесс nginx запущен (1/0)", [({}, 1 if app.nginx.is_running() else 0)])

    st = app.stats.stub.latest()
    if st.get("ok"):
        o.metric("nginx_connections", "gauge", "Соединения nginx по состояниям (stub_status)",
                 [({"state": k}, st[k]) for k in ("active", "reading", "writing", "waiting")])
        o.metric("nginx_connections_accepted_total", "counter", "Принято соединений (stub_status)",
                 [({}, st["accepts"])])
        o.metric("nginx_connections_handled_total", "counter", "Обработано соединений (stub_status)",
                 [({}, st["handled"])])
        o.metric("nginx_http_requests_total", "counter", "Всего HTTP-запросов по данным nginx (stub_status)",
                 [({}, st["requests"])])

    # ---- по сайтам (журнал доступа)
    req, by_cls, bin_, bout, banned, geo, cache = [], [], [], [], [], [], []
    hist_samples: List[Tuple[str, Dict[str, Any], float]] = []
    for sid, t in sorted(agg.totals.items()):
        lb = {"site_id": sid, "site": names.get(sid, f"#{sid}")}
        req.append((lb, t.req))
        for i, n in enumerate(t.s):
            if n:
                by_cls.append(({**lb, "code": CLASSES[i]}, n))
        bin_.append((lb, t.bin))
        bout.append((lb, t.bout))
        banned.append((lb, t.banned))
        geo.append((lb, t.geo))
        for k, n in t.cache.items():
            cache.append(({**lb, "cache_status": k}, n))
        acc = 0
        for i, b in enumerate(LAT_BOUNDS):
            acc += t.hist[i]
            hist_samples.append(("_bucket", {**lb, "le": str(b)}, acc))
        hist_samples.append(("_bucket", {**lb, "le": "+Inf"}, t.req))
        hist_samples.append(("_sum", lb, t.rt_sum))
        hist_samples.append(("_count", lb, t.req))
    o.metric("nm_http_requests_total", "counter", "Запросов по сайтам (с запуска панели)", req)
    o.metric("nm_http_responses_total", "counter", "Ответов по классам кодов", by_cls)
    o.metric("nm_http_received_bytes_total", "counter", "Принято байт (длина запросов)", bin_)
    o.metric("nm_http_sent_bytes_total", "counter", "Отправлено байт (ответы целиком)", bout)
    o.metric("nm_http_cache_responses_total", "counter", "Ответов по статусу кэша ($upstream_cache_status)", cache)
    o.metric("nm_http_banned_requests_total", "counter", "Отклонено запросов с заблокированных IP", banned)
    o.metric("nm_http_geo_blocked_requests_total", "counter", "Отклонено запросов правилами доступа по странам", geo)
    o.metric("nm_http_ipaccess_denied_requests_total", "counter",
             "Отказано «Доступом по IP» (сайт только с разрешённых адресов; с паролем — запросы без входа)",
             [({"site_id": sid, "site": names.get(sid, f"#{sid}")}, n)
              for sid, n in sorted(getattr(agg, "ipdeny_total", {}).items())])
    o.metric("nm_http_request_duration_seconds", "histogram", "Время обработки запроса ($request_time)", [],
             hist_samples)

    # ---- бэкенды (активные проверки)
    up, lat = [], []
    for t in app.health.targets.values():
        if t.state == "disabled":
            continue
        lb = {"owner": t.owner, "name": t.owner_name, "backend": t.backend_key, "backup": "1" if t.backup else "0"}
        up.append((lb, 1 if t.state == "up" else 0 if t.state == "down" else float("nan")))
        if t.state == "up":
            lat.append((lb, t.last_latency))
    o.metric("nm_backend_up", "gauge", "Бэкенд доступен по активной проверке (1/0, NaN — ещё не проверен)",
             [(lb, v) for lb, v in up])
    o.metric("nm_backend_check_latency_seconds", "gauge", "Время ответа на последнюю проверку", lat)

    # ---- сертификаты
    certs = []
    try:
        for c in app.certs.list():
            if c["days_left"] is not None:
                certs.append(({"id": c["id"], "name": c["name"], "domain": (c["domains"] or [""])[0],
                               "used": "1" if c["used_by"] else "0"}, round(c["days_left"], 3)))
    except Exception:
        pass
    o.metric("nm_certificate_expiry_days", "gauge", "Дней до истечения сертификата", certs)

    # ---- блокировки
    bs = app.bans.stats()
    o.metric("nm_bans_active", "gauge", "Активных блокировок IP", [({"source": "auto"}, bs["auto"]),
                                                                    ({"source": "manual"}, bs["manual"])])
    o.metric("nm_bans_suspicious", "gauge", "Подозрительных IP (превысили пороги)", [({}, bs["suspicious"])])

    # ---- защита от атак
    prot = getattr(app, "protection", None)
    if prot is not None:
        o.metric("nm_attacks_total", "counter",
                 "Запросов, отражённых или записанных защитой (вид: waf/challenge/threat/custom/hotlink/honeypot)",
                 [({"site_id": sid, "site": names.get(sid, f"#{sid}"), "kind": kind, "action": act}, v)
                  for (sid, kind, act), v in sorted(prot.totals.items())])
        cs = prot.challenge_stats
        o.metric("nm_challenge_total", "counter",
                 "Проверка браузера: served — показана страница, solved — задача решена, failed — неверное "
                 "решение, passed — запросы с действующим пропуском",
                 [({"result": k}, cs.get(k, 0)) for k in ("served", "solved", "failed", "passed")])
        try:
            on_global, on_sites = prot.active_attack(now)
        except Exception:  # noqa: BLE001
            on_global, on_sites = False, []
        o.metric("nm_under_attack", "gauge", "Режим «Под атакой» включён (site_id=\"*\" — для всех сайтов)",
                 [({"site_id": "*", "site": "(все сайты)"}, 1 if on_global else 0)]
                 + [({"site_id": s, "site": names.get(s, f"#{s}")}, 1) for s in on_sites])
        feeds = []
        try:
            st = prot.feed_status()
            for f in prot.settings().threat_feeds:
                if f.enabled:
                    feeds.append(({"feed": f.id, "name": f.name}, (st.get(f.id) or {}).get("count", 0)))
        except Exception:  # noqa: BLE001
            pass
        o.metric("nm_threat_feed_entries", "gauge", "Адресов и подсетей в подключённом списке угроз", feeds)
        vsum, vages = {}, []
        try:
            vsum = prot.vulndb.summary()
            for k, v in (vsum.get("sources") or {}).items():
                if v.get("updated"):
                    vages.append(({"source": k}, round(now - v["updated"])))
        except Exception:  # noqa: BLE001
            pass
        o.metric("nm_vulndb_entries", "gauge",
                 "База уязвимостей: total — всего, kev — эксплуатируемые (CISA KEV), map — уязвимости с путями "
                 "в фильтре запросов, covered — закрыты встроенными правилами, seen — их пытались эксплуатировать",
                 [({"set": k}, vsum.get(src, 0)) for k, src in (("total", "total"), ("kev", "kev"),
                                                                 ("map", "active_paths"), ("covered", "covered"),
                                                                 ("seen", "seen"))] if vsum else [])
        o.metric("nm_vulndb_source_age_seconds", "gauge", "Секунд с последнего удачного обновления источника базы "
                                                         "уязвимостей", vages)
        o.metric("nm_bot_requests_total", "counter",
                 "Запросы с User-Agent проверяемых роботов: ok — с официальных адресов, fake — поддельные",
                 [({"bot": b, "result": r}, v) for (b, r), v in sorted(prot.bot_totals.items())])

    # ---- сетевая защита
    try:
        netsec_metrics(app, o, now)
    except Exception:  # noqa: BLE001 — остальные метрики отдаются в любом случае
        pass

    # ---- оповещения, журналы, система
    firing = sum(1 for s in app.alerts.status().values() if s.get("state") == "firing")
    o.metric("nm_alerts_firing", "gauge", "Активных оповещений", [({}, firing)])
    o.metric("nm_log_lines_parsed_total", "counter", "Разобрано строк журнала доступа", [({}, agg.parsed)])
    o.metric("nm_log_parse_errors_total", "counter", "Строк журнала, которые не удалось разобрать",
             [({}, agg.parse_errors)])
    sysm = app.stats.system.latest() or {}
    gauges = [("nm_system_cpu_percent", "cpu", "Загрузка CPU, %"), ("nm_system_memory_percent", "mem", "Память, %"),
              ("nm_system_disk_percent", "disk", "Заполнение корневого раздела, %"),
              ("nm_system_load1", "load1", "Load average за 1 минуту")]
    for name, key, h in gauges:
        if sysm.get(key) is not None:
            o.metric(name, "gauge", h, [({}, sysm[key])])
    return o.text()


def netsec_metrics(app, o: Out, now: float) -> None:
    """Брандмауэр, fail2ban, IDS/IPS: только из памяти и базы, без вызова nft / fail2ban-client / suricatasc."""
    fw = getattr(app, "firewall", None)
    if fw is not None:
        from ..netsec.firewall import GUARD_COUNTERS, MAIN_COUNTERS
        cfg = fw.settings()
        names = {**{f"g:{k}": v for k, v in GUARD_COUNTERS.items()}, **{f"m:{k}": v for k, v in MAIN_COUNTERS.items()}}
        names.update({f"m:r_{r.id}": r.name or f"Правило {r.id}" for r in cfg.rules})
        o.metric("nm_firewall_enabled", "gauge", "Брандмауэр панели включён (1) или нет (0)",
                 [({"engine": cfg.engine}, 1 if cfg.enabled else 0)])
        o.metric("nm_firewall_pending_confirm", "gauge", "Применённые правила ждут подтверждения (иначе откатятся)",
                 [({}, 1 if fw.pending else 0)])
        cur = sorted(fw.counters_prev.items())
        o.metric("nm_firewall_packets_total", "counter", "Пакеты по счётчикам nftables панели (сбрасываются при "
                                                         "пересоздании таблиц)",
                 [({"counter": k.split(":", 1)[1], "table": "guard" if k.startswith("g:") else "main",
                    "title": names.get(k, k)}, p) for k, (p, _b) in cur])
        o.metric("nm_firewall_bytes_total", "counter", "Байты по счётчикам nftables панели",
                 [({"counter": k.split(":", 1)[1], "table": "guard" if k.startswith("g:") else "main"}, b)
                  for k, (_p, b) in cur])
        o.metric("nm_firewall_logged_drops_total", "counter", "Отброшенные пакеты из журнала ядра по причине "
                                                              "(с запуска панели)",
                 [({"reason": t}, v) for t, v in sorted(fw.drop_totals.items())])
    f2b = getattr(app, "fail2ban", None)
    if f2b is not None:
        last = app.db.scalar("SELECT MAX(ts) FROM f2b_status") or 0
        rows = app.db.query("SELECT jail, failed, failed_total, banned, banned_total FROM f2b_status WHERE ts=?",
                            (last,)) if last and now - last < 900 else []
        o.metric("nm_fail2ban_up", "gauge", "fail2ban отвечает (по последнему опросу за 15 минут)",
                 [({}, 1 if rows else 0)])
        o.metric("nm_fail2ban_banned", "gauge", "Сейчас забанено в jail'е", [({"jail": r["jail"]}, r["banned"])
                                                                             for r in rows])
        o.metric("nm_fail2ban_failed", "gauge", "Неудачных попыток в окне jail'а сейчас",
                 [({"jail": r["jail"]}, r["failed"]) for r in rows])
        o.metric("nm_fail2ban_bans_total", "counter", "Банов с запуска fail2ban",
                 [({"jail": r["jail"]}, r["banned_total"]) for r in rows])
        o.metric("nm_fail2ban_failures_total", "counter", "Неудачных попыток с запуска fail2ban",
                 [({"jail": r["jail"]}, r["failed_total"]) for r in rows])
    ids = getattr(app, "ids", None)
    if ids is not None:
        cfg = ids.settings()
        perf = ids.perf or {}
        up = bool(perf.get("ts")) and now - perf["ts"] < 300
        o.metric("nm_ids_enabled", "gauge", "IDS/IPS включена в панели", [({"mode": cfg.mode}, 1 if cfg.enabled else 0)])
        o.metric("nm_ids_up", "gauge", "Suricata присылает статистику (последние 5 минут)", [({}, 1 if up else 0)])
        o.metric("nm_ids_alerts_total", "counter", "Срабатывания правил IDS/IPS с запуска панели: severity 1 — "
                                                   "серьёзные; action blocked — заблокированы (IPS)",
                 [({"severity": str(sv), "action": a}, v) for (sv, a), v in sorted(ids.alert_totals.items())])
        if up:
            o.metric("nm_ids_packets_total", "counter", "Пакетов обработано Suricata (с её запуска)",
                     [({}, perf.get("pkts", 0))])
            o.metric("nm_ids_kernel_drops_total", "counter", "Пакетов потеряно ядром до Suricata (не успевает)",
                     [({}, perf.get("kdrops", 0))])
            o.metric("nm_ids_ips_blocked_total", "counter", "Пакетов заблокировано в режиме IPS",
                     [({}, perf.get("ips_blocked", 0))])
            o.metric("nm_ids_memory_bytes", "gauge", "Память потоков и TCP в Suricata", [({}, perf.get("memuse", 0))])
        rs = app.db.kv_get("ids_ruleset", {}) or {}
        if rs.get("built"):
            o.metric("nm_ids_rules_age_seconds", "gauge", "Секунд с последней сборки правил",
                     [({}, round(now - rs["built"]))])
        if rs.get("enabled") is not None:
            o.metric("nm_ids_rules_enabled", "gauge", "Включённых правил", [({}, rs.get("enabled") or 0)])
