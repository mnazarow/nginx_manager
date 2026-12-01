"""Единая хронология адреса по всем уровням защиты и общая оценка угрозы (netsec.threat).

Уровни: брандмауэр (отброшенные пакеты, ловушки), fail2ban (баны), IDS/IPS (срабатывания правил), фильтр запросов
сайтов (атаки на веб) и блокировки панели. Пакеты, срабатывания и атаки сводятся по часам, баны и события — как есть.
"""
from __future__ import annotations

import time
from typing import Any, Dict, List

from .threat import HONEY_TAGS, PROBE_TAGS  # noqa: F401 — прежние имена модуля

LAYER_TITLES = {"firewall": "Брандмауэр", "fail2ban": "fail2ban", "ids": "IDS/IPS", "web": "Фильтр запросов",
                "ban": "Блокировки панели"}


def score(fw, f2b, ids, web, banned: bool, trusted: bool) -> Dict[str, Any]:
    """Общая оценка угрозы (netsec.threat.score) — оставлено для совместимости."""
    from .threat import score as _score
    return _score(web, fw, f2b, ids, banned=banned, trusted=trusted)


def build(app, ip: str, days: int = 7, limit: int = 400) -> Dict[str, Any]:
    db = app.db
    since = time.time() - days * 86400
    items: List[Dict[str, Any]] = []
    fw = db.query("SELECT ts/3600*3600 t, tag, SUM(n) n, GROUP_CONCAT(DISTINCT dport) ports FROM fw_drop_minute "
                  "WHERE src=? AND ts>=? GROUP BY t, tag ORDER BY t DESC LIMIT 500", (ip, since))
    from .firewall import GUARD_COUNTERS, MAIN_COUNTERS
    titles = {**GUARD_COUNTERS, **MAIN_COUNTERS, "policy": "Политика по умолчанию"}
    for r in fw:
        ports = sorted({int(p) for p in (r["ports"] or "").split(",") if p and p != "0"})
        items.append({"ts": r["t"], "layer": "firewall", "n": r["n"], "severity": 2 if r["tag"] in HONEY_TAGS else 3,
                      "title": f"{titles.get(r['tag'], r['tag'])}: отброшено {r['n']}",
                      "detail": ("порты " + ", ".join(map(str, ports[:12])) + (" …" if len(ports) > 12 else ""))
                      if ports else "", "hour": True})
    for r in db.query("SELECT jail, ts, bantime, bancount, failures FROM f2b_bans WHERE ip=? AND ts>=? ORDER BY ts DESC "
                      "LIMIT 200", (ip, since)):
        dur = "навсегда" if r["bantime"] < 0 else f"на {max(1, r['bantime'] // 60)} мин"
        items.append({"ts": r["ts"], "layer": "fail2ban", "n": 1, "severity": 2,
                      "title": f"Бан в {r['jail']} {dur}",
                      "detail": f"{r['failures']} неудачных попыток" + (f", бан №{r['bancount']}" if r["bancount"] > 1
                                                                       else "")})
    for r in db.query("SELECT CAST(ts/3600 AS INTEGER)*3600 t, sid, MAX(msg) msg, MIN(severity) severity, COUNT(*) n, "
                      "SUM(action='blocked') blocked FROM ids_alerts WHERE (src_ip=? OR dst_ip=?) AND ts>=? "
                      "GROUP BY t, sid ORDER BY t DESC LIMIT 500", (ip, ip, since)):
        items.append({"ts": r["t"], "layer": "ids", "n": r["n"], "severity": r["severity"], "sid": r["sid"],
                      "title": r["msg"] or f"sid {r['sid']}",
                      "detail": f"срабатываний {r['n']}" + (f", заблокировано {r['blocked']}" if r["blocked"] else ""),
                      "hour": True})
    web_rows = db.query("SELECT CAST(ts/3600 AS INTEGER)*3600 t, kind, rule, action, COUNT(*) n, MAX(host) host, "
                        "MAX(uri) uri FROM attack_log WHERE ip=? AND ts>=? AND test=0 GROUP BY t, kind, rule, action "
                        "ORDER BY t DESC LIMIT 500", (ip, since))
    prot = getattr(app, "protection", None)
    for r in web_rows:
        title = prot.rule_title(r["kind"], r["rule"]) if prot else f"{r['kind']}/{r['rule']}"
        act = {"blocked": "заблокировано", "detected": "записано", "challenged": "проверка браузера",
               "banned": "заблокирован"}.get(r["action"], r["action"])
        items.append({"ts": r["t"], "layer": "web", "n": r["n"], "severity": 2 if r["action"] == "blocked" else 3,
                      "title": f"{title}: {act} {r['n']}", "detail": f"{r['host'] or ''}{(r['uri'] or '')[:120]}",
                      "hour": True})
    from .threat import web_summary
    web = web_summary(db, ip, since)
    for r in db.query("SELECT ts, level, source, message FROM events WHERE ts>=? AND source IN ('bans','fail2ban','ids',"
                      "'firewall','protection') AND instr(message, ?)>0 ORDER BY ts DESC LIMIT 200", (since, ip)):
        if r["source"] in ("fail2ban",) and r["message"].startswith("Fail2ban: ") and " забанен в " in r["message"]:
            continue  # уже есть из истории банов
        if r["source"] == "ids" and r["message"].startswith("IDS/IPS: ") and " → " in r["message"]:
            continue  # уведомление о срабатывании — уже есть из срабатываний
        items.append({"ts": r["ts"], "layer": "ban" if r["source"] in ("bans", "firewall") else r["source"]
                      if r["source"] in LAYER_TITLES else "ban", "n": 1,
                      "severity": 1 if r["level"] == "error" else 2 if r["level"] == "warning" else 3,
                      "title": r["message"][:300], "detail": "событие"})
    ban = db.one("SELECT * FROM bans WHERE net=? AND (expires_at IS NULL OR expires_at>?)", (ip, time.time()))
    if ban and ban["created_at"] >= since:
        items.append({"ts": ban["created_at"], "layer": "ban", "n": 1, "severity": 2,
                      "title": f"Заблокирован: {ban['reason'] or ban['source']}",
                      "detail": "навсегда" if not ban["expires_at"] else
                      f"до {time.strftime('%d.%m %H:%M', time.localtime(ban['expires_at']))}"})
    items.sort(key=lambda x: -x["ts"])
    fw_sum = db.query("SELECT tag, dport, SUM(n) n FROM fw_drop_minute WHERE src=? AND ts>=? GROUP BY tag, dport",
                      (ip, since))
    f2b = db.query("SELECT jail FROM f2b_bans WHERE ip=? AND ts>=?", (ip, since))
    ids = db.query("SELECT severity, SUM(n) n FROM ids_src_minute WHERE ip=? AND ts>=? GROUP BY severity",
                   (ip, int(since)))
    if not ids:  # поминутная сводка могла ещё не записаться — по журналу срабатываний
        ids = db.query("SELECT severity, COUNT(*) n FROM ids_alerts WHERE (src_ip=? OR dst_ip=?) AND ts>=? GROUP BY "
                       "severity", (ip, ip, since))
    trusted = bool(app.bans.trusted_entry(ip)) if getattr(app, "bans", None) else False
    sc = score(fw_sum, f2b, ids, web, bool(ban), trusted)
    first = min((x["ts"] for x in items), default=None)
    last = max((x["ts"] for x in items), default=None)
    by_layer: Dict[str, int] = {}
    for x in items:
        by_layer[x["layer"]] = by_layer.get(x["layer"], 0) + x["n"]
    return {"timeline": items[:limit], "total_items": len(items), "threat": sc, "first": first, "last": last,
            "layers": by_layer, "layer_titles": LAYER_TITLES}
