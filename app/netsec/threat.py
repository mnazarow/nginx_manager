"""Оценка угрозы адреса 0–100 — одна на всю панель: «Защита от атак» (атакующие, профиль адреса), карточка адреса
сетевой защиты, Telegram (/top, /ip), объявление об активных атакующих, жалобы в AbuseIPDB.

Складывается из атак на сайты (объём, разные правила и сайты, инструмент атаки, ловушки — прежняя оценка фильтра
запросов) и признаков сетевой защиты: порты-ловушки и перебор закрытых портов в брандмауэре, баны fail2ban,
срабатывания IDS/IPS, а также «замечен на нескольких уровнях». Каждое слагаемое видно с баллами.
"""
from __future__ import annotations

import math
from collections import Counter
from typing import Any, Dict, Iterable, List, Optional, Sequence

HONEY_TAGS = ("honey", "honeyhit")
PROBE_TAGS = ("policy", "honey", "honeyhit", "docker")
ATTACK_TOOLS = {"sqlmap", "nuclei", "nikto", "wpscan", "zgrab", "masscan", "nmap", "acunetix", "burp", "zap", "dirbust"}


def web_points(r: Dict[str, Any]) -> int:
    """Атаки на сайты (как раньше считала «Защита от атак»): объём, разнообразие правил, разные сайты, инструмент,
    ловушки. Сама по себе — до 100."""
    sc = min(35, round(12 * math.log2((r.get("n") or 0) + 1))) + min(20, (r.get("rules") or 0) * 5) + \
        min(10, max(0, (r.get("sites") or 1) - 1) * 5)
    tool = r.get("tool")
    if tool in ATTACK_TOOLS:
        sc += 30
    elif tool and tool not in ("browser", "other", "bot"):
        sc += 15
    if "honeypot" in (r.get("kinds") or ""):
        sc += 15
    return min(100, sc)


def score(web: Optional[Dict[str, Any]], fw: Sequence[Dict[str, Any]] = (), f2b: Sequence[Dict[str, Any]] = (),
          ids: Sequence[Dict[str, Any]] = (), banned: bool = False, trusted: bool = False) -> Dict[str, Any]:
    """{score, level, parts}: web — {n, rules, sites, tool, kinds}; fw — строки {tag, dport, n}; f2b — {jail};
    ids — {severity, n}."""
    if trusted:
        return {"score": 0, "level": "trusted", "parts": [{"points": 0, "text": "адрес в доверенных"}]}
    parts: List[Dict[str, Any]] = []

    def add(points: float, text: str) -> None:
        p = int(round(points))
        if p > 0:
            parts.append({"points": p, "text": text})
    web = web or {}
    if web.get("n"):
        w = web_points(web)
        bits = [f"правил {web['rules']}" if (web.get("rules") or 0) > 1 else "",
                f"сайтов {web['sites']}" if (web.get("sites") or 0) > 1 else "",
                f"инструмент — {web.get('tool_title') or web['tool']}" if web.get("tool") and
                web["tool"] not in ("browser", "other", "bot") else "",
                "ловушки сайтов" if "honeypot" in (web.get("kinds") or "") else ""]
        add(w, f"атак на сайты: {web['n']}" + (f" ({', '.join(b for b in bits if b)})" if any(bits) else ""))
    drops = sum(r.get("n") or 0 for r in fw)
    ports = {r["dport"] for r in fw if r.get("dport") and (r["tag"] in PROBE_TAGS or str(r["tag"]).startswith("r_"))}
    honey = sum(r.get("n") or 0 for r in fw if r["tag"] in HONEY_TAGS)
    if honey:
        add(20, f"стучался в порты-ловушки ({honey})")
    if len(ports) >= 3:
        add(min(20, len(ports) * 1.5), f"перебирал закрытые порты: {len(ports)}")
    if drops:
        add(min(10, 3 * math.log10(drops + 1)), f"отброшено пакетов: {drops}")
    if f2b:
        jails = sorted({r["jail"] for r in f2b})
        add(min(25, 10 * len(f2b)), f"банов fail2ban: {len(f2b)} ({', '.join(jails[:3])})")
    sev1 = sum(r["n"] for r in ids if r["severity"] == 1)
    sev2 = sum(r["n"] for r in ids if r["severity"] == 2)
    if sev1:
        add(25 + min(10, 4 * math.log10(sev1 + 1)), f"серьёзных срабатываний IDS/IPS: {sev1}")
    elif sev2:
        add(10 + min(5, 2 * math.log10(sev2 + 1)), f"срабатываний IDS/IPS средней важности: {sev2}")
    elif ids:
        add(3, "информационные срабатывания IDS/IPS")
    layers = sum(bool(x) for x in (fw, f2b, ids, web.get("n")))
    if layers >= 2:
        add(5 * (layers - 1), f"замечен на {layers} уровнях защиты")
    if banned:
        add(5, "сейчас заблокирован")
    total = min(100, sum(p["points"] for p in parts))
    level = "high" if total >= 70 else "medium" if total >= 40 else "low" if total else "none"
    return {"score": total, "level": level, "parts": sorted(parts, key=lambda x: -x["points"]), "layers": layers}


def netsec_signals(db, ips: Iterable[str], since: float) -> Dict[str, Dict[str, List[Dict[str, Any]]]]:
    """Признаки сетевой защиты для многих адресов сразу (по 500 за запрос)."""
    ips = [ip for ip in dict.fromkeys(ips) if ip]
    out: Dict[str, Dict[str, List[Dict[str, Any]]]] = {ip: {"fw": [], "f2b": [], "ids": []} for ip in ips}
    for i in range(0, len(ips), 500):
        part = ips[i:i + 500]
        q = ",".join("?" * len(part))
        try:
            for r in db.query(f"SELECT src ip, tag, dport, SUM(n) n FROM fw_drop_minute WHERE ts>=? AND src IN ({q}) "
                              "GROUP BY src, tag, dport", [int(since), *part]):
                out[r["ip"]]["fw"].append(r)
            for r in db.query(f"SELECT ip, jail FROM f2b_bans WHERE ts>=? AND ip IN ({q})", [since, *part]):
                out[r["ip"]]["f2b"].append(r)
            for r in db.query(f"SELECT ip, severity, SUM(n) n FROM ids_src_minute WHERE ts>=? AND ip IN ({q}) "
                              "GROUP BY ip, severity", [int(since), *part]):
                out[r["ip"]]["ids"].append(r)
        except Exception:  # noqa: BLE001 — нет таблиц сетевой защиты (старая база в тестах)
            break
    return out


def enrich(db, rows: List[Dict[str, Any]], since: float) -> None:
    """Строки атакующих «Защиты от атак» ({ip, n, rules, sites, tool, kinds, banned}) → общая оценка угрозы с учётом
    брандмауэра, fail2ban и IDS/IPS; поле layers — на скольких уровнях замечен."""
    sig = netsec_signals(db, [r["ip"] for r in rows], since)
    for r in rows:
        s = sig.get(r["ip"]) or {"fw": [], "f2b": [], "ids": []}
        res = score(r, s["fw"], s["f2b"], s["ids"], banned=bool(r.get("banned")))
        r["score"], r["threat"], r["layers"] = res["score"], res["parts"], res["layers"]


def web_summary(db, ip: str, since: float) -> Dict[str, Any]:
    """Атаки адреса на сайты для оценки: число, правила, сайты, виды, инструмент по User-Agent."""
    try:
        from ..protection.service import TOOL_TITLES, classify_ua, pick_tool
    except Exception:  # noqa: BLE001
        return {}
    w = db.one("SELECT COUNT(*) n, COUNT(DISTINCT kind || rule) rules, COUNT(DISTINCT site) sites, "
               "GROUP_CONCAT(DISTINCT kind) kinds FROM attack_log WHERE ip=? AND ts>=? AND test=0", (ip, since)) or {}
    c: Counter = Counter()
    for u in db.query("SELECT ua, COUNT(*) n FROM attack_log WHERE ip=? AND ts>=? AND test=0 GROUP BY ua", (ip, since)):
        c[classify_ua(u["ua"] or "")] += u["n"]
    tool = pick_tool(c) if c else ""
    return {**w, "tool": tool, "tool_title": TOOL_TITLES.get(tool, tool)}
