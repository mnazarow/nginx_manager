"""IDS/IPS: события eve.json — разбор, трафик (TLS, DNS, аномалии), файлы, автоблокировка, отчёты.

Часть сервиса IdsService (примесь EveMixin); отдельный модуль ради размера ids.py.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import re
import time
from collections import Counter
from typing import Any, Dict, List, Optional, Sequence

from .ids_rules import ET_CATEGORIES, NOISY_CATEGORIES, effective_severity
from .models import IdsSettings

log = logging.getLogger("nm.ids")


EVENT_TYPE_RE = re.compile(r'"event_type"\s*:\s*"([a-z_]+)"')
INGEST_TYPES = {"alert", "stats", "drop", "tls", "dns", "anomaly", "fileinfo"}
TRAFFIC_KEYS_PER_HOUR = 3000
TRAFFIC_KINDS = {"ja3": "Отпечатки TLS-клиентов (JA3)", "sni": "Запрошенные имена (SNI)",
                 "tls_out": "Исходящие TLS-соединения сервера", "dns": "DNS-запросы сервера",
                 "nxdomain": "Несуществующие домены (NXDOMAIN)", "anomaly": "Аномалии протоколов"}


CDN_DOMAINS = {"cloudfront.net", "akamaiedge.net", "akamai.net", "akamaized.net", "edgekey.net", "edgesuite.net",
               "googlevideo.com", "googleusercontent.com", "gvt1.com", "amazonaws.com", "azureedge.net",
               "azurefd.net", "windows.net", "fastly.net", "fastlylb.net", "cdn77.org", "cloudflare.net",
               "cloudflare-dns.com", "llnwd.net", "trafficmanager.net", "elb.amazonaws.com", "r2.dev", "b-cdn.net",
               "digitaloceanspaces.com", "herokuapp.com", "vercel-dns.com", "netlify.app", "yandex.net"}


def dga_score(name: str) -> int:
    """0–100: насколько домен похож на сгенерированный алгоритмом (DGA): длинная случайная метка, высокая энтропия,
    цифры вперемешку с буквами, длинные цепочки согласных. Грубая эвристика — повод посмотреть, не приговор."""
    import math
    labels = [x for x in name.lower().strip(".").split(".") if x]
    if len(labels) < 2:
        return 0
    if labels[-1] in ("arpa", "local", "localhost", "internal", "lan") or name.endswith((".in-addr.arpa", ".ip6.arpa")):
        return 0
    if ".".join(labels[-2:]) in CDN_DOMAINS:  # у CDN и облаков случайные имена — норма
        return 0
    lab = max(labels[:-1], key=len)
    if len(lab) < 8 or lab.startswith("xn--"):
        return 0
    freq = Counter(lab)
    ent = -sum(c / len(lab) * math.log2(c / len(lab)) for c in freq.values())
    digits = sum(ch.isdigit() for ch in lab) / len(lab)
    vowels = sum(ch in "aeiouy" for ch in lab) / len(lab)
    run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", lab)), default=0)
    score = 0.0
    score += min(35, max(0, (ent - 2.8) * 30))
    score += min(20, max(0, (len(lab) - 10) * 2))
    score += 20 if 0.15 < digits < 0.7 else 0
    score += 15 if vowels < 0.2 else 0
    score += min(15, max(0, (run - 3) * 5))
    if "-" in lab:
        score -= 15
    return int(max(0, min(100, score)))


class EveMixin:
    """Обработка событий Suricata и отчёты по ним. Состояние (буферы, настройки, репутация) — в IdsService."""

    # ---------------------------------------------------------------- события eve.json
    def ingest(self, lines: Sequence[str]) -> int:
        n = 0
        for line in lines:
            m = EVENT_TYPE_RE.search(line[:400])
            if not m or m.group(1) not in INGEST_TYPES:
                continue
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if not isinstance(ev, dict):
                continue
            et = ev.get("event_type")
            if et == "alert":
                self.observe_alert(ev)
                n += 1
            elif et == "stats":
                self.observe_stats(ev)
            elif et in ("tls", "dns", "anomaly"):
                try:
                    self.observe_traffic(et, ev)
                except Exception:  # noqa: BLE001 — странное событие не должно ломать разбор журнала
                    pass
            elif et == "fileinfo":
                try:
                    self.observe_file(ev)
                except Exception:  # noqa: BLE001
                    pass
        return n

    # ---------------------------------------------------------------- трафик: TLS (JA3), DNS сервера, аномалии
    def _traffic(self, ts: float, kind: str, key: str, sample: Dict[str, Any]) -> None:
        hour = int(ts // 3600 * 3600)
        k = (hour, kind, key[:200])
        if k not in self.traffic:
            if self.traffic_keys[(hour, kind)] >= TRAFFIC_KEYS_PER_HOUR:
                k = (hour, kind, "(прочие)")
            else:
                self.traffic_keys[(hour, kind)] += 1
        cur = self.traffic.get(k)
        if cur:
            cur[0] += 1
        else:
            self.traffic[k] = [1, {x: y for x, y in sample.items() if y}]

    def reputation_hit(self, kind: str, key: str, ip: str, reason: str, text: str, level: str = "warning") -> None:
        from .reputation import notify_once
        if notify_once(self.db, f"{kind}:{key}:{ip}"):
            self.db.event(level, "ids", f"IDS/IPS: {text}", {"ip": ip, kind: key, "reason": reason,
                                                             "attacker": kind == "ja3"})

    def observe_file(self, ev: Dict[str, Any]) -> None:
        """Файл в трафике (fileinfo с хешем): записать и сверить со списками вредоносов."""
        from .reputation import file_row
        row = file_row(ev)
        if not row:
            return
        name, size, magic, proto, host, sha, md5 = row
        src, dst = str(ev.get("src_ip") or ""), str(ev.get("dest_ip") or "")
        verdict = self.reputation.file(sha) or ""
        direction = "out" if self.is_home(src) and not self.is_home(dst) else "in"
        self.file_rows.append((_ts(ev.get("timestamp")) or time.time(), sha, md5, name, size, magic, proto, src, dst,
                               host, direction, verdict, "список" if verdict else "", ""))
        if verdict:
            peer = dst if self.is_home(src) else src
            self.reputation_hit("file", sha, peer, verdict, f"{_what('файл', verdict)} в трафике: {name or sha[:16]} "
                                f"({proto or 'протокол?'}, {src} → {dst})", level="error")

    def files_report(self, start: float, end: float, limit: int = 100) -> Dict[str, Any]:
        rows = self.db.query("SELECT sha256, MAX(filename) filename, MAX(size) size, MAX(magic) magic, MAX(app_proto) "
                             "app_proto, COUNT(*) n, MAX(ts) last, MAX(verdict) verdict, MAX(host) host, "
                             "GROUP_CONCAT(DISTINCT src_ip) srcs FROM ids_files WHERE ts>=? AND ts<? GROUP BY sha256 "
                             "ORDER BY verdict DESC, n DESC LIMIT ?", (start, end, limit))
        return {"files": rows, "bad": sum(1 for r in rows if r["verdict"]),
                "total": self.db.scalar("SELECT COUNT(*) FROM ids_files WHERE ts>=? AND ts<?", (start, end)) or 0,
                "reputation": self.reputation.counts(), "enabled": "fileinfo" in self.settings().eve_types}

    def observe_traffic(self, et: str, ev: Dict[str, Any]) -> None:
        ts = _ts(ev.get("timestamp")) or time.time()
        src, dst = str(ev.get("src_ip") or ""), str(ev.get("dest_ip") or "")
        src_home, dst_home = self.is_home(src), self.is_home(dst)
        if et == "tls":
            t = ev.get("tls") or {}
            sni = str(t.get("sni") or "")[:200]
            ja3 = (t.get("ja3") or {}) if isinstance(t.get("ja3"), dict) else {}
            bad = self.reputation.ja3(ja3.get("hash") or "") if ja3.get("hash") else None
            if src_home and not dst_home:  # сервер сам ходит наружу по TLS
                self._traffic(ts, "tls_out", sni or dst, {"dst": dst, "port": ev.get("dest_port"),
                                                           "ja3": ja3.get("hash"), "version": t.get("version")})
                if bad:
                    self.reputation_hit("ja3_out", ja3["hash"], dst, bad, f"сервер подключается к {dst} ({sni or 'без SNI'}) "
                                        f"TLS-клиентом {_what('с отпечатком', bad)} — проверьте программы на сервере",
                                        level="error")
                return
            if bad:
                self.reputation_hit("ja3", ja3["hash"], src, bad, f"{src} подключается TLS-клиентом "
                                    f"{_what('с отпечатком', bad)} (JA3 {ja3['hash'][:12]}…)")
            if ja3.get("hash"):
                self._traffic(ts, "ja3", str(ja3["hash"]), {"src": src, "sni": sni,
                                                             "string": str(ja3.get("string") or "")[:300],
                                                             "version": t.get("version")})
            self._traffic(ts, "sni", sni or "(без SNI)", {"src": src, "version": t.get("version")})
        elif et == "dns":
            d = ev.get("dns") or {}
            name = str(d.get("rrname") or "").rstrip(".").lower()[:200]
            if not name:
                return
            if d.get("type") == "query" and src_home and not dst_home:
                self._traffic(ts, "dns", name, {"rrtype": d.get("rrtype"), "server": dst})
            elif d.get("type") == "answer" and str(d.get("rcode") or "").upper() == "NXDOMAIN" and \
                    (dst_home or src_home):
                self._traffic(ts, "nxdomain", name, {"rrtype": d.get("rrtype")})
        elif et == "anomaly":
            a = ev.get("anomaly") or {}
            key = str(a.get("event") or a.get("code") or a.get("type") or "unknown")[:120]
            self._traffic(ts, "anomaly", key, {"type": a.get("type"), "layer": a.get("layer"),
                                               "src": src, "proto": ev.get("app_proto") or ev.get("proto")})

    def observe_alert(self, ev: Dict[str, Any]) -> None:
        a = ev.get("alert") or {}
        try:
            sid = int(a.get("signature_id") or 0)
        except (TypeError, ValueError):
            return
        meta0 = a.get("metadata") if isinstance(a.get("metadata"), dict) else {}
        sev = effective_severity(a.get("severity"), meta0.get("signature_severity"))
        ts = _ts(ev.get("timestamp")) or time.time()
        src, dst = str(ev.get("src_ip") or ""), str(ev.get("dest_ip") or "")
        action = "blocked" if a.get("action") == "blocked" else "allowed"
        cat = a.get("category") or ""
        sig = str(a.get("signature") or "")[:300]
        geo = self.app.stats.geoip if getattr(self.app, "stats", None) else None
        attacker = dst if self.is_home(src) and not self.is_home(dst) else src
        cc = geo.country(attacker) if geo and attacker else ""
        http = ev.get("http") or {}
        tls = ev.get("tls") or {}
        host = str(http.get("hostname") or tls.get("sni") or (ev.get("dns") or {}).get("rrname") or "")[:200]
        url = str(http.get("url") or "")[:500]
        meta = a.get("metadata") or {}
        extra = {"ua": str(http.get("http_user_agent") or "")[:200], "status": http.get("status"),
                 "method": http.get("http_method"), "flow_id": ev.get("flow_id"), "community_id": ev.get("community_id"),
                 "mitre": (meta.get("mitre_tactic_name") or [None])[0] if isinstance(meta, dict) else None,
                 "cve": (meta.get("cve") or [None])[0] if isinstance(meta, dict) else None}
        minute = int(ts // 60 * 60)
        self.alert_rows.append((ts, sid, int(a.get("gid") or 1), int(a.get("rev") or 0), sig, cat[:120], sev, action,
                                str(ev.get("proto") or "")[:10], src, _int(ev.get("src_port")), dst,
                                _int(ev.get("dest_port")), str(ev.get("app_proto") or "")[:20], cc, host, url,
                                json.dumps({k: v for k, v in extra.items() if v}, ensure_ascii=False)[:2000]))
        self.minute[(minute, sid, sev, cat[:120], action)] += 1
        self.alert_totals[(sev, action)] += 1
        key = (minute, attacker)
        cur = self.src_minute.get(key)
        if cur:
            cur[0] += 1
            cur[1] = min(cur[1], sev)
        else:
            self.src_minute[key] = [1, sev, cc]
        cfg = self.settings_cached()
        if attacker and not self.is_home(attacker):
            self.maybe_autoban(cfg, attacker, sev, sig, ts, cc)
        if cfg.notify_severity and sev <= cfg.notify_severity and time.time() - self.notified.get(sid, 0) > 300:
            self.notified[sid] = time.time()
            self.db.event("error" if sev == 1 else "warning", "ids",
                          f"IDS/IPS: {sig} — {attacker or src} → {dst}:{ev.get('dest_port')} "
                          f"({'заблокировано' if action == 'blocked' else 'обнаружено'})",
                          {"ip": attacker, "sid": sid, "severity": sev})

    def maybe_autoban(self, cfg: IdsSettings, ip: str, sev: int, sig: str, ts: float, cc: str) -> None:
        if not cfg.autoban or sev > cfg.autoban_severity:
            return
        hits = [t for t in self.autoban_hits[ip] if ts - t < cfg.autoban_minutes_window * 60] + [ts]
        self.autoban_hits[ip] = hits
        if len(hits) < cfg.autoban_count:
            return
        self.autoban_hits.pop(ip, None)
        try:
            self.app.bans.add(ip, cfg.autoban_ban_minutes, f"IDS/IPS: {sig[:150]}", source="auto", rule="ids",
                              details={"hits": len(hits)}, country=cc)
            self.db.event("warning", "ids", f"IDS/IPS: {ip} заблокирован на {cfg.autoban_ban_minutes} мин после "
                          f"{len(hits)} серьёзных срабатываний ({sig[:120]})", {"ip": ip})
        except ValueError:
            pass  # доверенный адрес

    def observe_stats(self, ev: Dict[str, Any]) -> None:
        s = ev.get("stats") or {}
        cap = s.get("capture") or {}
        dec = s.get("decoder") or {}
        det = s.get("detect") or {}
        flow = s.get("flow") or {}
        ips = s.get("ips") or {}
        cur = {"pkts": cap.get("kernel_packets", dec.get("pkts", 0)), "kdrops": cap.get("kernel_drops", 0),
               "bytes": dec.get("bytes", 0), "alerts": det.get("alert", 0), "flows": flow.get("total", 0),
               "invalid": dec.get("invalid", 0), "ips_blocked": ips.get("blocked", 0),
               "ips_accepted": ips.get("accepted", 0)}
        cur = {k: int(v or 0) for k, v in cur.items()}
        mem = int((flow.get("memuse") or 0) + ((s.get("tcp") or {}).get("memuse") or 0))
        uptime = int(s.get("uptime") or 0)
        ts = _ts(ev.get("timestamp")) or time.time()
        minute = int(ts // 60 * 60)
        prev = self.perf_prev
        delta = {k: (v - prev.get(k, v)) if v >= prev.get(k, 0) else v for k, v in cur.items()} if prev else \
            {k: 0 for k in cur}
        self.perf_prev = cur
        self.perf = {"ts": ts, "uptime": uptime, "memuse": mem, **cur,
                     "drop_pct": round(cur["kdrops"] / cur["pkts"] * 100, 3) if cur["pkts"] else 0.0}
        if any(delta.values()):
            self.db.execute("INSERT INTO ids_perf(ts, pkts, kdrops, bytes, alerts, flows, invalid, blocked, memuse, "
                            "uptime) VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT(ts) DO UPDATE SET pkts=pkts+excluded.pkts, "
                            "kdrops=kdrops+excluded.kdrops, bytes=bytes+excluded.bytes, alerts=alerts+excluded.alerts, "
                            "flows=flows+excluded.flows, invalid=invalid+excluded.invalid, "
                            "blocked=blocked+excluded.blocked, memuse=excluded.memuse, uptime=excluded.uptime",
                            (minute, delta["pkts"], delta["kdrops"], delta["bytes"], delta["alerts"], delta["flows"],
                             delta["invalid"], delta["ips_blocked"], mem, uptime))

    def flush(self) -> int:
        rows, self.alert_rows = self.alert_rows, []
        mins, self.minute = self.minute, Counter()
        srcs, self.src_minute = self.src_minute, {}
        files, self.file_rows = self.file_rows, []
        if files:
            self.db.executemany("INSERT INTO ids_files(ts, sha256, md5, filename, size, magic, app_proto, src_ip, "
                                "dst_ip, host, direction, verdict, source, signature) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                files[-5000:])
        traffic, self.traffic = self.traffic, {}
        if traffic:
            try:
                self.notify_dga([k[2] for k in traffic if k[1] in ("dns", "nxdomain")])
            except Exception:  # noqa: BLE001
                log.exception("DGA")
            hour_now = int(time.time() // 3600 * 3600)
            self.traffic_keys = Counter({k: v for k, v in self.traffic_keys.items() if k[0] >= hour_now - 3600})
            self.db.executemany(
                "INSERT INTO ids_traffic(ts, kind, key, n, extra) VALUES(?,?,?,?,?) ON CONFLICT(ts, kind, key) "
                "DO UPDATE SET n=n+excluded.n", [(*k, v[0], json.dumps(v[1], ensure_ascii=False)[:1000])
                                                  for k, v in traffic.items()])
        if rows:
            self.db.executemany("INSERT INTO ids_alerts(ts, sid, gid, rev, msg, category, severity, action, proto, "
                                "src_ip, src_port, dst_ip, dst_port, app_proto, country, host, url, extra) "
                                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        if mins:
            self.db.executemany("INSERT INTO ids_minute(ts, sid, severity, category, action, n) VALUES(?,?,?,?,?,?) "
                                "ON CONFLICT(ts, sid, action) DO UPDATE SET n=n+excluded.n",
                                [(*k, v) for k, v in mins.items()])
        if srcs:
            self.db.executemany("INSERT INTO ids_src_minute(ts, ip, n, severity, country) VALUES(?,?,?,?,?) "
                                "ON CONFLICT(ts, ip) DO UPDATE SET n=n+excluded.n, severity=MIN(severity, "
                                "excluded.severity)", [(k[0], k[1], v[0], v[1], v[2]) for k, v in srcs.items()])
        return len(rows)

    def notify_dga(self, names: Sequence[str]) -> List[str]:
        """Сервер впервые запрашивает домен, похожий на сгенерированный (оценка 75+) — событие (раз на домен)."""
        if not names or not self.settings_cached().notify_dga:
            return []
        checked = getattr(self, "_dga_checked", None)
        if checked is None or len(checked) > 100000:
            checked = self._dga_checked = set()
        cand = [n for n in dict.fromkeys(names) if n not in checked]
        checked.update(cand)
        hits = [(n, dga_score(n)) for n in cand]
        hits = [(n, sc) for n, sc in hits if sc >= 75]
        if not hits:
            return []
        done = set(self.db.kv_get("ids_dga_notified", []) or [])
        new = [(n, sc) for n, sc in hits if n not in done]
        for n, sc in new[:10]:
            self.db.event("warning", "ids", f"IDS/IPS: сервер запрашивает домен, похожий на сгенерированный: {n} "
                          f"(похожесть {sc}) — так вредоносы ищут свои серверы управления. Проверьте, какая программа "
                          "его запрашивает", {"domain": n, "score": sc})
        if new:
            self.db.kv_set("ids_dga_notified", (sorted(done) + [n for n, _ in new])[-2000:])
        return [n for n, _ in new]

    def cleanup(self) -> None:
        cut = time.time() - self.settings().keep_days * 86400
        for t in ("ids_alerts", "ids_minute", "ids_src_minute", "ids_perf", "ids_traffic", "ids_files"):
            self.db.execute(f"DELETE FROM {t} WHERE ts<?", (cut,))

    def series(self, start: float, end: float) -> Dict[str, Any]:
        span = max(60, end - start)
        step = 60 if span <= 6 * 3600 else 300 if span <= 2 * 86400 else 3600
        ts = list(range(int(start) // step * step, int(end), step))
        idx = {t: i for i, t in enumerate(ts)}
        sev: Dict[str, List[int]] = {k: [0] * len(ts) for k in ("1", "2", "3")}
        blocked = [0] * len(ts)
        for r in self.db.query("SELECT ts/? * ? t, severity, action, SUM(n) n FROM ids_minute WHERE ts>=? AND ts<? "
                               "GROUP BY t, severity, action", (step, step, int(start), int(end))):
            if r["t"] in idx:
                sev[str(min(3, max(1, r["severity"])))][idx[r["t"]]] += r["n"]
                if r["action"] == "blocked":
                    blocked[idx[r["t"]]] += r["n"]
        perf: Dict[str, List[float]] = {k: [0] * len(ts) for k in ("pkts", "kdrops", "bytes", "flows", "blocked")}
        for r in self.db.query("SELECT ts/? * ? t, SUM(pkts) pkts, SUM(kdrops) kdrops, SUM(bytes) bytes, SUM(flows) "
                               "flows, SUM(blocked) blocked FROM ids_perf WHERE ts>=? AND ts<? GROUP BY t",
                               (step, step, int(start), int(end))):
            if r["t"] in idx:
                for k in perf:
                    perf[k][idx[r["t"]]] = r[k] or 0
        return {"ts": ts, "step": step, "severity": sev, "blocked": blocked, "perf": perf}

    def tops(self, start: float, end: float, limit: int = 20) -> Dict[str, Any]:
        p = (int(start), int(end), limit)
        sigs = self.db.query("SELECT sid, SUM(n) n, MIN(severity) severity, MAX(category) category, "
                             "SUM(CASE WHEN action='blocked' THEN n ELSE 0 END) blocked FROM ids_minute WHERE ts>=? "
                             "AND ts<? GROUP BY sid ORDER BY n DESC LIMIT ?", p)
        if sigs:
            names = {r["sid"]: r for r in self.rules_db.query(
                f"SELECT sid, msg, cve, mitre FROM rules WHERE sid IN ({','.join('?' * len(sigs))})",
                [s["sid"] for s in sigs])}
            last = {r["sid"]: r["msg"] for r in self.db.query(
                f"SELECT sid, MAX(msg) msg FROM ids_alerts WHERE sid IN ({','.join('?' * len(sigs))}) GROUP BY sid",
                [s["sid"] for s in sigs])}
            for s in sigs:
                n = names.get(s["sid"]) or {}
                s["msg"] = n.get("msg") or last.get(s["sid"], f"sid {s['sid']}")
                s["cve"] = n.get("cve", "")
                s["mitre"] = n.get("mitre", "")
        a = (start, end, limit)
        new_sigs = self.db.query("SELECT sid, MIN(ts) first, SUM(n) n FROM ids_minute GROUP BY sid HAVING first>=? AND "
                                 "first<? ORDER BY first DESC LIMIT ?", p)
        if new_sigs:
            names = {r["sid"]: r["msg"] for r in self.rules_db.query(
                f"SELECT sid, msg FROM rules WHERE sid IN ({','.join('?' * len(new_sigs))})", [x["sid"] for x in new_sigs])}
            for x in new_sigs:
                x["msg"] = names.get(x["sid"], "")
        return {
            "signatures": sigs,
            "attackers": self.db.query("SELECT ip key, SUM(n) n, MIN(severity) severity, MAX(country) country FROM "
                                       "ids_src_minute WHERE ts>=? AND ts<? GROUP BY ip ORDER BY n DESC LIMIT ?", p),
            "categories": self.db.query("SELECT category key, SUM(n) n FROM ids_minute WHERE ts>=? AND ts<? "
                                        "GROUP BY category ORDER BY n DESC LIMIT ?", p),
            "ports": self.db.query("SELECT dst_port key, proto, COUNT(*) n FROM ids_alerts WHERE ts>=? AND ts<? "
                                   "GROUP BY dst_port, proto ORDER BY n DESC LIMIT ?", a),
            "countries": self.db.query("SELECT country key, SUM(n) n, COUNT(DISTINCT ip) ips FROM ids_src_minute "
                                       "WHERE ts>=? AND ts<? AND country!='' GROUP BY country ORDER BY n DESC "
                                       "LIMIT ?", p),
            "protocols": self.db.query("SELECT CASE app_proto WHEN '' THEN proto ELSE app_proto END key, COUNT(*) n "
                                       "FROM ids_alerts WHERE ts>=? AND ts<? GROUP BY key ORDER BY n DESC LIMIT ?", a),
            "mitre": self.db.query("SELECT json_extract(extra, '$.mitre') key, COUNT(*) n FROM ids_alerts WHERE "
                                   "ts>=? AND ts<? AND json_extract(extra, '$.mitre') IS NOT NULL GROUP BY key ORDER "
                                   "BY n DESC LIMIT ?", a),
            "hosts": self.db.query("SELECT host key, COUNT(*) n FROM ids_alerts WHERE ts>=? AND ts<? AND host!='' "
                                   "GROUP BY host ORDER BY n DESC LIMIT ?", a),
            "heatmap": self.db.query("SELECT CAST(strftime('%w', ts, 'unixepoch', 'localtime') AS INTEGER) dow, "
                                     "CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) hour, SUM(n) n "
                                     "FROM ids_minute WHERE ts>=? AND ts<? GROUP BY dow, hour",
                                     (int(start), int(end))),
            "new_signatures": new_sigs,
            "totals": self.db.one("SELECT SUM(n) n, SUM(CASE WHEN action='blocked' THEN n ELSE 0 END) blocked, "
                                  "SUM(CASE WHEN severity=1 THEN n ELSE 0 END) high, COUNT(DISTINCT sid) sigs FROM "
                                  "ids_minute WHERE ts>=? AND ts<?", (int(start), int(end))) or {},
            "attackers_n": self.db.scalar("SELECT COUNT(DISTINCT ip) FROM ids_src_minute WHERE ts>=? AND ts<?",
                                          (int(start), int(end))) or 0,
        }

    def traffic_report(self, start: float, end: float, limit: int = 30) -> Dict[str, Any]:
        """Вкладка «Трафик»: TLS-клиенты по JA3, запрошенные SNI, исходящий TLS и DNS сервера, NXDOMAIN, аномалии."""
        cfg = self.settings()
        a, b = int(start) // 3600 * 3600, int(end)
        out: Dict[str, Any] = {"enabled_types": cfg.eve_types, "kinds": TRAFFIC_KINDS}
        for kind in TRAFFIC_KINDS:
            rows = self.db.query("SELECT key, SUM(n) n, MAX(extra) extra, MIN(ts) first, MAX(ts) last FROM ids_traffic "
                                 "WHERE kind=? AND ts>=? AND ts<? GROUP BY key ORDER BY n DESC LIMIT ?",
                                 (kind, a, b, limit))
            for r in rows:
                try:
                    r["extra"] = json.loads(r["extra"] or "{}")
                except ValueError:
                    r["extra"] = {}
            if kind in ("ja3", "tls_out"):
                for r in rows:
                    h = r["key"] if kind == "ja3" else (r["extra"] or {}).get("ja3") or ""
                    r["bad"] = self.reputation.ja3(h) if h else None
            out[kind] = rows
            out[kind + "_total"] = self.db.scalar("SELECT SUM(n) FROM ids_traffic WHERE kind=? AND ts>=? AND ts<?",
                                                  (kind, a, b)) or 0
            out[kind + "_keys"] = self.db.scalar("SELECT COUNT(DISTINCT key) FROM ids_traffic WHERE kind=? AND ts>=? "
                                                 "AND ts<?", (kind, a, b)) or 0
        # домены, похожие на сгенерированные (DGA): среди DNS-запросов сервера и NXDOMAIN
        cand = self.db.query("SELECT key, kind, SUM(n) n FROM ids_traffic WHERE kind IN ('dns','nxdomain') AND ts>=? "
                             "AND ts<? GROUP BY key, kind ORDER BY n DESC LIMIT 5000", (a, b))
        dga: Dict[str, Dict[str, Any]] = {}
        for r in cand:
            cur = dga.get(r["key"])
            if cur:  # один домен: запрос сервера и ответ NXDOMAIN — одной строкой
                cur["kinds"].append(r["kind"])
                cur["n"] = max(cur["n"], r["n"])
                continue
            sc = dga_score(r["key"])
            if sc >= 60:
                dga[r["key"]] = {"key": r["key"], "kinds": [r["kind"]], "n": r["n"], "score": sc}
        out["dga"] = sorted(dga.values(), key=lambda x: (-x["score"], -x["n"]))[:limit]
        # новые за период отпечатки JA3 и домены (раньше не встречались)
        out["new_ja3"] = self.db.query("SELECT key, SUM(n) n, MIN(ts) first FROM ids_traffic WHERE kind='ja3' GROUP BY "
                                       "key HAVING first>=? AND first<? ORDER BY n DESC LIMIT ?", (a, b, limit))
        out["new_out"] = self.db.query("SELECT key, kind, SUM(n) n, MIN(ts) first FROM ids_traffic WHERE kind IN "
                                       "('tls_out','dns') GROUP BY key, kind HAVING first>=? AND first<? AND "
                                       "first>(SELECT MIN(ts) FROM ids_traffic)+86400 ORDER BY first DESC LIMIT ?",
                                       (a, b, limit))
        ours = set()
        try:
            for _sid, site in (self.app.last_applied_state() or self.app.nginx.load_state()).sites:
                ours.update(d.lower() for d in site.domains)
        except Exception:  # noqa: BLE001
            pass
        for r in out["sni"]:
            k = r["key"].lower()
            r["ours"] = k in ours or any(d.startswith("*.") and k.endswith(d[1:]) for d in ours)
        return out

    def noise(self, days: int = 7, limit: int = 15) -> Dict[str, Any]:
        """Самые «шумные» правила: доля срабатываний, источники и что с ними можно сделать."""
        since = int(time.time() - days * 86400)
        total = self.db.scalar("SELECT SUM(n) FROM ids_minute WHERE ts>=?", (since,)) or 0
        rows = self.db.query("SELECT sid, SUM(n) n, MIN(severity) severity, MAX(category) category, "
                             "SUM(CASE WHEN action='blocked' THEN n ELSE 0 END) blocked, COUNT(DISTINCT ts/86400) days "
                             "FROM ids_minute WHERE ts>=? GROUP BY sid ORDER BY n DESC LIMIT ?", (since, limit))
        cfg = self.settings()
        home = self.home_nets()
        sup = {(x.sid, x.ip) for x in cfg.suppress}
        msgs = {}
        if rows:
            msgs = {r["sid"]: r["msg"] for r in self.rules_db.query(
                f"SELECT sid, msg FROM rules WHERE sid IN ({','.join('?' * len(rows))})", [r["sid"] for r in rows])}
        out = []
        for r in rows:
            share = r["n"] / total if total else 0
            srcs = self.db.query("SELECT src_ip ip, COUNT(*) n FROM ids_alerts WHERE sid=? AND ts>=? GROUP BY src_ip "
                                 "ORDER BY n DESC LIMIT 5", (r["sid"], since))
            nsrc = self.db.scalar("SELECT COUNT(DISTINCT src_ip) FROM ids_alerts WHERE sid=? AND ts>=?",
                                  (r["sid"], since)) or 0
            logged = sum(x["n"] for x in srcs) or 1
            top = srcs[0] if srcs else None
            advice: List[Dict[str, Any]] = []
            if top and top["n"] / logged >= 0.8 and (r["sid"], top["ip"]) not in sup:
                own = _in_nets(top["ip"], home)
                advice.append({"action": "suppress", "ip": top["ip"],
                               "text": f"почти все срабатывания от {top['ip']}"
                                       + (" (это ваша сеть — вероятно, ложное срабатывание)" if own else "")})
            if r["severity"] >= 3 and share >= 0.05:
                advice.append({"action": "off", "text": "информационное правило даёт заметную долю всех событий"})
            if r["category"] in NOISY_CATEGORIES and share >= 0.05:
                advice.append({"action": "category_off", "category": r["category"],
                               "text": f"категория «{ET_CATEGORIES.get(r['category'], r['category'])}» редко "
                                       "полезна на веб-сервере"})
            if r["severity"] == 1 and not r["blocked"] and cfg.mode == "ips":
                advice.append({"action": "drop", "text": "серьёзное правило в IPS только записывает — можно "
                                                          "блокировать"})
            out.append({**r, "msg": msgs.get(r["sid"], f"sid {r['sid']}"), "share": round(share, 4),
                        "sources": nsrc, "top_sources": srcs, "advice": advice,
                        "disabled": r["sid"] in cfg.disabled_sids})
        return {"days": days, "total": total, "rules": out,
                "top_share": round(sum(x["n"] for x in out[:3]) / total, 4) if total else 0}

    def alerts(self, start: float, end: float, q: str = "", sid: int = 0, ip: str = "", severity: int = 0,
               action: str = "", limit: int = 200, offset: int = 0) -> Dict[str, Any]:
        where, params = ["ts>=?", "ts<?"], [start, end]
        if sid:
            where.append("sid=?")
            params.append(sid)
        if ip:
            where.append("(src_ip=? OR dst_ip=?)")
            params += [ip, ip]
        if severity:
            where.append("severity=?")
            params.append(severity)
        if action in ("blocked", "allowed"):
            where.append("action=?")
            params.append(action)
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            where.append("(msg LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\')")
            params += [like, like, like]
        w = " AND ".join(where)
        total = self.db.scalar(f"SELECT COUNT(*) FROM ids_alerts WHERE {w}", params) or 0
        rows = self.db.query(f"SELECT * FROM ids_alerts WHERE {w} ORDER BY ts DESC LIMIT ? OFFSET ?",
                             params + [max(1, min(1000, limit)), max(0, offset)])
        for r in rows:
            try:
                r["extra"] = json.loads(r["extra"] or "{}")
            except ValueError:
                r["extra"] = {}
        return {"total": total, "items": rows}


def _what(prefix: str, family: str) -> str:
    """«файл вредоноса «Emotet»»; у списков без названия семейства — «файл из списка вредоносов»."""
    if family in ("вредонос", "в списке", ""):
        return f"{prefix} из списка вредоносов"
    return f"{prefix} вредоноса «{family}»"


def _ts(v: Any) -> Optional[float]:
    if not v:
        return None
    try:
        from datetime import datetime
        s = str(v)
        if re.search(r"[+-]\d{4}$", s):
            s = s[:-2] + ":" + s[-2:]
        return datetime.fromisoformat(s).timestamp()
    except (ValueError, TypeError):
        return None


def _int(v: Any) -> int:
    try:
        return int(v or 0)
    except (TypeError, ValueError):
        return 0


def _in_nets(ip: str, nets: Sequence[Any]) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.is_loopback or a.is_link_local:
        return True
    return any(a.version == n.version and a in n for n in nets)
