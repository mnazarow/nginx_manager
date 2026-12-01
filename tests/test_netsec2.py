"""Сетевая защита, выпуск 2.14: сжатие истории, ротация eve.json, баны fail2ban в «Блокировках IP», отправка на другие
серверы, кнопки Telegram, отчёты и метрики, трафик и профили IDS, шум, расписание правил, Docker, исходящие
соединения, хронология адреса и оценка угрозы.

Внешние программы не запускаются (кроме nft -c, если он есть и тесты идут от root).
"""
import json
import os
import shutil
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.db import Database
from app.netsec import fail2ban as F
from app.netsec import firewall as FW
from app.netsec import ids as I
from app.netsec import timeline as TL
from app.netsec.models import Fail2banSettings, FirewallRule, FirewallSettings, IdsSettings
from app.netsec.rollup import rollup
from app.services import tgbot as TG

TMP = Path(os.environ["NM_TEST_TMP"])
ROOT = os.geteuid() == 0 if hasattr(os, "geteuid") else False


class FakeBans:
    def __init__(self, db):
        self.db = db
        self.trusted = set()

    def add(self, net, minutes, reason="", source="manual", username="", rule="", details=None, country=""):
        if net in self.trusted:
            raise ValueError("доверенный")
        exp = time.time() + minutes * 60 if minutes else None
        self.db.execute("INSERT OR REPLACE INTO bans(net, reason, source, rule, username, created_at, expires_at, "
                        "country, details) VALUES(?,?,?,?,?,?,?,?,?)", (net, reason, source, rule, username, time.time(),
                                                                         exp, country, json.dumps(details or {})))
        return {"net": net}

    def remove(self, bid):
        self.db.execute("DELETE FROM bans WHERE id=?", (bid,))

    def active(self):
        return self.db.query("SELECT * FROM bans")

    def trusted_entry(self, ip):
        return ip if ip in self.trusted else None


def fake_app(name):
    db = Database(TMP / f"netsec2-{name}-{time.time_ns()}.db")
    app = SimpleNamespace(db=db, stats=SimpleNamespace(geoip=SimpleNamespace(country=lambda ip: "NL")),
                          trusted=lambda: [])
    app.bans = FakeBans(db)
    return app


# =============================================================================
#  Сжатие поминутной истории в часы
# =============================================================================
def test_rollup_keeps_sums_and_is_idempotent():
    app = fake_app("rollup")
    db = app.db
    now = int(time.time())
    old = (now - 5 * 86400) // 3600 * 3600
    rows = [(old + m * 60, "policy", "203.0.113.1", 22, "TCP", "NL", 2) for m in range(60)]
    rows += [(old + m * 60, "honey", "203.0.113.2", 23, "TCP", "DE", 1) for m in range(30)]
    rows.append((now - 60, "policy", "203.0.113.1", 22, "TCP", "NL", 5))  # свежая минута — не трогаем
    db.executemany("INSERT INTO fw_drop_minute(ts, tag, src, dport, proto, country, n) VALUES(?,?,?,?,?,?,?)", rows)
    db.executemany("INSERT INTO ids_minute(ts, sid, severity, category, action, n) VALUES(?,?,?,?,?,?)",
                   [(old + m * 60, 7, 2 if m else 1, "WEB", "allowed", 3) for m in range(10)])
    db.executemany("INSERT INTO ids_perf(ts, pkts, kdrops, bytes, alerts, flows, invalid, blocked, memuse, uptime) "
                   "VALUES(?,?,?,?,?,?,?,?,?,?)", [(old + m * 60, 100, 1, 1000, 1, 1, 0, 0, 50 + m, m) for m in range(5)])
    before = db.scalar("SELECT SUM(n) FROM fw_drop_minute")
    assert rollup(db, now=now) > 0
    assert db.scalar("SELECT SUM(n) FROM fw_drop_minute") == before
    assert db.scalar("SELECT COUNT(*) FROM fw_drop_minute WHERE ts<?", (now - 86400,)) == 2  # по одной строке на час
    assert db.scalar("SELECT n FROM fw_drop_minute WHERE ts=? AND tag='policy'", (old,)) == 120
    assert db.scalar("SELECT COUNT(*) FROM fw_drop_minute WHERE ts=?", (now - 60,)) == 1
    r = db.one("SELECT n, severity FROM ids_minute WHERE ts=?", (old,))
    assert r["n"] == 30 and r["severity"] == 1  # важность — самая высокая (минимум)
    p = db.one("SELECT pkts, memuse, uptime FROM ids_perf WHERE ts=?", (old,))
    assert p["pkts"] == 500 and p["memuse"] == 54 and p["uptime"] == 4
    assert rollup(db, now=now) == 0  # повторно — ничего


# =============================================================================
#  fail2ban → «Блокировки IP» панели
# =============================================================================
def test_f2b_mirror_and_unmirror(tmp_path, monkeypatch):
    import sqlite3
    app = fake_app("mirror")
    svc = F.Fail2banService(app)
    svc.save(Fail2banSettings(to_panel_bans=True, notify_bans=True))
    dbp = tmp_path / "fail2ban.sqlite3"
    con = sqlite3.connect(dbp)
    con.execute("CREATE TABLE bans(jail TEXT, ip TEXT, timeofban INTEGER, bantime INTEGER, bancount INTEGER, data JSON)")
    now = int(time.time())
    con.executemany("INSERT INTO bans VALUES(?,?,?,?,?,?)", [
        ("sshd", "203.0.113.1", now - 100, 3600, 1, json.dumps({"failures": 5})),
        ("sshd", "203.0.113.3", now - 7200, 600, 1, "{}"),  # уже истёк — в панель не переносится
        ("recidive", "203.0.113.2", now - 10, -1, 1, "{}")])
    con.commit()
    con.close()
    app.bans.trusted.add("203.0.113.9")
    assert svc.sync_history(str(dbp)) == 3
    bans = {r["net"]: r for r in app.db.query("SELECT * FROM bans")}
    assert set(bans) == {"203.0.113.1", "203.0.113.2"}
    assert bans["203.0.113.1"]["rule"] == "fail2ban" and bans["203.0.113.1"]["source"] == "auto"
    assert bans["203.0.113.2"]["expires_at"] is None and "recidive" in bans["203.0.113.2"]["reason"]
    ev = app.db.one("SELECT details FROM events WHERE source='fail2ban' ORDER BY id DESC")
    assert json.loads(ev["details"])["jail"]  # для кнопки «Разбанить» в Telegram
    app.bans.add("203.0.113.1", 60, "ручная", "manual")  # ручная блокировка того же адреса не снимается разбаном
    monkeypatch.setattr(F.Fail2banService, "client", lambda self, *a, **k: (0, "1"))
    svc.unban("203.0.113.2")
    assert not app.db.one("SELECT 1 FROM bans WHERE net='203.0.113.2'")
    svc.unban("203.0.113.1")
    assert app.db.one("SELECT source FROM bans WHERE net='203.0.113.1'")["source"] == "manual"


# =============================================================================
#  eve.json: свой каталог, logrotate, ротация по размеру
# =============================================================================
def test_eve_logrotate_and_rotate_if_big(monkeypatch):
    app = fake_app("eve")
    svc = I.IdsService(app)
    cfg = IdsSettings(eve_max_mb=16, eve_rotate=3)
    I.LOGROTATE.parent.mkdir(parents=True, exist_ok=True)
    svc.write_logrotate(cfg)
    text = I.LOGROTATE.read_text()
    assert "maxsize 16M" in text and "rotate 3" in text and "copytruncate" in text and str(I.eve_dir()) in text
    assert I.eve_dir().stat().st_mode & 0o777 == 0o750  # pcap и eve.json — только root
    assert "filename: nginx-manager/eve.json" in svc.render_config(cfg)
    svc.save(cfg)
    p = I.eve_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"x" * 1024)
    assert svc.rotate_if_big() is False  # маленький — не трогаем
    with open(p, "r+b") as f:
        f.truncate(17 * 1024 * 1024)
    monkeypatch.setattr(I, "which", lambda x: None)  # logrotate нет — ротация своими силами
    assert svc.rotate_if_big() is True
    assert (p.parent / "eve.json.1").exists() and (not p.exists() or p.stat().st_size == 0)
    for f in p.parent.glob("eve.json*"):
        f.unlink()


# =============================================================================
#  IDS: трафик (JA3, SNI, DNS сервера, аномалии), DGA, профили, шум
# =============================================================================
def _ev(et, src, dst, **kw):
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime())
    return json.dumps({"timestamp": ts, "event_type": et, "src_ip": src, "dest_ip": dst, "dest_port": 443, **kw})


def test_ids_traffic_ingest_and_report():
    app = fake_app("traffic")
    svc = I.IdsService(app)
    svc.save(IdsSettings(home_net=["192.0.2.0/24"], eve_types=["tls", "dns", "anomaly"]))
    lines = [
        _ev("tls", "203.0.113.5", "192.0.2.10", tls={"sni": "shop.example.com", "version": "TLS 1.3",
                                                     "ja3": {"hash": "aa" * 16, "string": "771,4865"}}),
        _ev("tls", "203.0.113.6", "192.0.2.10", tls={"sni": "", "ja3": {"hash": "aa" * 16}}),
        _ev("tls", "192.0.2.10", "198.51.100.1", tls={"sni": "api.github.com", "ja3": {"hash": "bb" * 16}}),
        _ev("dns", "192.0.2.10", "198.51.100.53", dns={"type": "query", "rrname": "kq7vz3x9m2pl4r8t.net", "rrtype": "A"}),
        _ev("dns", "192.0.2.10", "198.51.100.53", dns={"type": "query", "rrname": "deb.debian.org.", "rrtype": "AAAA"}),
        _ev("dns", "198.51.100.53", "192.0.2.10", dns={"type": "answer", "rrname": "nope.example", "rcode": "NXDOMAIN"}),
        _ev("dns", "203.0.113.5", "192.0.2.10", dns={"type": "query", "rrname": "chaos.example"}),  # чужой запрос — нет
        _ev("anomaly", "203.0.113.7", "192.0.2.10", anomaly={"type": "decode", "event": "ipv4.trunc_pkt"}),
        '{"event_type": "flow"}',
    ]
    assert svc.ingest(lines) == 0  # срабатываний нет — только трафик
    svc.flush()
    kinds = {r["kind"]: r["n"] for r in app.db.query("SELECT kind, SUM(n) n FROM ids_traffic GROUP BY kind")}
    assert kinds == {"ja3": 2, "sni": 2, "tls_out": 1, "dns": 2, "nxdomain": 1, "anomaly": 1}
    now = time.time()
    t = svc.traffic_report(now - 3600, now + 3600)
    assert t["ja3"][0]["n"] == 2 and t["ja3"][0]["extra"]["string"] == "771,4865"
    assert {r["key"] for r in t["sni"]} == {"shop.example.com", "(без SNI)"}
    assert all(not r["ours"] for r in t["sni"])  # у тестового приложения нет сайтов
    assert t["tls_out"][0]["key"] == "api.github.com" and t["dns_keys"] == 2
    assert [d["key"] for d in t["dga"]] == ["kq7vz3x9m2pl4r8t.net"] and t["dga"][0]["kinds"] == ["dns"]
    assert t["anomaly"][0]["key"] == "ipv4.trunc_pkt"
    assert "--set" in svc.run_args(svc.settings()) and "app-layer.protocols.tls.ja3-fingerprints=yes" in svc.run_args(
        svc.settings())
    assert "--set" not in svc.run_args(IdsSettings(eve_types=["dns"]))
    # ограничение числа ключей за час: лишние — в «(прочие)»
    from app.netsec import ids_eve
    old = ids_eve.TRAFFIC_KEYS_PER_HOUR
    try:
        ids_eve.TRAFFIC_KEYS_PER_HOUR = 2
        svc.ingest([_ev("dns", "192.0.2.10", "198.51.100.53", dns={"type": "query", "rrname": f"h{i}.example"})
                    for i in range(5)])
        svc.flush()
    finally:
        ids_eve.TRAFFIC_KEYS_PER_HOUR = old
    assert app.db.scalar("SELECT n FROM ids_traffic WHERE kind='dns' AND key='(прочие)'") == 5
    svc.save(IdsSettings(keep_days=1))
    app.db.execute("UPDATE ids_traffic SET ts=ts-3*86400")
    svc.cleanup()
    assert app.db.scalar("SELECT COUNT(*) FROM ids_traffic") == 0


@pytest.mark.parametrize("name,dga", [("google.com", False), ("xjk3h2l9qz8wmd.com", True), ("a1b2c3d4e5f6g7h8.info", True),
                                      ("d2xxxwc1z8d6c1.cloudfront.net", False), ("1.0.0.127.in-addr.arpa", False),
                                      ("connectivity-check.ubuntu.com", False), ("localhost", False),
                                      ("xn--80ak6aa92e.com", False)])
def test_dga_score(name, dga):
    assert (I.dga_score(name) >= 60) is dga


def _rules_db(svc, rows):
    svc.rules_db.replace_all([(sid, 1, 1, "alert", "tcp", f"msg {sid}", "", sev, cat, "et/open", "f", 1, 1, "alert", "",
                               "", "", "", "alert tcp any any -> any any (sid:%d;)" % sid, 0) for sid, sev, cat in rows])


def test_ids_profiles_plan_and_noise():
    app = fake_app("profiles")
    svc = I.IdsService(app)
    svc.save(IdsSettings(home_net=["192.0.2.0/24"], mode="ips", disabled_sids=[9], suppress=[]))
    _rules_db(svc, [(1, 1, "WEB_SERVER"), (2, 3, "INFO"), (3, 2, "GAMES"), (4, 3, "SCAN"), (5, 1, "MALWARE")])
    cfg, diff = svc.profile_plan("web")
    assert "INFO" in cfg.disabled_categories and "GAMES" in cfg.disabled_categories
    assert "WEB_SERVER" in cfg.drop_categories and cfg.disabled_sids == [9]  # ручные правила остаются
    assert diff["rules_off"] == 2 and set(diff["disable"]) >= {"INFO", "GAMES"}
    q, dq = svc.profile_plan("quiet")
    assert "SCAN" in q.disabled_categories and q.autoban_count == 5
    m, dm = svc.profile_plan("max")
    assert m.disabled_categories == [] or set(m.disabled_categories) <= {"DELETED", "RETIRED"}
    assert m.drop_severity == 1 and any(s.id == "abuse.ch/urlhaus" and s.enabled for s in m.sources)
    assert dm["sources_on"] and dm["changes"]["drop_severity"] == [0, 1]
    with pytest.raises(ValueError):
        svc.profile_plan("nope")
    # шум: одно информационное правило от одного адреса — советы «подавить» и «выключить»
    now = int(time.time())
    app.db.executemany("INSERT INTO ids_minute(ts, sid, severity, category, action, n) VALUES(?,?,?,?,?,?)",
                       [(now - 600, 2, 3, "INFO", "allowed", 900), (now - 600, 1, 1, "WEB_SERVER", "allowed", 100)])
    app.db.executemany("INSERT INTO ids_alerts(ts, sid, msg, severity, src_ip, dst_ip) VALUES(?,?,?,?,?,?)",
                       [(now - 600, 2, "msg 2", 3, "192.0.2.50", "192.0.2.10")] * 20 +
                       [(now - 600, 1, "msg 1", 1, f"203.0.113.{i}", "192.0.2.10") for i in range(10)])
    n = svc.noise(7)
    assert n["total"] == 1000 and n["rules"][0]["sid"] == 2 and n["rules"][0]["share"] == 0.9
    adv = {a["action"]: a for a in n["rules"][0]["advice"]}
    assert adv["suppress"]["ip"] == "192.0.2.50" and "ваша сеть" in adv["suppress"]["text"]
    assert "off" in adv and "category_off" in adv
    assert any(a["action"] == "drop" for a in n["rules"][1]["advice"])  # IPS: серьёзное правило только записывает


# =============================================================================
#  Брандмауэр: расписание, Docker, исходящие
# =============================================================================
def test_rule_schedule_active_at():
    import datetime as dt
    monday_10 = dt.datetime(2026, 11, 30, 10, 0).timestamp()  # понедельник
    monday_20 = dt.datetime(2026, 11, 30, 20, 0).timestamp()
    tuesday_03 = dt.datetime(2026, 12, 1, 3, 0).timestamp()
    saturday_10 = dt.datetime(2026, 12, 5, 10, 0).timestamp()
    work = FirewallRule(name="офис", ports="22", days=["fri", "mon"], time_from="9", time_to="18:00")
    assert work.days == ["mon", "fri"] and work.time_from == "09:00" and work.scheduled
    assert work.active_at(monday_10) and not work.active_at(monday_20) and not work.active_at(saturday_10)
    night = FirewallRule(name="ночь", ports="873", days=["mon"], time_from="22:00", time_to="06:00")
    assert night.active_at(tuesday_03)  # ночь с понедельника на вторник — ещё понедельничное окно
    assert not night.active_at(monday_10)
    assert FirewallRule(name="всегда", ports="80").active_at(saturday_10)
    with pytest.raises(Exception):
        FirewallRule(name="x", ports="1", time_from="25:00")
    with pytest.raises(Exception):
        FirewallRule(name="x", ports="1", time_from="10:00", time_to="10:00")
    c = FW.Context(FirewallSettings(enabled=True, rules=[work.model_dump()]), now=saturday_10)
    assert "dport 22 " not in FW.render_main(c).replace("{ 22, ", "")  # в субботу правила в ядре нет
    c2 = FW.Context(FirewallSettings(enabled=True, rules=[work.model_dump()]), now=monday_10)
    assert f'counter name "c_r_{work.id}"' in FW.render_main(c2)
    assert FW.ufw_commands([work], saturday_10) == [] and FW.firewalld_rich([work], monday_10)


def test_check_schedule_triggers_resync():
    app = fake_app("sched")
    svc = FW.FirewallService(app)
    r = FirewallRule(name="днём", ports="8080", time_from="09:00", time_to="18:00")
    cfg = FirewallSettings(enabled=True, rules=[r.model_dump()])
    svc.save(cfg)
    app.db.kv_set(FW.KV_APPLIED, cfg.model_dump())
    import datetime as dt
    day = dt.datetime(2026, 12, 1, 12, 0).timestamp()
    night = dt.datetime(2026, 12, 1, 19, 0).timestamp()
    assert svc.check_schedule(day) == []  # первый замер — запоминаем
    assert svc.check_schedule(day + 60) == [] and not svc.ban_dirty
    assert svc.check_schedule(night) == [r.id] and svc.ban_dirty
    assert "выключено" in app.db.one("SELECT message FROM events WHERE source='firewall' ORDER BY id DESC")["message"]
    # применённые настройки старой версии (без новых полей) не считаются «не применёнными»
    old = cfg.model_dump()
    for k in ("docker_ports", "docker_protect", "watch_outbound"):
        old.pop(k)
    app.db.kv_set(FW.KV_APPLIED, old)
    assert svc.unapplied(cfg) is False


def test_docker_chains_render():
    rules = [FirewallRule(name="web", ports="80, 443"), FirewallRule(name="db", ports="5432", sources=["10.0.0.0/8"]),
             FirewallRule(name="bad", action="deny", ports="8080", sources=["203.0.113.0/24"]),
             FirewallRule(name="ping", proto="icmp")]
    cfg = FirewallSettings(enabled=True, docker_ports="rules", docker_protect=True, block_countries=["DE"],
                           rules=[r.model_dump() for r in rules])
    c = FW.Context(cfg, env={"docker": True}, bans=[("203.0.113.5", None)], countries={"DE": (["192.0.2.0/25"], [])})
    g = FW.render_guard(c)
    assert "chain forward" in g and "ct status dnat" in g and "@ban4" in g.split("chain forward")[1]
    assert "@geo4" in g.split("chain forward")[1]
    m = FW.render_main(c)
    dock = m.split("chain docker")[1].split("}\n")[0]
    assert "ct original proto-dst { 80, 443 } counter" in dock.replace("ct original proto-dst { 80, 443 }", "ct original proto-dst { 80, 443 }")
    assert "ip saddr { 10.0.0.0/8 }" in dock and "proto-dst 5432" in dock
    assert "proto-dst 8080 counter" in dock and dock.count(" drop") >= 2
    assert 'counter name "c_docker" drop' in dock and 'iifname != "docker0"' in dock
    # без Docker — цепочек нет, предупреждение
    c2 = FW.Context(cfg, env={"docker": False})
    assert "chain docker" not in FW.render_main(c2) and "chain forward" not in FW.render_guard(c2)
    assert any("Docker на сервере не найден" in w for w in c2.warnings)
    if shutil.which("nft") and ROOT:
        text = FW.script(g, m, drop_main=False)
        p = subprocess.run(["nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
        assert p.returncode == 0, p.stderr + "\n" + text


def test_docker_published_parse(monkeypatch):
    app = fake_app("docker")
    svc = FW.FirewallService(app)
    monkeypatch.setattr(FW, "which", lambda x: "/usr/bin/docker")
    out = ("web\tnginx:1.27\t0.0.0.0:8080->80/tcp, [::]:8080->80/tcp\n"
           "db\tpostgres:16\t127.0.0.1:5432->5432/tcp\n"
           "dns\tcoredns\t0.0.0.0:53->53/udp, 0.0.0.0:9000-9002->9000-9002/tcp\n"
           "noports\talpine\t\n")
    monkeypatch.setattr(FW, "run", lambda cmd, timeout=0: (0, out))
    pubs = svc.docker_published()
    keyed = {(x["container"], x["port"], x["proto"]): x for x in pubs}
    assert keyed[("web", 8080, "tcp")]["target"] == 80 and len([x for x in pubs if x["container"] == "web"]) == 1
    assert keyed[("db", 5432, "tcp")]["local_only"] is True
    assert keyed[("dns", 9000, "tcp")]["port_to"] == 9002 and ("dns", 53, "udp") in keyed


def test_outbound_sampling_report_and_rules(monkeypatch):
    app = fake_app("out")
    svc = FW.FirewallService(app)
    svc.save(FirewallSettings(rules=[FirewallRule(name="https", direction="out", ports="443").model_dump()]))
    monkeypatch.setattr(FW, "listening", lambda: [{"proto": "tcp", "port": 22}, {"proto": "tcp", "port": 443}])
    conns = [{"proto": "tcp", "local": "192.0.2.10", "lport": 51000, "remote": "1.1.1.1", "rport": 443, "process": "apt"},
             {"proto": "tcp", "local": "192.0.2.10", "lport": 51001, "remote": "9.9.9.9", "rport": 443, "process": "curl"},
             {"proto": "tcp", "local": "192.0.2.10", "lport": 51002, "remote": "8.8.4.4", "rport": 25, "process": "postfix"},
             {"proto": "tcp", "local": "192.0.2.10", "lport": 22, "remote": "203.0.113.9", "rport": 50000, "process": "sshd"},
             {"proto": "tcp", "local": "127.0.0.1", "lport": 5000, "remote": "127.0.0.1", "rport": 6379, "process": "x"}]
    monkeypatch.setattr(FW, "connections", lambda limit=0: conns)
    assert svc.sample_outbound() == 3  # входящее SSH и локальное — не исходящие
    svc.sample_outbound()
    now = time.time()
    r = svc.outbound(now - 3600, now + 3600)
    ports = {(p["dport"], p["proto"]): p for p in r["ports"]}
    assert ports[(443, "tcp")]["allowed"] and not ports[(25, "tcp")]["allowed"]
    assert ports[(443, "tcp")]["dsts"] == 2 and ports[(443, "tcp")]["n"] == 4 and ports[(25, "tcp")]["name"] == "SMTP"
    assert {x["key"] for x in r["processes"]} == {"apt", "curl", "postfix"} and r["countries"][0]["key"] == "NL"
    rules = svc.outbound_rules([(25, "tcp"), (53, "udp")])
    assert [(x.direction, x.ports, x.proto) for x in rules] == [("out", "25", "tcp"), ("out", "53", "udp")]
    app.db.execute("UPDATE fw_out_hour SET ts=ts-30*86400")
    svc.cleanup_history()
    assert app.db.scalar("SELECT COUNT(*) FROM fw_out_hour") == 0


# =============================================================================
#  Хронология адреса и оценка угрозы
# =============================================================================
def test_timeline_and_threat_score():
    app = fake_app("tl")
    db = app.db
    ip = "203.0.113.44"
    now = int(time.time())
    db.executemany("INSERT INTO fw_drop_minute(ts, tag, src, dport, proto, country, n) VALUES(?,?,?,?,?,?,?)",
                   [(now - 3000, "honey", ip, 23, "TCP", "NL", 3)] + [(now - 2000, "policy", ip, p, "TCP", "NL", 1)
                                                                      for p in range(1000, 1010)])
    db.execute("INSERT INTO f2b_bans(jail, ip, ts, bantime, bancount, country, failures) VALUES(?,?,?,?,?,?,?)",
               ("sshd", ip, now - 1500, 600, 1, "NL", 6))
    db.executemany("INSERT INTO ids_alerts(ts, sid, msg, severity, action, src_ip, dst_ip) VALUES(?,?,?,?,?,?,?)",
                   [(now - 1000, 2010935, "ET SCAN MS Terminal Server", 1, "allowed", ip, "192.0.2.10")] * 4)
    db.executemany("INSERT INTO attack_log(ts, ip, kind, rule, action, uri, host) VALUES(?,?,?,?,?,?,?)",
                   [(now - 500, ip, "waf", r, "blocked", "/.env", "shop.example.com") for r in ("lfi", "sqli", "env")])
    db.event("warning", "fail2ban", f"Fail2ban: {ip} забанен в sshd на 10 мин (6 попыток)", {"ip": ip, "jail": "sshd"})
    db.event("warning", "bans", f"Автоблокировка {ip} на 1 ч: сканер", {"ip": ip})
    app.bans.add(ip, 60, "IDS/IPS: ET SCAN", source="auto", rule="ids")
    d = TL.build(app, ip, 7)
    layers = [x["layer"] for x in d["timeline"]]
    assert {"firewall", "fail2ban", "ids", "web", "ban"} <= set(layers)
    assert layers.count("fail2ban") == 1  # событие о бане fail2ban не дублирует историю банов
    assert d["timeline"] == sorted(d["timeline"], key=lambda x: -x["ts"])
    th = d["threat"]
    assert th["score"] >= 70 and th["level"] == "high"
    texts = " ".join(p["text"] for p in th["parts"])
    assert "ловушки" in texts and "fail2ban" in texts and "IDS/IPS" in texts and "уровнях" in texts
    assert d["layers"]["firewall"] == 13 and d["first"] <= d["last"]
    app.bans.trusted.add(ip)
    assert TL.build(app, ip, 7)["threat"]["level"] == "trusted"
    clean = TL.build(app, "198.51.100.200", 7)
    assert clean["timeline"] == [] and clean["threat"]["score"] == 0 and clean["threat"]["level"] == "none"


# =============================================================================
#  Telegram: кнопки под срабатываниями IDS и банами fail2ban
# =============================================================================
def test_telegram_netsec_actions(monkeypatch):
    key = b"k" * 24
    ip, acts = TG.actions_for("ids", "IDS/IPS: ET EXPLOIT x — 203.0.113.5 → 192.0.2.1:80 (обнаружено)",
                              {"ip": "203.0.113.5", "sid": 2024897, "severity": 1})
    assert ip == "203.0.113.5" and acts == ["b", ("s", "2024897/203.0.113.5"), ("d", "2024897")]
    kb = TG.keyboard(key, ip, acts)
    texts = [b["text"] for row in kb["inline_keyboard"] for b in row]
    assert texts == ["Заблокировать на сутки", "Подавить для адреса", "Выключить правило"]
    assert all(len(b["callback_data"].encode()) <= 64 for row in kb["inline_keyboard"] for b in row)
    long6 = "2001:db8:1234:5678:9abc:def0:1234:5678"
    kb6 = TG.keyboard(key, long6, ["b", ("s", f"4294967295/{long6}")])
    assert [b["text"] for row in kb6["inline_keyboard"] for b in row] == ["Заблокировать на сутки"]  # не влезло — нет
    assert TG.actions_for("fail2ban", "Fail2ban: 203.0.113.6 забанен", {"ip": "203.0.113.6", "jail": "sshd"})[1] == ["f", "b"]
    assert TG.actions_for("ids", "IDS/IPS: 203.0.113.7 заблокирован на 60 мин", {"ip": "203.0.113.7"})[1] == ["u", "r"]
    assert TG.parse_callback(key, TG.callback_data(key, "s", "77/203.0.113.5")) == ("s", "77/203.0.113.5")
    assert TG.parse_callback(key, TG.callback_data(key, "s", "x/203.0.113.5")) is None
    assert TG.parse_callback(key, TG.callback_data(key, "s", "77/мусор")) is None
    assert TG.parse_callback(key, TG.callback_data(key, "d", "77")) == ("d", "77")
    assert TG.parse_callback(key, TG.callback_data(key, "d", "1.2.3.4")) is None
    # нажатия: подавить, выключить правило, разбанить в fail2ban
    app = fake_app("tg")
    ids = I.IdsService(app)
    ids.save(IdsSettings())
    rebuilt, unbanned = [], []
    monkeypatch.setattr(I.IdsService, "reload_rules", lambda self: (True, ""))
    monkeypatch.setattr(I.IdsService, "rebuild_later", lambda self, who: rebuilt.append(who))
    app.ids = ids
    app.fail2ban = SimpleNamespace(unban=lambda ip, jail="": unbanned.append(ip))
    loop = SimpleNamespace(is_closed=lambda: False, call_soon_threadsafe=lambda f: f())
    app.events = SimpleNamespace(loop=loop)
    bot = TG.TelegramActions(app)
    assert bot.act("s", "77/203.0.113.5", "telegram:@boss", "-1") == "Правило 77 подавлено для 203.0.113.5"
    assert ids.settings().suppress[0].ip == "203.0.113.5" and ids.settings().suppress[0].track == "by_src"
    assert "уже подавлено" in bot.act("s", "77/203.0.113.5", "telegram:@boss", "-1")
    assert "выключено" in bot.act("d", "77", "telegram:@boss", "-1") and 77 in ids.settings().disabled_sids
    assert rebuilt == ["telegram:@boss"] and "уже выключено" in bot.act("d", "77", "x", "-1")
    assert bot.act("f", "203.0.113.6", "telegram:@boss", "-1") == "203.0.113.6 разбанен в fail2ban" and unbanned
    acts = [r["action"] for r in app.db.query("SELECT action FROM audit_log ORDER BY id")]
    assert acts == ["ids_suppress_add", "ids_rule", "fail2ban_unban"]


# =============================================================================
#  Отчёты и метрики
# =============================================================================
def test_report_netsec_lines_and_metrics():
    from app.services import metrics as MX
    from app.services.reports import netsec_lines
    app = fake_app("report")
    now = int(time.time())
    start, end = now - 86400, now + 60
    app.firewall = FW.FirewallService(app)
    app.fail2ban = F.Fail2banService(app)
    app.ids = I.IdsService(app)
    app.firewall.save(FirewallSettings(enabled=True))
    app.ids.save(IdsSettings(enabled=True))
    assert netsec_lines(app, start, end, 86400)[0].startswith(" • брандмауэр: отброшенных пакетов не записано")
    app.db.executemany("INSERT INTO fw_drop_minute(ts, tag, src, dport, proto, country, n) VALUES(?,?,?,?,?,?,?)",
                       [(now - 600, "policy", f"203.0.113.{i}", 3389, "TCP", "NL", 10) for i in range(5)] +
                       [(now - 600, "r_ab12", "203.0.113.9", 25, "TCP", "NL", 1)])
    app.db.executemany("INSERT INTO f2b_bans(jail, ip, ts, bantime) VALUES(?,?,?,?)",
                       [("sshd", "203.0.113.1", now - 100 - i, 600) for i in range(3)])
    app.db.executemany("INSERT INTO ids_minute(ts, sid, severity, category, action, n) VALUES(?,?,?,?,?,?)",
                       [(now - 600, 5, 1, "WEB", "blocked", 150), (now - 600, 6, 3, "INFO", "allowed", 10)])
    app.db.execute("INSERT INTO ids_alerts(ts, sid, msg) VALUES(?,?,?)", (now - 600, 5, "ET WEB_SERVER x"))
    text = "\n".join(netsec_lines(app, start, end, 86400))
    assert "отбросил 51 пакетов" in text and "3389/TCP" in text and "правило ab12" in text
    assert "fail2ban забанил 3 раз" in text and "повторно попадались 1" in text
    assert "срабатываний 160" in text and "серьёзных 150" in text and "заблокировано 150" in text
    assert "ET WEB_SERVER x — 150" in text and "одно правило дало" in text
    # метрики: всё из памяти и базы, без вызова программ
    app.firewall.counters_prev = {"g:ban": (7, 700), "m:r_ab12": (3, 300)}
    app.firewall.drop_totals.update({"policy": 4})
    app.ids.alert_totals.update({(1, "blocked"): 2})
    app.ids.perf = {"ts": time.time(), "pkts": 1000, "kdrops": 1, "ips_blocked": 2, "memuse": 5}
    app.db.kv_set("ids_ruleset", {"built": time.time() - 100, "enabled": 40000})
    app.db.executemany("INSERT INTO f2b_status(ts, jail, failed, failed_total, banned, banned_total) VALUES(?,?,?,?,?,?)",
                       [(now // 60 * 60, "sshd", 2, 50, 1, 9)])
    o = MX.Out()
    MX.netsec_metrics(app, o, time.time())
    m = o.text()
    assert 'nm_firewall_packets_total{counter="ban",table="guard",title="Блокировки IP панели"} 7' in m
    assert 'nm_firewall_logged_drops_total{reason="policy"} 4' in m and "nm_firewall_enabled{engine=\"auto\"} 1" in m
    assert 'nm_fail2ban_banned{jail="sshd"} 1' in m and "nm_fail2ban_up 1" in m and 'nm_fail2ban_bans_total{jail="sshd"} 9' in m
    assert 'nm_ids_alerts_total{severity="1",action="blocked"} 2' in m and "nm_ids_up 1" in m
    assert "nm_ids_rules_enabled 40000" in m and "nm_ids_kernel_drops_total 1" in m


def test_grafana_has_netsec_panels():
    d = json.loads((Path(__file__).resolve().parent.parent / "packaging" / "grafana" / "nginx-manager.json").read_text())
    exprs = json.dumps(d)
    for name in ("nm_firewall_logged_drops_total", "nm_fail2ban_banned", "nm_ids_alerts_total", "nm_ids_up"):
        assert name in exprs


# =============================================================================
#  Отправка сетевой защиты на другие серверы
# =============================================================================
@pytest.fixture()
def core_app(tmp_path, monkeypatch):
    from app.config import settings
    from app.core import App
    monkeypatch.setattr(settings, "data_dir", tmp_path / "data")
    settings.ensure_dirs()
    return App()


def test_push_netsec_bundle_and_confirm(core_app, monkeypatch):
    from app.models import PanelSettings, Peer
    from app.services import peers as P
    app = core_app
    app.firewall.save(FirewallSettings(enabled=True, rules=[FirewallRule(name="web", ports="80, 443").model_dump()]))
    app.fail2ban.save(Fail2banSettings(to_panel_bans=True))
    I.local_rules_path().write_text('alert tcp any any -> any 80 (msg:"x"; sid:1000001;)\n')
    calls = []

    def fake_call(peer, method, path, body, verify, timeout=30):
        calls.append((path, body))
        if path == "/sync/netsec":
            return 200, {"firewall": {"applied": True, "pending": True, "rules": 1}, "fail2ban": {"applied": False},
                         "ids": {"saved": True}}
        return 200, {"ok": True}
    monkeypatch.setattr(P, "call", fake_call)
    monkeypatch.setattr(P.time, "sleep", lambda s: None)
    panel = PanelSettings(peers=[Peer(name="web-2", url="https://web-2.example:8088", token="nm_" + "a" * 30, netsec=True),
                                 Peer(name="web-3", url="https://web-3.example:8088", token="nm_" + "b" * 30)])
    app.save_panel(panel)
    res = app.peers.push_netsec()
    pid = panel.peers[0].id
    assert list(res) == [pid] and res[pid]["ok"]  # web-3 без отметки — не отправляется
    sent = calls[0][1]
    assert sent["firewall"]["rules"][0]["ports"] == "80, 443" and "sid:1000001" in sent["local_rules"]
    assert sent["fail2ban"]["to_panel_bans"] is True and "sources" in sent["ids"] and sent["origin"]["id"]
    assert calls[1][0] == "/sync/netsec/confirm"
    st = app.peers.status()[pid]
    assert st["netsec_ok"] and st["netsec_result"]["firewall"]["confirmed"]
    # подтверждение не прошло — ошибка с объяснением про откат
    monkeypatch.setattr(P, "call", lambda peer, m, path, body, v, timeout=30:
                        (200, {"firewall": {"applied": True, "pending": True}}) if path == "/sync/netsec" else (502, {}))
    r = app.peers.push_netsec(only=panel.peers[1].id)
    assert not r[panel.peers[1].id]["ok"] and "откатятся сами" in r[panel.peers[1].id]["error"]


def test_receive_netsec_keeps_local_fields():
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.utils import hash_password
    app = create_app()
    with TestClient(app) as c:
        nm = app.state.nm
        nm.db.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE username='admin'",
                      (hash_password("Test-Passw0rd!"),))
        assert c.post("/api/auth/login", json={"username": "admin", "password": "Test-Passw0rd!"}).status_code == 200
        h = {"X-NM-CSRF": "1"}
        nm.firewall.save(FirewallSettings(enabled=False, ssh_ports="2222", engine="ufw"))
        nm.ids.save(IdsSettings(interface="ens3", mode="ids", home_net=["10.1.0.0/16"]))
        incoming = {"origin": {"id": "peer000000000042", "name": "web-1"},
                    "firewall": FirewallSettings(enabled=True, engine="nftables", ssh_ports="22", syn_rate=7,
                                                 rules=[FirewallRule(name="web", ports="80").model_dump()]).model_dump(),
                    "fail2ban": Fail2banSettings(managed=True, to_panel_bans=True).model_dump(),
                    "ids": IdsSettings(enabled=True, mode="ips", interface="eth9", home_net=["192.168.0.0/16"],
                                       disabled_categories=["GAMES"], notify_severity=2).model_dump(),
                    "local_rules": ""}
        r = c.post("/api/sync/netsec", json=incoming, headers=h)
        assert r.status_code == 200, r.text
        d = r.json()
        assert d["firewall"]["applied"] is False and d["firewall"]["rules"] == 1
        fw = nm.firewall.settings()
        assert fw.enabled is False and fw.engine == "ufw" and fw.ssh_ports == "2222"  # своё
        assert fw.syn_rate == 7 and fw.rules[0].name == "web"  # общее
        assert nm.fail2ban.settings().managed is False and nm.fail2ban.settings().to_panel_bans is True
        ids = nm.ids.settings()
        assert ids.interface == "ens3" and ids.mode == "ids" and ids.home_net == ["10.1.0.0/16"] and ids.enabled is False
        assert ids.disabled_categories == ["GAMES"] and ids.notify_severity == 2
        same = {**incoming, "origin": nm.peers.origin()}
        assert c.post("/api/sync/netsec", json=same, headers=h).status_code == 400
        assert c.post("/api/sync/netsec/confirm", json={"origin": {"name": "web-1"}}, headers=h).json() == {"ok": False}
        assert c.post("/api/peers/push", json={"what": "netsec"}, headers=h).json() == {"results": {}}
        assert c.post("/api/peers/push", json={"what": "nope"}, headers=h).status_code == 400
        # новые маршруты отвечают
        assert c.get("/api/ids/traffic").status_code == 200 and c.get("/api/ids/noise").status_code == 200
        assert len(c.get("/api/ids/profiles").json()) == 3
        assert c.post("/api/ids/profile", json={"profile": "bad"}, headers=h).status_code == 400
        assert c.get("/api/firewall/outbound").json()["watch"] is True
        assert c.post("/api/firewall/outbound/rules", json={"ports": [[0, "tcp"]]}, headers=h).status_code == 400
        added = c.post("/api/firewall/outbound/rules", json={"ports": [[443, "tcp"]]}, headers=h).json()["added"]
        assert added[0]["direction"] == "out" and added[0]["ports"] == "443"
        assert "docker" in c.get("/api/firewall/docker").json()
        ip = c.get("/api/netsec/ip/203.0.113.77").json()
        assert ip["threat"]["score"] == 0 and ip["timeline"] == []
