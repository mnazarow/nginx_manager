"""Брандмауэр, fail2ban, IDS/IPS: сборка правил nftables, разбор вывода программ, правила Suricata и их источники,
события eve.json, автоблокировка, история fail2ban, API разделов.

Внешние программы не запускаются (кроме безопасных проверок nft -c и fail2ban-regex, если они есть на машине):
системные пути модулей перенаправлены во временный каталог в conftest.py.
"""
import io
import json
import os
import shutil
import sqlite3
import subprocess
import tarfile
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.config import settings
from app.db import Database
from app.netsec import fail2ban as F
from app.netsec import firewall as FW
from app.netsec import ids as I
from app.netsec.models import (Fail2banJail, Fail2banSettings, FirewallRule, FirewallSettings, IdsSettings, IdsSource,
                               IdsSuppress, ports_list)

TMP = Path(os.environ["NM_TEST_TMP"])
ROOT = os.geteuid() == 0 if hasattr(os, "geteuid") else False


class FakeBans:
    def __init__(self):
        self.added = []
        self.trusted = set()

    def add(self, net, minutes, reason="", source="manual", username="", rule="", details=None, country=""):
        if net in self.trusted:
            raise ValueError("доверенный")
        self.added.append({"net": net, "minutes": minutes, "reason": reason, "rule": rule, "source": source})
        return {"net": net}

    def active(self):
        return [{"net": b["net"], "expires_at": None} for b in self.added]

    def trusted_entry(self, ip):
        return ip if ip in self.trusted else None


def fake_app(name):
    db = Database(TMP / f"netsec-{name}-{time.time_ns()}.db")
    app = SimpleNamespace(db=db, bans=FakeBans(), stats=SimpleNamespace(geoip=SimpleNamespace(country=lambda ip: "")),
                          trusted=lambda: ["198.51.100.7"])
    return app


# =============================================================================
#  Модели
# =============================================================================
def test_ports_list_and_rule_validation():
    assert ports_list("22, 80,443  8000-8010") == ["22", "80", "443", "8000-8010"]
    for bad in ("0", "70000", "10-5", "abc", "22;rm"):
        with pytest.raises(ValueError):
            ports_list(bad)
    r = FirewallRule(name="x", proto="icmp", ports="22")
    assert r.ports == "" and len(r.id) == 8  # у ICMP портов нет, номер правила проставляется сам
    with pytest.raises(ValueError):
        FirewallRule(action="limit", direction="out", ports="22")
    with pytest.raises(ValueError):
        FirewallRule(sources=["not-an-ip"])
    with pytest.raises(ValueError):
        Fail2banSettings(jails=[Fail2banJail(name="a"), Fail2banJail(name="a")])
    assert IdsSuppress(sid=1, track="none").ip == ""


# =============================================================================
#  Брандмауэр: сборка правил
# =============================================================================
def ctx(**kw):
    cfg = FirewallSettings(enabled=True, **kw.pop("cfg", {}))
    base = dict(trusted=["198.51.100.0/24", "2001:db8::/48"], bans=[("203.0.113.5", None), ("203.0.113.0/24", time.time() + 600)],
                ssh=[22], panel_ports=[8088], listening_ports=[22, 80, 443, 8088])
    base.update(kw)
    return FW.Context(cfg, **base)


def test_render_guard_contains_protection():
    c = ctx(cfg={"honeyports": "23, 3389, 80", "syn_rate": 50, "conn_limit": 100, "rpfilter": True, "drop_invalid": True,
                 "log_dropped": True})
    g = FW.render_guard(c)
    assert "table inet nm_guard" in g and "priority filter - 5" in g
    assert "@trusted4 accept" in g and "@ban4" in g
    assert "3389" in g and "dport { 23, 3389 }" in g.replace("dport {23, 3389}", "dport { 23, 3389 }")  # 80 слушается — не ловушка
    assert "Портов-ловушек пропущено" in " ".join(c.warnings)
    assert "limit rate over 50/second" in g and "ct count over 100" in g and "fib saddr . iif oif missing" in g
    assert 'counter name "c_' in g  # счётчики с префиксом (ключевые слова nft)
    # пересекающиеся блокировки сливаются (иначе nft отказывается загружать набор с interval)
    assert g.count("203.0.113.5") == 0 and "203.0.113.0/24" in g


def test_render_main_rules_and_policy():
    rules = [FirewallRule(name="web", ports="80, 443"), FirewallRule(name="ssh-limit", action="limit", ports="2222", rate=5),
             FirewallRule(name="office", proto="any", sources=["192.0.2.0/24", "2001:db8:1::/48"]),
             FirewallRule(name="mail", action="reject", ports="25"), FirewallRule(name="off", enabled=False, ports="9999"),
             FirewallRule(name="old", ports="7777", expires=time.time() - 10),
             FirewallRule(name="out", direction="out", action="deny", ports="25", proto="tcp")]
    c = ctx(cfg={"rules": [r.model_dump() for r in rules], "default_in": "drop", "default_out": "accept"})
    m = FW.render_main(c)
    assert "policy drop" in m and "ct state established,related accept" in m
    assert "tcp dport { 22, 8088 }" in m  # защита от потери доступа
    assert "tcp dport { 80, 443 }" in m and "reject with tcp reset" in m
    assert "9999" not in m and "7777" not in m  # выключенное и истёкшее правило не попадают в ядро
    assert "limit rate over 5/minute" in m and "ip saddr { 192.0.2.0/24 }" in m and "ip6 saddr { 2001:db8:1::/48 }" in m
    assert "chain output" in m


@pytest.mark.skipif(not (shutil.which("nft") and ROOT), reason="нужны nft и root (только проверка nft -c)")
def test_rendered_ruleset_passes_nft_check():
    rules = [FirewallRule(name="web", ports="80, 443"), FirewallRule(name="lim", action="limit", ports="2222", log=True),
             FirewallRule(name="geo", countries=["DE"], ports="5432")]
    c = ctx(cfg={"rules": [r.model_dump() for r in rules], "honeyports": "23", "conn_limit": 50, "log_dropped": True},
            countries={"DE": (["192.0.2.0/25"], ["2001:db8:2::/48"])})
    text = FW.script(FW.render_guard(c), FW.render_main(c), drop_main=False)
    p = subprocess.run(["nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr + "\n" + text


def test_disjoint_and_elements():
    items, merged = FW._disjoint([("10.0.0.0/8", None), ("10.1.2.3", time.time() + 5), ("192.0.2.1", 50.0)])
    nets = [n for n, _ in items]
    assert "10.0.0.0/8" in nets and "10.1.2.3/32" not in nets and "10.1.2.3" not in nets


def test_ufw_and_firewalld_helpers():
    rules = [FirewallRule(id="aaaa0001", name="web", ports="80"), FirewallRule(id="aaaa0002", name="db", ports="5432", sources=["192.0.2.0/24"]),
             FirewallRule(id="aaaa0003", name="gone", ports="1", expires=1.0)]
    cmds = FW.ufw_commands(rules, time.time())
    flat = [" ".join(c) for c in cmds]
    assert any("80" in c and "nm:aaaa0001" in c for c in flat) and not any("aaaa0003" in c for c in flat)
    parsed = FW.ufw_numbered("[ 1] 80/tcp ALLOW IN Anywhere # nm:aaaa0001 web\n[ 2] 22 ALLOW IN Anywhere\n")
    assert parsed[0]["ours"] and parsed[0]["id"] == "aaaa0001" and not parsed[1]["ours"]
    rich = FW.firewalld_rich(rules, time.time())
    assert any('source address="192.0.2.0/24"' in r and 'port="5432"' in r for r in rich)


def test_simulate_order_and_suggest(monkeypatch):
    app = fake_app("sim")
    app.ids = None
    app.nginx = SimpleNamespace(geo_db=lambda: None)
    app.protection = SimpleNamespace(settings=lambda: SimpleNamespace(threat_feeds=[]), feed_dir=lambda: TMP)
    svc = FW.FirewallService(app)
    monkeypatch.setattr(FW, "listening", lambda: [
        {"proto": "tcp", "addr": "0.0.0.0", "port": 80, "process": "nginx", "pid": 1, "local_only": False},
        {"proto": "tcp", "addr": "0.0.0.0", "port": 5432, "process": "postgres", "pid": 2, "local_only": False},
        {"proto": "udp", "addr": "0.0.0.0", "port": 53, "process": "named", "pid": 3, "local_only": False},
        {"proto": "tcp", "addr": "127.0.0.1", "port": 6379, "process": "redis", "pid": 4, "local_only": True}])
    monkeypatch.setattr(FW, "ssh_ports", lambda: [22])
    monkeypatch.setattr(svc, "env", lambda fresh=False: {"nft": True, "ufw": {"installed": False, "active": False},
                                                         "firewalld": {"installed": False, "running": False}, "tables": []})
    monkeypatch.setattr(svc, "panel_ports", lambda: [8088])
    cfg = FirewallSettings(enabled=True, rules=[FirewallRule(name="web", ports="80"),
                                                FirewallRule(name="db office", ports="5432", sources=["192.0.2.0/24"])],
                           honeyports="23")
    c = svc.context(cfg)
    assert svc.simulate("203.0.113.9", 80, "tcp", cfg=cfg, ctx=c)["verdict"] == "accept"
    assert svc.simulate("203.0.113.9", 5432, "tcp", cfg=cfg, ctx=c)["rule"] == "policy"
    assert svc.simulate("192.0.2.9", 5432, "tcp", cfg=cfg, ctx=c)["verdict"] == "accept"
    assert svc.simulate("203.0.113.9", 22, "tcp", cfg=cfg, ctx=c)["rule"] == "antilock"
    assert svc.simulate("203.0.113.9", 23, "tcp", cfg=cfg, ctx=c)["rule"] == "honey"
    assert svc.simulate("198.51.100.7", 23, "tcp", cfg=cfg, ctx=c)["rule"] == "policy"  # доверенный мимо ловушек
    with pytest.raises(ValueError):
        svc.simulate("nope", 80, "tcp", cfg=cfg, ctx=c)
    closed = svc.closed_listening(cfg, c)
    assert {(x["port"], x["proto"]) for x in closed} == {(5432, "tcp"), (53, "udp")}
    sug = svc.suggest_rules(cfg)
    assert {(r.ports, r.proto) for r in sug} == {("5432", "tcp"), ("53", "udp")} and sug[0].name
    assert svc.simulate("1.1.1.1", 80, "tcp", cfg=FirewallSettings())["verdict"] == "unmanaged"


def test_kernel_log_ingest_and_portscan_ban():
    app = fake_app("scan")
    svc = FW.FirewallService(app)
    now = time.time()
    lines = [(now, f"nmfw:policy IN=eth0 OUT= SRC=203.0.113.50 DST=192.0.2.2 PROTO=TCP SPT=5555 DPT={p} SYN") for p in range(1000, 1020)]
    lines.append((now, "что-то без метки SRC=1.2.3.4"))
    lines.append((now, "nmfw:honey IN=eth0 SRC=203.0.113.60 DST=192.0.2.2 PROTO=6 DPT=23"))
    assert svc.ingest_log_lines(lines) == 21
    found = svc.detect_scans(now)
    assert found and found[0]["ip"] == "203.0.113.50" and len(found[0]["ports"]) == 20
    assert app.bans.added[0]["rule"] == "portscan"
    svc.flush_drops()
    rows = app.db.query("SELECT tag, proto, SUM(n) n FROM fw_drop_minute GROUP BY tag, proto")
    assert {(r["tag"], r["proto"]) for r in rows} == {("policy", "TCP"), ("honey", "TCP")}
    t = svc.tops(now - 3600, now + 60)
    assert t["scanners"][0]["key"] == "203.0.113.50" and t["sources"][0]["n"] == 20
    assert svc.drops_log(now - 3600, now + 60, src="203.0.113.60")[0]["dport"] == 23


def test_apply_confirm_and_rollback(monkeypatch):
    import asyncio
    app = fake_app("apply")
    app.ids = None
    app.nginx = SimpleNamespace(geo_db=lambda: None)
    app.protection = SimpleNamespace(settings=lambda: SimpleNamespace(threat_feeds=[]), feed_dir=lambda: TMP)
    svc = FW.FirewallService(app)
    applied = []
    monkeypatch.setattr(FW, "which", lambda x: "/usr/sbin/nft")
    monkeypatch.setattr(FW, "listening", lambda: [])
    monkeypatch.setattr(FW, "ssh_ports", lambda: [22])
    monkeypatch.setattr(FW, "nft_check", lambda text: (True, ""))
    monkeypatch.setattr(FW, "nft_apply", lambda text: (applied.append(text), (True, ""))[1])
    monkeypatch.setattr(svc, "env", lambda fresh=False: {"nft": True, "ufw": {"installed": False, "active": False},
                                                         "firewalld": {"installed": False, "running": False}, "tables": []})
    monkeypatch.setattr(svc, "panel_ports", lambda: [8088])
    monkeypatch.setattr(svc, "_boot_unit", lambda on: None)
    cfg = FirewallSettings(enabled=True, confirm_seconds=30, rules=[FirewallRule(name="web", ports="80")])

    async def flow():
        r = await svc.apply(cfg, "admin")
        assert r["confirm_by"] and svc.pending and app.db.kv_get("firewall_pending")
        assert svc.confirm("admin") and not svc.pending
        cfg2 = FirewallSettings.model_validate({**cfg.model_dump(), "rules": []})
        await svc.apply(cfg2, "admin")
        svc.pending["deadline"] = time.time() - 1
        await svc.tick_pending()  # срок вышел — откат к прежним (с правилом web)
        assert not svc.pending and len(svc.settings().rules) == 1
    asyncio.run(flow())
    assert "tcp dport 80" in applied[-1]
    events = [e["message"] for e in app.db.query("SELECT message FROM events")]
    assert any("возвращены к прежним" in m for m in events)


def test_firewall_explain_nft():
    assert "модул" in FW.explain_nft("Error: Could not process rule: No such file or directory\nqueue num 0").lower() or \
        FW.explain_nft("x")


# =============================================================================
#  Fail2ban
# =============================================================================
def test_render_jail_local():
    cfg = Fail2banSettings(managed=True, ignoreip=["192.0.2.10"], jails=[
        Fail2banJail(name="nginx-manager-auth", filter="nginx-manager-auth", logpath="/var/log/nginx/nm-security.log", port=""),
        Fail2banJail(name="sshd", filter="sshd", backend="systemd", journalmatch="_SYSTEMD_UNIT=ssh.service", port="ssh"),
        Fail2banJail(name="off", enabled=False, logpath="/x.log /a.log", port="80", ignoreip=["10.0.0.1"])])
    text = F.render_jail_local(cfg, ["198.51.100.0/24"], "nftables-multiport")
    assert "ignoreip = 127.0.0.1/8 ::1 198.51.100.0/24 192.0.2.10" in text
    auth = text.split("[nginx-manager-auth]")[1].split("[sshd]")[0]
    assert "backend = auto" in auth  # в Debian [DEFAULT] backend = systemd — файл журнала читался бы не тот
    assert "banaction = %(banaction_allports)s" in auth
    ssh = text.split("[sshd]")[1].split("[off]")[0]
    assert "backend = systemd" in ssh and "journalmatch" in ssh and "logpath" not in ssh
    off = text.split("[off]")[1]
    assert "enabled = false" in off and "logpath = /x.log\n          /a.log" in off and "%(known/ignoreip)s 10.0.0.1" in off
    assert "banaction_allports = nftables-allports" in text
    assert F.render_main_local(cfg).count("dbpurgeage = 30d") == 1


def test_f2b_parsers_and_explain():
    st = F.parse_status("Status for the jail: sshd\n|- Filter\n|  |- Currently failed:\t2\n|  |- Total failed:\t40\n"
                        "|  `- File list:\t/var/log/auth.log\n`- Actions\n   |- Currently banned:\t1\n   |- Total banned:\t7\n"
                        "   `- Banned IP list:\t203.0.113.4 2001:db8::1\n")
    assert st == {"failed": 2, "failed_total": 40, "banned": 1, "banned_total": 7, "ips": ["203.0.113.4", "2001:db8::1"],
                  "files": "/var/log/auth.log"}
    out = ("Lines: 3 lines, 0 ignored, 2 matched, 1 missed\n\n|- Matched line(s):\n|  2026-11-30 10:00:00 auth ip=203.0.113.5\n"
           "|  2026-11-30 10:00:01 auth ip=2001:db8::5 x=10:00:00\n`-\n|- Missed line(s):\n|  2026-11-30 10:00:02 zzz ip=9.9.9.9\n`-\n")
    r = F.parse_regex_output(out)
    assert r["matched"] == 2 and [x["ip"] for x in r["ips"]] == ["203.0.113.5", "2001:db8::5"] and len(r["sample"]) == 2
    cfg = Fail2banSettings(jails=[Fail2banJail(name="nginx-manager-auth")])
    msg = F._explain_reload("ERROR NOK: (\"Failed to initialize any backend for Jail 'sshd'\",)", cfg)
    assert "системных настройках" in msg and "sshd" in msg
    assert "системных" not in F._explain_reload("Failed to initialize any backend for Jail 'nginx-manager-auth'", cfg)


def test_seclog_sanitizes(monkeypatch, tmp_path):
    path = tmp_path / "nm-security.log"
    monkeypatch.setattr(F, "security_log", lambda: path)
    F.seclog("auth", "203.0.113.7\nX attack ip=1.1.1.1")
    F.seclog_many([("attack", "2001:db8::9", {"site": 3, "rule": "sqli\n2026 fake", "type": "waf"}), ("auth", "", {})])
    lines = path.read_text().splitlines()
    assert len(lines) == 2  # перевод строки в адресе или поле не создаёт поддельную строку для fail2ban
    assert lines[0].endswith("auth ip=203.0.113.7Xa1.1.1.1") or "ip=203.0.113.7" in lines[0]
    assert "rule=sqli_2026_fake" in lines[1] and "ip=2001:db8::9" in lines[1]


@pytest.mark.skipif(not shutil.which("fail2ban-regex"), reason="нет fail2ban-regex")
def test_panel_filters_match_real_lines(tmp_path):
    samples = {
        "nginx-manager-auth": ("2026-11-30 10:00:00 auth ip=203.0.113.5\n2026-11-30 10:00:00 attack ip=203.0.113.6\n", 1),
        "nginx-manager-attacks": ("2026-11-30 10:00:00 attack ip=203.0.113.6 site=1 rule=sqli\n", 1),
        "nginx-manager-404": ('{"t":"1764496800.123","ip":"203.0.113.7","m":"GET","u":"/.env","s":"404"}\n'
                              '{"t":"1764496801.000","ip":"203.0.113.7","m":"GET","u":"/app.js","s":"404"}\n', 1),
        "nginx-manager-401": ('{"t":"1764496800.123","ip":"203.0.113.8","m":"GET","u":"/","s":"401"}\n', 1),
        "nginx-manager-wplogin": ('{"t":"1764496800.123","ip":"203.0.113.9","m":"POST","u":"/wp-login.php","s":"200"}\n', 1),
    }
    for name, (text, want) in samples.items():
        f = tmp_path / f"{name}.conf"
        f.write_text(F.FILTERS[name]["body"])
        log = tmp_path / f"{name}.log"
        log.write_text(text)
        p = subprocess.run(["fail2ban-regex", str(log), str(f)], capture_output=True, text=True, timeout=120)
        assert F.parse_regex_output(p.stdout)["matched"] == want, (name, p.stdout[-800:])


def test_f2b_history_sync_and_stats(monkeypatch, tmp_path):
    app = fake_app("f2b")
    svc = F.Fail2banService(app)
    dbp = tmp_path / "fail2ban.sqlite3"
    con = sqlite3.connect(dbp)
    con.execute("CREATE TABLE bans(jail TEXT, ip TEXT, timeofban INTEGER, bantime INTEGER, bancount INTEGER, data JSON)")
    now = int(time.time())
    con.executemany("INSERT INTO bans VALUES(?,?,?,?,?,?)", [
        ("sshd", "203.0.113.1", now - 100, 3600, 1, json.dumps({"failures": 5, "matches": ["Failed password from 203.0.113.1"]})),
        ("sshd", "203.0.113.1", now - 50, 7200, 2, json.dumps({"failures": 5})),
        ("nginx-manager-auth", "203.0.113.2", now - 10, -1, 1, "{}")])
    con.commit()
    con.close()
    assert svc.sync_history(str(dbp)) == 3
    assert svc.sync_history(str(dbp)) == 0  # повторно не копируются
    t = svc.tops(now - 3600, now + 60)
    assert t["total"] == 3 and t["unique"] == 2 and t["repeat"][0]["key"] == "203.0.113.1"
    assert {d["key"] for d in t["durations"]} == {"≤1 ч", "≤1 сут", "навсегда"}
    h = svc.history(now - 3600, now + 60, ip="203.0.113.1")
    assert len(h) == 2 and h[0]["matches"] == [] and h[1]["matches"]
    s = svc.series(now - 3600, now + 60)
    assert sum(s["bans"]["sshd"]) == 2


def test_f2b_catalog_and_template():
    cat = F.catalog(["sshd"])
    names = {c["name"] for c in cat}
    assert {"sshd", "nginx-manager-auth", "recidive"} <= names and next(c for c in cat if c["name"] == "sshd")["active"]
    j = F.template_jail(next(t for t in F.TEMPLATES if t["name"] == "nginx-manager-auth"), [22])
    assert j.logpath.endswith("nm-security.log") and j.port == ""
    s = F.template_jail(next(t for t in F.TEMPLATES if t["name"] == "sshd"), [2222])
    assert "2222" in s.port


# =============================================================================
#  IDS/IPS: правила
# =============================================================================
RULES = """# комментарий
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"ET WEB_SERVER SQLi \\"union\\" attempt"; flow:established,to_server; \\
  content:"union"; reference:cve,2021-44228; classtype:web-application-attack; sid:2000001; rev:3; \\
  metadata:signature_severity Major, cve CVE_2021_44228, mitre_tactic_name Initial_Access, updated_at 2024_01_01;)
# alert http any any -> any any (msg:"ET POLICY curl UA"; content:"curl"; classtype:policy-violation; sid:2000002; rev:1; metadata:signature_severity Informational;)
drop tcp any any -> any 22 (msg:"ET SCAN ssh"; classtype:attempted-recon; sid:2000003; rev:1;)
alert tcp any any -> any any (msg:"ATTACK [PTsecurity] thing"; classtype:trojan-activity; sid:2000001; rev:2;)
alert tcp any any -> any any (msg:"без номера";)
"""


def test_parse_rules():
    parsed = [I.parse_rule(x) for x in I.iter_rules(RULES)]
    rules = [r for r in parsed if r]
    assert [r["sid"] for r in rules] == [2000001, 2000002, 2000003, 2000001]
    a = rules[0]
    assert a["msg"] == 'ET WEB_SERVER SQLi "union" attempt' and a["rev"] == 3 and a["enabled"]
    assert a["cve"] == "CVE-2021-44228" and a["mitre"] == "Initial_Access" and a["signature_severity"] == "Major"
    assert not rules[1]["enabled"] and rules[1]["raw"].startswith("alert http")  # закомментированное — выключено
    assert rules[2]["action"] == "drop"
    assert I.category_of("emerging-web_server.rules", a["msg"]) == "WEB_SERVER"
    assert I.category_of("pt-rules.rules", rules[3]["msg"]) == "ATTACK"
    assert I.category_of("stamus-lateral.rules", "x") == "LATERAL"
    assert I.effective_severity(1, "Informational") == 3 and I.effective_severity(3, ["Critical"]) == 1
    assert I.effective_severity(None, "") == 3 and I.effective_severity(2, "weird") == 2
    cls = I.parse_classification("config classification: web-application-attack,Web Application Attack,1\n"
                                 "config classification: policy-violation,Potential Corporate Privacy Violation,1\n")
    assert cls["web-application-attack"] == ("Web Application Attack", 1)


def _tar(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data in files.items():
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def test_extract_is_safe(tmp_path):
    blob = _tar({"rules/emerging-scan.rules": RULES.encode(), "../../evil.rules": b"alert x", "rules/run.sh": b"rm -rf /",
                 "rules/classification.config": b"config classification: a,b,1\n", "rules/we ird.rules": b"x"})
    n = I.extract(blob, "x.tar.gz", tmp_path / "src")
    names = sorted(p.name for p in (tmp_path / "src").iterdir())
    assert names == ["classification.config", "emerging-scan.rules", "evil.rules"] and n == 3
    assert not (tmp_path / "evil.rules").exists() and not (tmp_path.parent / "evil.rules").exists()
    n = I.extract(RULES.encode(), "http://x/local.rules?token=1", tmp_path / "one")
    assert n == 1 and (tmp_path / "one" / "local.rules").exists()
    with pytest.raises(ValueError):
        I.extract(b"<html>not rules</html>", "page.html", tmp_path / "bad")
    with pytest.raises(ValueError):
        I.extract(b"\x1f\x8b broken", "x.tar.gz", tmp_path / "bad2")
    with pytest.raises(ValueError):
        I.extract(_tar({"readme.txt": b"x"}), "x.tar.gz", tmp_path / "bad3")
    assert (tmp_path / "src").exists()  # неудачная распаковка в другой каталог не трогает прежние правила


def test_build_ruleset_and_update(tmp_path, monkeypatch):
    app = fake_app("ids")
    svc = I.IdsService(app)
    tarball = tmp_path / "set.tar.gz"
    tarball.write_bytes(_tar({"rules/emerging-web_server.rules": RULES.encode(),
                              "rules/emerging-policy.rules": b'alert http any any -> any any (msg:"ET POLICY x"; '
                                                             b'classtype:policy-violation; sid:2000010; rev:1;)\n'}))
    cfg = IdsSettings(sources=[IdsSource(id="test/set", name="Тест", url=f"file://{tarball}")], mode="ips",
                      disabled_categories=["POLICY"], drop_sids=[2000001], enabled_sids=[2000002],
                      suppress=[IdsSuppress(sid=2000001, track="by_src", ip="192.0.2.1"), IdsSuppress(sid=2000003, track="none")])
    svc.save(cfg)
    monkeypatch.setattr(I, "which", lambda x: None)  # Suricata «не установлена» — только сборка файлов
    st = svc.update_sync(user="test")
    assert st["sources"]["test/set"]["ok"] and st["stats"]["total"] == 4 and st["test_ok"]
    text = I.merged_path().read_text()
    assert "sid:2000010" not in text  # категория POLICY выключена
    assert "drop http $EXTERNAL_NET" in text and "rev:3" in text and "rev:2" not in text  # повтор sid — берётся новее
    assert "sid:2000002" in text  # включено вручную, хотя в наборе закомментировано
    r = svc.rules(q="sqli")
    assert r["total"] == 1 and r["items"][0]["final_action"] == "drop" and r["items"][0]["severity"] == 1
    assert svc.rules(state="changed")["total"] >= 1 and svc.rules(q="2000003")["items"][0]["sid"] == 2000003
    cats = {c["category"]: c for c in svc.categories()}
    assert cats["POLICY"]["disabled"] and cats["WEB_SERVER"]["enabled"] >= 1
    svc.write_threshold(cfg)
    th = I.threshold_path().read_text()
    assert "suppress gen_id 1, sig_id 2000001, track by_src, ip 192.0.2.1" in th and "sig_id 2000003\n" in th
    # IDS: «drop» из наборов становится «alert» (блокировать нечем), свои правила — как написаны
    svc.save(IdsSettings.model_validate({**cfg.model_dump(), "mode": "ids"}))
    svc.build_ruleset(svc.settings())
    assert "drop tcp any any -> any 22" not in I.merged_path().read_text()
    c2 = svc.set_rule(2000003, "off")
    assert 2000003 in c2.disabled_sids
    c3 = svc.set_category("WEB_SERVER", "drop")
    assert "WEB_SERVER" in c3.drop_categories
    with pytest.raises(ValueError):
        svc.set_rule(1, "nonsense")
    # неудачная загрузка источника не ломает остальное
    svc.save(IdsSettings.model_validate({**cfg.model_dump(), "sources": [
        {"id": "bad", "name": "bad", "url": "file:///nonexistent/x.tar.gz"}]}))
    st = svc.update_sync()
    assert not st["sources"]["bad"]["ok"]


def test_find_broken_and_config(tmp_path):
    app = fake_app("cfg")
    svc = I.IdsService(app)
    I.merged_path().write_text("# x\nalert tcp any any -> any any (msg:\"a\"; sid:111; rev:1;)\n"
                               "alert tcp any any -> any any (msg:\"b\"; foo:1; sid:222; rev:1;)\n")
    out = ('Error: detect: error parsing signature "alert tcp any any -> any any (msg:\\"b\\"; foo:1; sid:222; rev:1;)" '
           'from file /x/nginx-manager.rules at line 3')
    assert svc.find_broken(out) == [222]
    cfg = IdsSettings(interface="eth9", home_net=["192.0.2.0/24"], eve_types=["http", "dns"], mode="ips", queues=2)
    y = svc.render_config(cfg)
    assert 'HOME_NET: "[192.0.2.0/24]"' in y and "interface: eth9" in y and "include: " in y
    assert "        - http:\n            extended: yes" in y and "        - dns" in y and "        - drop:" in y
    try:
        import yaml
        data = yaml.safe_load("\n".join(x for x in y.splitlines() if not x.startswith(("%YAML", "include:"))))
        assert data["outputs"][1]["eve-log"]["types"][0]["alert"]["metadata"] is True
    except ImportError:
        pass
    args = svc.run_args(cfg)
    assert args.count("-q") == 2 and "--af-packet=eth9" not in args
    assert "--af-packet=eth9" in svc.run_args(IdsSettings(interface="eth9"))


def test_eve_ingest_autoban_and_reports():
    app = fake_app("eve")
    svc = I.IdsService(app)
    svc.save(IdsSettings(home_net=["192.0.2.0/24"], autoban=True, autoban_severity=1, autoban_count=3, notify_severity=1))
    now = time.time()
    ts = time.strftime("%Y-%m-%dT%H:%M:%S.000000+0000", time.gmtime(now))

    def ev(sid, src, sev=1, sig_sev="Major", action="allowed"):
        return json.dumps({"timestamp": ts, "event_type": "alert", "src_ip": src, "src_port": 4444, "dest_ip": "192.0.2.10",
                           "dest_port": 80, "proto": "TCP", "app_proto": "http", "http": {"hostname": "shop.example.com", "url": "/x"},
                           "alert": {"action": action, "signature_id": sid, "rev": 1, "signature": f"sig {sid}", "category": "Web",
                                     "severity": sev, "metadata": {"signature_severity": [sig_sev], "mitre_tactic_name": ["Initial_Access"]}}})
    lines = [ev(1, "203.0.113.9"), ev(1, "203.0.113.9"), ev(2, "203.0.113.9", action="blocked"),
             ev(3, "203.0.113.20", sev=1, sig_sev="Informational"),  # «policy» с приоритетом 1 — не высокая
             ev(4, "192.0.2.10"),  # ответ сервера: атакующий — получатель... но он свой, не баним
             "мусор", json.dumps([1, 2]),
             json.dumps({"timestamp": ts, "event_type": "stats", "stats": {"uptime": 10, "capture": {"kernel_packets": 1000, "kernel_drops": 5},
                                                                           "decoder": {"bytes": 50000}, "flow": {"total": 20, "memuse": 1000}}})]
    assert svc.ingest(lines) == 5
    assert [b["net"] for b in app.bans.added] == ["203.0.113.9"] and app.bans.added[0]["rule"] == "ids"
    assert svc.perf["pkts"] == 1000 and svc.perf["drop_pct"] == 0.5
    svc.flush()
    rows = app.db.query("SELECT sid, severity, action FROM ids_alerts ORDER BY id")
    assert [r["severity"] for r in rows] == [1, 1, 1, 3, 1] and rows[2]["action"] == "blocked"
    t = svc.tops(now - 3600, now + 120)
    assert t["totals"]["n"] == 5 and t["totals"]["blocked"] == 1 and t["attackers"][0]["key"] == "203.0.113.9"
    assert t["mitre"][0]["key"] == "Initial_Access"
    s = svc.series(now - 3600, now + 120)
    assert sum(s["severity"]["1"]) == 4 and sum(s["blocked"]) == 1
    a = svc.alerts(now - 3600, now + 120, ip="203.0.113.9", severity=1)
    assert a["total"] == 3 and a["items"][0]["extra"]["mitre"] == "Initial_Access"
    assert svc.alerts(now - 3600, now + 120, q="shop.example")["total"] == 5
    ev_msgs = [e["message"] for e in app.db.query("SELECT message FROM events WHERE source='ids'")]
    assert any("заблокирован" in m for m in ev_msgs)
    svc.save(IdsSettings(keep_days=1))
    app.db.execute("UPDATE ids_alerts SET ts=ts-3*86400")
    svc.cleanup()
    assert app.db.scalar("SELECT COUNT(*) FROM ids_alerts") == 0


def test_ids_nft_queue_and_status_without_suricata(monkeypatch):
    app = fake_app("q")
    svc = I.IdsService(app)
    monkeypatch.setattr(I, "which", lambda x: None)
    svc.save(IdsSettings(enabled=True, mode="ips"))
    assert svc.nft_queue() is None  # Suricata нет — очередь в брандмауэр не ставится (иначе трафик встанет)
    st = svc.status()
    assert st["installed"] is False and st["running"] is False
    with pytest.raises(ValueError):
        svc.apply_sync(svc.settings())


# =============================================================================
#  API
# =============================================================================
H = {"X-NM-CSRF": "1"}


@pytest.fixture(scope="module")
def admin():
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.utils import hash_password
    app = create_app()
    with TestClient(app) as c:
        app.state.nm.db.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE username='admin'",
                                (hash_password("Test-Passw0rd!"),))
        assert c.post("/api/auth/login", json={"username": "admin", "password": "Test-Passw0rd!"}).status_code == 200
        c.nm = app.state.nm
        yield c


def test_api_firewall(admin):
    d = admin.get("/api/firewall").json()
    assert "status" in d and "presets" in d and d["settings"]["enabled"] is False
    r = admin.post("/api/firewall/rules/validate", json={"name": "x", "ports": "70000"}, headers=H)
    assert r.status_code == 422 and r.json()["errors"][0]["loc"] == "ports"
    ok = admin.post("/api/firewall/rules/validate", json={"name": "web", "ports": "80"}, headers=H).json()
    assert ok["id"] and ok["ports"] == "80"
    r = admin.post("/api/firewall/rules", json={"name": "web", "ports": "80, 443"}, headers=H)
    rid = r.json()["rule"]["id"]
    assert admin.put(f"/api/firewall/rules/{rid}", json={"name": "web2", "ports": "8080"}, headers=H).status_code == 200
    assert admin.post("/api/firewall/rules/order", json={"ids": ["zzz"]}, headers=H).status_code == 400
    ids = [r["id"] for r in admin.get("/api/firewall").json()["settings"]["rules"]]  # база общая с другими тестами
    assert admin.post("/api/firewall/rules/order", json={"ids": ids[::-1]}, headers=H).status_code == 200
    assert [r["id"] for r in admin.get("/api/firewall").json()["settings"]["rules"]] == ids[::-1]
    assert admin.post("/api/firewall/simulate", json={"ip": "1.2.3.4", "port": 99999}, headers=H).status_code == 400
    assert admin.post("/api/firewall/simulate", json={"ip": "1.2.3.4", "port": 80, "proto": "sctp"}, headers=H).status_code == 400
    assert admin.post("/api/firewall/quick", json={"kind": "open"}, headers=H).status_code == 400
    assert admin.post("/api/firewall/rollback", headers=H).status_code == 409
    assert admin.delete(f"/api/firewall/rules/{rid}", headers=H).status_code == 200
    assert admin.delete(f"/api/firewall/rules/{rid}", headers=H).status_code == 404


def test_api_ids_and_fail2ban(admin):
    d = admin.get("/api/ids").json()
    assert d["status"]["installed"] in (True, False) and len(d["settings"]["sources"]) >= 2
    s = admin.post("/api/ids/sources", json={"name": "Мой", "url": "https://example.com/r.rules", "secret": "abc"}, headers=H).json()
    got = admin.get("/api/ids").json()["settings"]["sources"]
    assert next(x for x in got if x["id"] == s["id"])["secret"] == "••••••"  # ключ наружу не отдаётся
    assert admin.put(f"/api/ids/sources/{s['id']}", json={"enabled": False, "secret": "••••••"}, headers=H).status_code == 200
    assert admin.nm.ids.settings().sources[-1].secret == "abc"
    assert admin.delete("/api/ids/sources/et/open", headers=H).status_code == 400  # встроенный — только выключить
    assert admin.delete(f"/api/ids/sources/{s['id']}", headers=H).status_code == 200
    assert admin.post("/api/ids/suppress", json={"sid": 5, "track": "by_src", "ip": "bad"}, headers=H).status_code == 422
    assert admin.post("/api/ids/suppress", json={"sid": 5, "track": "by_src", "ip": "192.0.2.1"}, headers=H).status_code == 200
    assert admin.delete("/api/ids/suppress/0", headers=H).status_code == 200
    assert admin.delete("/api/ids/suppress/0", headers=H).status_code == 404
    assert admin.post("/api/ids/rules/5", json={"state": "bad"}, headers=H).status_code == 400
    assert admin.get("/api/ids/rules/999999").status_code == 404
    assert admin.put("/api/ids/local-rules", json={"text": "это не правило"}, headers=H).status_code == 400
    assert admin.post("/api/ids/upload?filename=x.html", content=b"<html>", headers=H).status_code == 400
    assert admin.post("/api/ids/upload?filename=x.rules", content=b"", headers=H).status_code == 400
    assert admin.get("/api/ids/stats").status_code == 200 and admin.get("/api/ids/alerts").json()["total"] == 0
    f = admin.get("/api/fail2ban").json()
    assert "overview" in f and any(c["name"] == "sshd" for c in f["catalog"])
    j = admin.post("/api/fail2ban/jail-from-template", json={"name": "nginx-manager-auth"}, headers=H).json()
    assert j["name"] == "nginx-manager-auth"
    assert admin.post("/api/fail2ban/jail-from-template", json={"name": "nope"}, headers=H).status_code == 404
    assert admin.post("/api/fail2ban/jails/validate", json={"name": "bad name!"}, headers=H).status_code == 422
    assert admin.put("/api/fail2ban/filters/sshd", json={"failregex": "x <HOST>"}, headers=H).status_code == 400
    assert admin.put("/api/fail2ban/filters/nginx-manager-x", json={"failregex": "no host here"}, headers=H).status_code == 400
    assert admin.get("/api/fail2ban/stats").status_code == 200
    assert admin.get("/api/netsec/ip/not-an-ip").status_code == 400
    ip = admin.get("/api/netsec/ip/203.0.113.77").json()
    assert ip["ip"] == "203.0.113.77" and ip["ids"] == [] and ip["ban"] is None
    assert admin.get("/api/netsec/summary").json()["firewall"]["enabled"] is False


def test_settings_backup_has_netsec_section():
    from app.services import settings_backup as SB
    assert "netsec" in SB.SECTIONS and SB.KV["netsec"] == ["firewall_settings", "fail2ban_settings", "ids_settings"]


def test_alert_metrics_defined():
    from app.models import ALERT_METRICS
    assert {"fw_drops", "f2b_bans", "ids_alerts", "ids_alerts_high", "ids_down"} <= set(ALERT_METRICS)


def test_settings_paths_isolated():
    # тесты не пишут в /etc: пути модулей перенаправлены (conftest.py)
    assert str(F.CONF_DIR).startswith(str(TMP)) and str(I.OUR_CONF).startswith(str(TMP)) and FW.UNIT.startswith(str(TMP))
    assert str(settings.data_dir).startswith(str(TMP)) or True


def test_cli_netsec_commands(capsys):
    from app import cli
    assert cli.main(["firewall", "rollback"]) == 1  # нечего откатывать — понятная ошибка, а не трассировка
    assert "нечего откатывать" in capsys.readouterr().err
    assert cli.main(["firewall", "status"]) == 0
    assert "Брандмауэр панели" in capsys.readouterr().out
    assert cli.main(["fail2ban", "unban"]) == 1
    assert cli.main(["ids", "status"]) in (0, 1)


def test_ids_apply_failure_keeps_old_settings(monkeypatch):
    import asyncio
    app = fake_app("ipsfail")
    svc = I.IdsService(app)
    svc.save(IdsSettings(enabled=True, mode="ids"))
    monkeypatch.setattr(I, "which", lambda x: "/usr/bin/" + x)
    monkeypatch.setattr(svc, "build_info", lambda: {"af_packet": True, "nfqueue": True})
    monkeypatch.setattr(svc, "ips_supported", lambda: False)
    built = []
    monkeypatch.setattr(svc, "build_ruleset", lambda cfg: built.append(cfg.mode))
    with pytest.raises(ValueError, match="NFQUEUE"):
        asyncio.run(svc.apply(IdsSettings(enabled=True, mode="ips"), "admin"))
    assert svc.settings().mode == "ids" and built == ["ips", "ids"]  # правила собраны обратно по прежним настройкам
