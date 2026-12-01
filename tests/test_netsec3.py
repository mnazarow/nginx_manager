"""Сетевая защита, выпуск 2.15: общая оценка угрозы, сравнение и перенос между серверами (с фильтрами fail2ban),
токен синхронизации, версии правил брандмауэра, ссылка «открыть порт», события о новых адресатах и портах Docker,
DGA, отчёт об обновлении правил IDS и проверка на записанном трафике, списки JA3 и хешей файлов, команды Telegram,
свои правила и фильтры в копии настроек.

Внешние программы не запускаются: применение брандмауэра и запуск Suricata подменены.
"""
import asyncio
import json
import re
import threading
import time
from types import SimpleNamespace

import pytest

from app.netsec import fail2ban as F
from app.netsec import firewall as FW
from app.netsec import ids as I
from app.netsec import portable as PT
from app.netsec import reputation as REP
from app.netsec import threat as TH
from app.netsec.models import Fail2banSettings, FirewallRule, FirewallSettings, IdsSettings, IdsSource
from app.services import tgbot as TG
from tests.test_netsec2 import _ev, fake_app

FILTER = "# Nginx Manager: свой фильтр\n[Definition]\nfailregex = ^<HOST> .* bad request\nignoreregex =\n"
APPLIED = {"engine": "nftables", "warnings": [], "output": ""}


def _no_apply(svc):
    svc._apply_sync = lambda cfg: dict(APPLIED)


def _events(db, source):
    return [r["message"] for r in db.query("SELECT message FROM events WHERE source=? ORDER BY id", (source,))]


# =============================================================================
#  Общая оценка угрозы
# =============================================================================
def test_threat_score_levels_and_parts():
    assert TH.score(None) == {"score": 0, "level": "none", "parts": [], "layers": 0}
    assert TH.score({"n": 5}, trusted=True)["level"] == "trusted"
    web = {"n": 50, "rules": 3, "sites": 2, "tool": "sqlmap", "kinds": "waf"}
    assert TH.web_points(web) == 85 and TH.web_points({"n": 1, "tool": "browser"}) == 12
    fw = [{"tag": "honey", "dport": 23, "n": 3}] + [{"tag": "policy", "dport": p, "n": 1} for p in range(1000, 1005)]
    full = TH.score(web, fw, [{"jail": "sshd"}, {"jail": "nginx-manager-auth"}], [{"severity": 1, "n": 4}], banned=True)
    assert full["score"] == 100 and full["level"] == "high" and full["layers"] == 4
    texts = [p["text"] for p in full["parts"]]
    assert texts[0].startswith("атак на сайты: 50 (правил 3, сайтов 2, инструмент — sqlmap)")
    assert "стучался в порты-ловушки (3)" in texts and "перебирал закрытые порты: 6" in texts
    assert "замечен на 4 уровнях защиты" in texts and "сейчас заблокирован" in texts
    assert [p["points"] for p in full["parts"]] == sorted((p["points"] for p in full["parts"]), reverse=True)
    med = TH.score(None, f2b=[{"jail": "sshd"}] * 3, ids=[{"severity": 2, "n": 9}])
    assert med["score"] == 42 and med["level"] == "medium"
    assert TH.score(None, ids=[{"severity": 3, "n": 100}])["level"] == "low"


def test_threat_enrich_uses_netsec_tables():
    app = fake_app("enrich")
    db = app.db
    now = int(time.time())
    ip, quiet = "203.0.113.50", "203.0.113.51"
    db.executemany("INSERT INTO fw_drop_minute(ts, tag, src, dport, proto, country, n) VALUES(?,?,?,?,?,?,?)",
                   [(now - 600, "honey", ip, 23, "TCP", "NL", 2)])
    db.execute("INSERT INTO f2b_bans(jail, ip, ts, bantime) VALUES(?,?,?,?)", ("sshd", ip, now - 300, 600))
    db.execute("INSERT INTO ids_src_minute(ts, ip, n, severity, country) VALUES(?,?,?,?,?)", (now - 60, ip, 3, 1, "NL"))
    db.execute("INSERT INTO fw_drop_minute(ts, tag, src, dport, proto, country, n) VALUES(?,?,?,?,?,?,?)",
               (now - 999999, "honey", quiet, 23, "TCP", "NL", 9))  # давно — не считается
    rows = [{"ip": ip, "n": 2, "rules": 1, "sites": 1, "tool": "browser", "kinds": "waf"},
            {"ip": quiet, "n": 2, "rules": 1, "sites": 1, "tool": "browser", "kinds": "waf"}]
    TH.enrich(db, rows, now - 3600)
    assert rows[0]["layers"] == 4 and rows[0]["score"] > rows[1]["score"] and rows[1]["layers"] == 1
    assert any("fail2ban" in p["text"] for p in rows[0]["threat"])
    assert TH.netsec_signals(db, [], 0) == {}


# =============================================================================
#  Сравнение и перенос сетевой защиты
# =============================================================================
def _ns_app(fw, f2b, ids, filters):
    return SimpleNamespace(firewall=SimpleNamespace(settings=lambda: fw),
                           fail2ban=SimpleNamespace(settings=lambda: f2b, custom_filters=lambda: dict(filters)),
                           ids=SimpleNamespace(settings=lambda: ids))


def test_portable_summary_and_diff():
    web, office, db_rule = (FirewallRule(name="web", ports="80, 443"),
                            FirewallRule(name="ssh-office", ports="22", sources=["10.0.0.0/8"]),
                            FirewallRule(name="db", ports="5432"))
    mine = _ns_app(FirewallSettings(engine="ufw", rules=[r.model_dump() for r in (web, office, db_rule)]),
                   Fail2banSettings(), IdsSettings(interface="eth0", disabled_categories=["GAMES"]),
                   {"nginx-manager-a": "x"})
    # у другого сервера свои идентификаторы правил, свой движок и интерфейс — это не расхождения
    theirs = _ns_app(FirewallSettings(engine="nftables", syn_rate=50, rules=[
        FirewallRule(name="ssh-office", ports="22", sources=["192.0.2.0/24"]).model_dump(),
        FirewallRule(name="web", ports="80, 443").model_dump(), FirewallRule(name="mail", ports="25").model_dump()]),
        Fail2banSettings(), IdsSettings(interface="ens3"), {"nginx-manager-a": "y", "nginx-manager-b": "z"})
    local = I.local_rules_path()
    old = local.read_text() if local.exists() else None
    try:
        local.write_text('alert tcp any any -> any 22 (msg:"x"; sid:1000009;)\n')
        a = PT.summary(mine)
        local.write_text("")
        b = PT.summary(theirs)
    finally:
        if old is None:
            local.unlink(missing_ok=True)
        else:
            local.write_text(old)
    assert "engine" not in a["firewall"]["fields"] and "rules" not in a["firewall"]["fields"]
    assert "interface" not in a["ids"]["fields"] and a["firewall"]["order"] == ["web", "ssh-office", "db"]
    d = PT.diff(a, b)
    fw = d["firewall"]
    assert fw["rules"] == {"only_here": ["db"], "only_there": ["mail"], "changed": ["ssh-office"]}
    assert fw["order"] is True and len(fw["fields"]) == 1  # syn_rate
    assert d["fail2ban"]["filters"] == {"only_here": [], "only_there": ["nginx-manager-b"], "changed": ["nginx-manager-a"]}
    assert len(d["ids"]["fields"]) == 1 and d["ids"]["local_rules"] is True
    assert d["total"] == 1 + 3 + 1 + 2 + 1 + 1
    same = PT.diff(a, json.loads(json.dumps(a)))
    assert same["total"] == 0 and same["firewall"]["order"] is False
    assert PT.diff(a, None) == {"unsupported": True, "total": 0}
    # повторяющиеся названия правил нумеруются
    keyed = PT._keyed([{"id": "1", "name": "x"}, {"id": "2", "name": "x"}, {"id": "3", "name": ""}], "name")
    assert list(keyed) == ["x", "x (2)", "3"]
    with pytest.raises(ValueError):
        PT.merge(FirewallSettings, None, FirewallSettings(), PT.FW_LOCAL)


def test_fail2ban_custom_filters_roundtrip():
    app = fake_app("f2bflt")
    svc = F.Fail2banService(app)
    d = F.filter_dir()
    d.mkdir(parents=True, exist_ok=True)
    builtin = next(iter(F.FILTERS))
    made = [d / "nginx-manager-t215a.conf", d / "nginx-manager-t215b.conf", d / f"{builtin}.conf",
            d / "nginx-manager-t215new.conf"]
    try:
        made[0].write_text(FILTER)
        made[1].write_text("[Definition]\nfailregex = ^<HOST>\n")  # не панели — без пометки
        if not made[2].exists():
            made[2].write_text(FILTER)
        got = svc.custom_filters()
        assert got.get("nginx-manager-t215a") == FILTER and "nginx-manager-t215b" not in got and builtin not in got
        done = svc.restore_filters({"nginx-manager-t215new": FILTER, "bad name": FILTER, builtin: FILTER,
                                    "nginx-manager-t215x": "без раздела Definition", "nginx-manager-t215y": 5})
        assert done == ["nginx-manager-t215new"] and made[3].read_text() == FILTER
        assert not (d / "nginx-manager-t215x.conf").exists()
    finally:
        for p in made[:2] + made[3:]:
            p.unlink(missing_ok=True)


# =============================================================================
#  Версии правил брандмауэра
# =============================================================================
def test_firewall_versions_record_diff_and_confirm():
    app = fake_app("fwver")
    svc = FW.FirewallService(app)
    _no_apply(svc)
    keep, gone = FirewallRule(name="web", ports="80"), FirewallRule(name="old", ports="8080")
    v1cfg = FirewallSettings(enabled=True, rules=[keep.model_dump(), gone.model_dump()])
    v1 = svc.record_version(v1cfg.model_dump(), "admin")
    assert v1 and svc.record_version(v1cfg.model_dump(), "admin") is None  # одинаковые подряд не повторяются
    changed = keep.model_copy(update={"ports": "80, 443"})
    now_cfg = FirewallSettings(enabled=True, syn_rate=30, rules=[FirewallRule(name="new", ports="25").model_dump(),
                                                                  changed.model_dump()])
    svc.save(now_cfg)
    d = svc.version_diff(v1)
    assert d["removed"] == ["old"] and d["added"] == ["new"] and d["changed"] == ["web"] and len(d["fields"]) == 1
    with pytest.raises(ValueError):
        svc.version(99999)
    # применение без подтверждения — версия сразу; с подтверждением — только после него
    asyncio.run(svc.apply(now_cfg, "bob", confirm=False))
    vs = svc.versions()
    assert vs[0]["user"] == "bob" and vs[0]["current"] and not vs[1]["current"] and vs[0]["rules"] == 2
    pend = FirewallSettings.model_validate({**now_cfg.model_dump(), "syn_rate": 40})
    res = asyncio.run(svc.apply(pend, "alice", confirm=True))
    assert res["confirm_by"] and len(svc.versions()) == 2
    assert svc.confirm("carol") and svc.versions()[0]["user"] == "alice"
    assert svc.versions()[0]["note"] == "подтверждено: carol" and svc.versions()[0]["current"]
    for i in range(105):
        svc.record_version({"n": i}, "x")
    assert len(svc.versions()) == 100


# =============================================================================
#  Ссылка «открыть порт»
# =============================================================================
def test_knock_link_one_time():
    app = fake_app("knock")
    svc = FW.FirewallService(app)
    _no_apply(svc)
    svc.save(FirewallSettings(enabled=True))
    for args in (("", "tcp", 2), ("22", "icmp", 2), ("22", "tcp", 0), ("22", "tcp", 24 * 8)):
        with pytest.raises(ValueError):
            svc.knock_create(*args, "x")
    token = svc.knock_create("22", "tcp", 2, "telegram:@boss")
    assert svc.knock_info(token)["ports"] == "22" and svc.knock_info("nope") is None
    r = asyncio.run(svc.knock_use(token, "198.51.100.7"))
    assert r["ip"] == "198.51.100.7" and abs(r["until"] - time.time() - 7200) < 60
    rule = svc.settings().rules[0]
    assert rule.sources == ["198.51.100.7"] and rule.ports == "22" and rule.action == "allow" and rule.expires
    assert svc.versions()[0]["user"].startswith("ссылка из Telegram")
    with pytest.raises(ValueError, match="устарела"):
        asyncio.run(svc.knock_use(token, "198.51.100.7"))  # одноразовая
    t2 = svc.knock_create("22", "tcp", 1, "x")
    with pytest.raises(ValueError, match="адрес"):
        asyncio.run(svc.knock_use(t2, "testclient"))
    t3 = svc.knock_create("22", "tcp", 1, "x")
    knocks = app.db.kv_get("fw_knocks")
    for v in knocks.values():
        v["expires"] = time.time() - 1
    app.db.kv_set("fw_knocks", knocks)
    assert svc.knock_info(t3) is None
    svc.save(FirewallSettings(enabled=False))
    t4 = svc.knock_create("22", "tcp", 1, "x")
    with pytest.raises(ValueError, match="выключен"):
        asyncio.run(svc.knock_use(t4, "198.51.100.7"))


# =============================================================================
#  События: новый адресат веб-сервера, порт Docker мимо правил
# =============================================================================
def test_new_outbound_destination_events():
    app = fake_app("newout")
    svc = FW.FirewallService(app)
    hour = int(time.time() // 3600 * 3600)
    agg = {(hour, "1.1.1.1", 443, "tcp", "nginx"): 1, (hour, "9.9.9.9", 443, "tcp", "nginx"): 2,
           (hour, "8.8.8.8", 53, "udp", "apt"): 1, (hour, "5.5.5.5", 443, "tcp", "php-fpm8.2"): 1}
    assert svc.notify_new_outbound(agg, {}) == []  # истории нет — обучение
    app.db.execute("INSERT INTO fw_out_hour(ts, dst, dport, proto, process, n, country) VALUES(?,?,?,?,?,?,?)",
                   (hour - 2 * 86400, "1.1.1.1", 443, "tcp", "nginx", 5, ""))
    found = svc.notify_new_outbound(agg, {"9.9.9.9": "CH"})
    assert sorted(found) == [("nginx", "9.9.9.9", 443), ("php-fpm8.2", "5.5.5.5", 443)]
    msgs = _events(app.db, "firewall")
    assert any("nginx подключается к 9.9.9.9:443/tcp (CH)" in m for m in msgs) and not any("apt" in m for m in msgs)
    svc.save(FirewallSettings(notify_new_outbound=False))
    assert svc.notify_new_outbound(agg, {}) == []


def test_docker_ports_open_to_all_event(monkeypatch):
    app = fake_app("dockev")
    svc = FW.FirewallService(app)
    monkeypatch.setattr(svc, "env", lambda fresh=False: {"docker": True})
    pubs = [{"container": "web", "image": "nginx", "port": 8080, "proto": "tcp", "local_only": False},
            {"container": "db", "image": "postgres", "port": 5432, "proto": "tcp", "local_only": True}]
    monkeypatch.setattr(svc, "docker_published", lambda: pubs)
    new = svc.check_docker_ports()
    assert [x["container"] for x in new] == ["web"] and svc.check_docker_ports() == []
    assert "контейнер web (nginx) опубликовал порт 8080/tcp" in _events(app.db, "firewall")[0]
    pubs.append({"container": "api", "image": "node", "port": 3000, "proto": "tcp", "local_only": False})
    assert [x["container"] for x in svc.check_docker_ports()] == ["api"]
    svc.save(FirewallSettings(docker_ports="rules"))
    pubs.append({"container": "x", "image": "y", "port": 1, "proto": "tcp", "local_only": False})
    assert svc.check_docker_ports() == []


# =============================================================================
#  IDS/IPS: DGA, списки JA3 и хешей, файлы, отчёт об обновлении правил
# =============================================================================
def test_dga_event_once_per_domain():
    app = fake_app("dga")
    svc = I.IdsService(app)
    svc.save(IdsSettings(home_net=["192.0.2.0/24"], eve_types=["dns"]))
    q = lambda name: _ev("dns", "192.0.2.10", "198.51.100.53", dns={"type": "query", "rrname": name})  # noqa: E731
    svc.ingest([q("xjw3k9qz7vbn2m4p8rtl.com"), q("deb.debian.org")])
    svc.flush()
    msgs = _events(app.db, "ids")
    assert len(msgs) == 1 and "xjw3k9qz7vbn2m4p8rtl.com" in msgs[0]
    svc._dga_checked = None  # как после перезапуска панели: «уже сообщали» хранится в базе
    svc.ingest([q("xjw3k9qz7vbn2m4p8rtl.com")])
    svc.flush()
    assert len(_events(app.db, "ids")) == 1
    svc.save(IdsSettings(home_net=["192.0.2.0/24"], eve_types=["dns"], notify_dga=False))
    assert svc.notify_dga(["qzxwvkjhgfdsplmn.ru"]) == []


JA3_BAD, JA3_OUT = "b386946a5a44d1ddcc843bc75336dfce", "e7d705a3286e19ea42f587b344ee6865"
SHA_BAD = "a" * 63 + "1"
SSLBL = ("# ja3_md5,Firstseen,Lastseen,Listingreason\n"
         f"{JA3_BAD},2017-07-14 18:08:15,2019-07-27 20:42:54,Dridex\n"
         f"{JA3_OUT},2017-07-15 19:05:11,2019-07-27 20:00:57,Tofsee\n")
THREATFOX = ("################################################################\n"
             "# ThreatFox IOCs: SHA256 hashes                                #\n"
             '# "first_seen_utc","ioc_id","ioc_value","ioc_type","threat_type","fk_malware","malware_alias",'
             '"malware_printable","confidence_level","reference","tags","anonymous","reporter"\n'
             f'"2024-05-01 10:00:00", "1290001", "{SHA_BAD}", "sha256_hash", "payload", "win.cobalt_strike", "", '
             '"Cobalt Strike", "100", "", "", "0", "abuse_ch"\n'
             '"2024-05-01 10:00:00", "1290002", "not-a-hash", "sha256_hash", "payload", "x", "", "X", "1", "", "", "0", ""\n'
             "# Number of entries: 2\n")
BAZAAR = ('# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter","file_name","file_type_guess",'
          '"mime_type","signature","clamav","vtpercent","imphash","ssdeep","tlsh"\n'
          f'"2024-05-01 10:00:00", "{"b" * 64}", "{"c" * 32}", "{"d" * 40}", "x", "inv.exe", "exe", '
          '"application/x-dosexec", "AgentTesla", "", "50", "", "", ""\n')


def test_reputation_parsers():
    assert REP.parse_ja3(SSLBL) == {JA3_BAD: "Dridex", JA3_OUT: "Tofsee"}
    assert REP.parse_ja3(f"{JA3_BAD.upper()}\n# коммент\nмусор\n") == {JA3_BAD: "в списке"}
    assert REP.parse_hashes(THREATFOX) == {SHA_BAD: "Cobalt Strike"}
    assert REP.parse_hashes(BAZAAR) == {"b" * 64: "AgentTesla"}
    assert REP.parse_hashes(f"{'e' * 64}\n\n{'f' * 64}  x.exe\n") == {"e" * 64: "вредонос", "f" * 64: "вредонос"}
    assert REP.file_row({"fileinfo": {"sha256": "short"}}) is None
    from app.netsec.ids_eve import _what
    assert _what("файл", "вредонос") == "файл из списка вредоносов" and _what("файл", "Emotet") == "файл вредоноса «Emotet»"


def test_reputation_update_hits_and_files(tmp_path):
    (tmp_path / "ja3.csv").write_text(SSLBL)
    (tmp_path / "tf.csv").write_text(THREATFOX)
    app = fake_app("rep")
    svc = I.IdsService(app)
    cfg = IdsSettings(home_net=["192.0.2.0/24"], eve_types=["tls", "fileinfo"],
                      ja3_lists=[f"file://{tmp_path}/ja3.csv"],
                      hash_lists=[f"file://{tmp_path}/tf.csv", "https://mb.example/%(key)s/recent.csv"])
    svc.save(cfg)
    urls = []

    def fetch(url, etag="", timeout=120):
        urls.append(url)
        if url.startswith("file://"):
            return open(url[7:], "rb").read(), ""
        raise ValueError("нет связи")
    try:
        r = svc.reputation.update(cfg, fetch)
        assert r["ja3"] == 2 and r["files"] == 1
        assert "нужен ключ" in r["state"]["https://mb.example/%(key)s/recent.csv"]["error"]
        assert not any("mb.example" in u for u in urls)  # без ключа не запрашивается
        r2 = svc.reputation.update(cfg.model_copy(update={"abusech_key": "K3y"}), fetch)
        assert "https://mb.example/K3y/recent.csv" in urls and r2["files"] == 1  # ошибка не обнуляет загруженное
        assert "K3y" not in json.dumps(r2["state"])  # ключ не попадает в состояние
        assert svc.reputation.counts()["ja3"] == 2
        tls_in = _ev("tls", "203.0.113.5", "192.0.2.10", tls={"sni": "shop.example", "ja3": {"hash": JA3_BAD}})
        tls_out = _ev("tls", "192.0.2.10", "198.51.100.1", tls={"sni": "c2.example", "ja3": {"hash": JA3_OUT}})
        file_ev = json.dumps({"timestamp": "2026-12-01T10:00:00.000000+0000", "event_type": "fileinfo",
                              "src_ip": "198.51.100.7", "dest_ip": "192.0.2.10", "app_proto": "http",
                              "http": {"hostname": "dl.example"},
                              "fileinfo": {"filename": "/inv.exe", "size": 1234, "sha256": SHA_BAD, "md5": "c" * 32,
                                           "magic": "PE32 executable"}})
        ok_file = file_ev.replace(SHA_BAD, "0" * 64).replace("inv.exe", "logo.png")
        svc.ingest([tls_in, tls_in, tls_out, file_ev, ok_file, file_ev])
        svc.flush()
        msgs = _events(app.db, "ids")
        assert sum("отпечатком вредоноса «Dridex»" in m for m in msgs) == 1  # раз в сутки на отпечаток и адрес
        assert any("сервер подключается к 198.51.100.1 (c2.example)" in m and "Tofsee" in m for m in msgs)
        assert sum("файл вредоноса «Cobalt Strike»" in m for m in msgs) == 1
        lv = {r["message"][:40]: r["level"] for r in app.db.query("SELECT message, level FROM events")}
        assert "error" in lv.values()
        now = time.time()
        rep = svc.files_report(0, now + 60)
        assert rep["total"] == 3 and rep["bad"] == 1 and rep["enabled"] and rep["reputation"]["files"] == 1
        bad = rep["files"][0]
        assert bad["verdict"] == "Cobalt Strike" and bad["n"] == 2 and bad["filename"] == "/inv.exe"
        t = svc.traffic_report(now - 3600, now + 3600)
        assert t["ja3"][0]["bad"] == "Dridex" and t["tls_out"][0]["bad"] == "Tofsee"
        svc.cleanup()
    finally:
        REP.store_path().unlink(missing_ok=True)


def test_ids_update_report_and_replay(tmp_path, monkeypatch):
    app = fake_app("idsupd")
    svc = I.IdsService(app)
    rules = tmp_path / "set.rules"
    rules.write_text('alert http any any -> any any (msg:"ET WEB_SERVER test one"; sid:3000001; rev:1;)\n'
                     'alert http any any -> any any (msg:"ET WEB_SERVER test two"; sid:3000002; rev:1;)\n')
    cfg = IdsSettings(sources=[IdsSource(id="t/set", name="Тест", url=f"file://{rules}")], ja3_lists=[], hash_lists=[],
                      pcap_buffer_mb=64)
    svc.save(cfg)
    monkeypatch.setattr(I, "which", lambda x: None)
    svc.rules_db.replace_all([])
    st = svc.update_sync(user="test")
    first = svc.update_report_get(st["report"])
    assert first["added_n"] == 2 and "replay" not in first  # первая загрузка — без проверки на трафике
    rules.write_text('alert http any any -> any any (msg:"ET WEB_SERVER test one v2"; sid:3000001; rev:2;)\n'
                     'alert http any any -> any any (msg:"ET EXPLOIT test three"; reference:cve,2024-1234; '
                     'metadata: signature_severity Major; sid:3000003; rev:1;)\n')
    # трафика ещё нет — проверка сообщает об этом
    st = svc.update_sync(user="test")
    rep = svc.update_report_get(st["report"])
    assert (rep["added_n"], rep["changed_n"], rep["removed_n"]) == (1, 1, 1) and rep["removed"] == [3000002]
    assert rep["added"][0]["sid"] == 3000003 and rep["cves"] == ["CVE-2024-1234"]
    assert rep["replay"] == {"ok": False, "error": "записанного трафика ещё нет"}
    # записанный трафик есть — прогон Suricata (подменён) находит срабатывание нового правила
    I.eve_dir().mkdir(parents=True, exist_ok=True)
    pcap = I.eve_dir() / "log.pcap.1700000000"
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 60)
    calls = []

    def fake_run(cmd, timeout=0, **kw):
        calls.append(cmd)
        out = cmd[cmd.index("-l") + 1]
        with open(f"{out}/replay-eve.json", "w") as f:
            for sid in (3000003, 3000003, 3000001, 999):
                f.write(json.dumps({"event_type": "alert", "alert": {"signature_id": sid}}) + "\n")
            f.write("мусор\n")
        return 0, ""
    monkeypatch.setattr(I, "run", fake_run)
    rules.write_text(rules.read_text().replace("rev:2;", "rev:3;"))
    try:
        st = svc.update_sync(user="расписание")
    finally:
        pcap.unlink(missing_ok=True)
    rep = svc.update_report_get(st["report"])
    assert calls and calls[0][:2] == ["suricata", "-c"] and "-r" in calls[0] and "none" in calls[0]
    fired = {x["sid"]: x["n"] for x in rep["replay"]["fired"]}
    assert fired == {3000001: 1} and rep["replay"]["ok"]  # 3000003 не новое и не изменённое на этот раз
    assert "сработали бы 1 новых" in _events(app.db, "ids")[-1]
    lst = svc.update_reports()
    assert [x["id"] for x in lst][:3] == sorted([x["id"] for x in lst], reverse=True)[:3] and lst[0]["replay_fired"] == 1
    with pytest.raises(ValueError):
        svc.update_report_get(99999)
    st = svc.update_sync(user="test")  # ничего не изменилось — отчёт не сохраняется
    assert "report" not in st and len(svc.update_reports()) == len(lst)
    # ошибка Suricata при прогоне — в отчёте, обновление не ломается
    monkeypatch.setattr(I, "run", lambda cmd, timeout=0, **kw: (1, "Error: bad things"))
    pcap.write_bytes(b"\xd4\xc3\xb2\xa1" + b"\0" * 60)
    try:
        r = svc.replay([3000001], {3000001: {"msg": "x", "severity": 2, "final_action": "alert"}})
    finally:
        pcap.unlink(missing_ok=True)
    assert r["ok"] is False and "bad things" in r["error"]
    assert "pcap-log" in svc.render_config(cfg) and "pcap-log" not in svc.render_config(IdsSettings())


# =============================================================================
#  Telegram: /fw, /ids, /f2b, /open
# =============================================================================
def _bot_app(name):
    app = fake_app(name)
    app.firewall = FW.FirewallService(app)
    _no_apply(app.firewall)
    app.ids = I.IdsService(app)
    app.panel = lambda: SimpleNamespace(panel_domain=app.domain)
    app.domain = ""
    return app


def test_telegram_status_commands():
    app = _bot_app("tgcmd")
    bot = TG.TelegramActions(app)
    assert bot.fw_text() == "Брандмауэр панели выключен" and bot.ids_text() == "IDS/IPS выключена"
    now = time.time()
    app.firewall.save(FirewallSettings(enabled=True, rules=[
        FirewallRule(name="web", ports="80").model_dump(),
        FirewallRule(name="tmp", ports="22", sources=["198.51.100.7"], expires=now + 3600).model_dump()]))
    app.db.executemany("INSERT INTO fw_drop_minute(ts, tag, src, dport, proto, country, n) VALUES(?,?,?,?,?,?,?)",
                       [(now - 60, "policy", "203.0.113.1", 22, "TCP", "NL", 10),
                        (now - 60, "policy", "203.0.113.2", 3389, "TCP", "NL", 2)])
    app.firewall.pending = {"deadline": now + 60}
    t = bot.fw_text()
    assert "2 правил действует из 2" in t and "Отброшено за час: 12 пакетов с 2 адресов (порты 22/TCP, 3389/TCP)" in t
    assert "ждут подтверждения" in t and "Временные: tmp до" in t
    app.ids.save(IdsSettings(enabled=True))
    app.db.executemany("INSERT INTO ids_minute(ts, sid, severity, category, action, n) VALUES(?,?,?,?,?,?)",
                       [(int(now // 60 * 60), 7, 1, "WEB", "blocked", 5), (int(now // 60 * 60), 8, 3, "INFO", "allowed", 2)])
    app.db.execute("INSERT INTO ids_alerts(ts, sid, msg) VALUES(?,?,?)", (now, 7, "ET WEB_SERVER probe"))
    t = bot.ids_text()
    assert "Срабатываний за час: 7 (серьёзных 5, заблокировано 5)" in t and "ET WEB_SERVER probe — 5" in t
    assert "sid 8 — 2" in t
    assert bot.f2b_text().startswith("fail2ban не отвечает")
    app.db.executemany("INSERT INTO f2b_status(ts, jail, failed, failed_total, banned, banned_total) VALUES(?,?,?,?,?,?)",
                       [(int(now), "sshd", 1, 9, 3, 7), (int(now), "nginx-manager-auth", 0, 1, 1, 1)])
    assert bot.f2b_text().startswith("fail2ban: забанено сейчас 4") and " • sshd: 3" in bot.f2b_text()


def test_telegram_open_link_and_now():
    app = _bot_app("tgopen")
    bot = TG.TelegramActions(app)
    assert bot.open_cmd([], "@boss", "-1").startswith("Укажите порт")
    assert "Не знаю порт" in bot.open_cmd(["gopher"], "@boss", "-1")
    assert "выключен" in bot.open_cmd(["ssh"], "@boss", "-1")
    app.firewall.save(FirewallSettings(enabled=True))
    assert bot.open_cmd(["ssh", "два"], "@boss", "-1") == "Срок — число часов: /open ssh 2"
    assert "не задан домен панели" in bot.open_cmd(["ssh", "3"], "@boss", "-1")
    app.domain = "panel.example.com"
    text = bot.open_cmd(["ssh", "3"], "@boss", "-1")
    token = re.search(r"https://panel\.example\.com/knock/(\S+)$", text).group(1)
    k = app.firewall.knock_info(token)
    assert k["ports"] == "22" and k["proto"] == "tcp" and k["hours"] == 3 and k["who"] == "@boss"
    assert app.firewall.knock_info(re.search(r"/knock/(\S+)$", bot.open_cmd(["wireguard"], "x", "-1")).group(1))[
        "proto"] == "udp"
    # с адресом — правило сразу, через цикл событий панели
    assert "панель занята" in bot.open_cmd(["22", "1", "198.51.100.9"], "@boss", "-1")
    loop = asyncio.new_event_loop()
    th = threading.Thread(target=loop.run_forever, daemon=True)
    th.start()
    app.events = SimpleNamespace(loop=loop)
    try:
        assert bot.open_cmd(["2222", "0.5", "198.51.100.9"], "@boss", "-5") == \
            "Порт 2222 открыт для 198.51.100.9 на 0.5 ч (правило удалится само)"
        app.firewall.pending = {"deadline": time.time() + 60}
        assert "ждут подтверждения" in bot.open_cmd(["ssh", "198.51.100.9"], "@boss", "-5")
    finally:
        loop.call_soon_threadsafe(loop.stop)
        th.join(5)
        loop.close()
    rule = app.firewall.settings().rules[0]
    assert rule.ports == "2222" and rule.sources == ["198.51.100.9"] and rule.expires
    a = app.db.one("SELECT action, target, details FROM audit_log WHERE action='firewall_open'")
    assert a["target"] == "2222 198.51.100.9" and json.loads(a["details"])["chat"] == "-5"


# =============================================================================
#  API: токен синхронизации, версии, отчёты IDS, перенос, ссылка «открыть порт», копия настроек
# =============================================================================
@pytest.fixture()
def api():
    from fastapi.testclient import TestClient
    from app.main import create_app
    from app.utils import hash_password
    app = create_app()
    with TestClient(app) as c:
        nm = app.state.nm
        nm.db.execute("UPDATE users SET password_hash=?, must_change_password=0 WHERE username='admin'",
                      (hash_password("Test-Passw0rd!"),))
        assert c.post("/api/auth/login", json={"username": "admin", "password": "Test-Passw0rd!"}).status_code == 200
        _no_apply(nm.firewall)
        keys = ("firewall_settings", "firewall_applied", "firewall_pending", "ids_settings", "fail2ban_settings",
                "panel_settings", "fw_knocks")
        saved = {k: nm.db.kv_get(k) for k in keys}
        try:
            yield c, nm
        finally:  # база общая для тестов: вернуть настройки, чтобы порядок тестов не влиял
            for k, v in saved.items():
                nm.db.kv_set(k, v)
            nm.firewall.pending = None
            nm._panel = None


H = {"X-NM-CSRF": "1"}


def test_api_sync_token_scope(api):
    c, nm = api
    assert c.post("/api/auth/tokens", json={"name": "x", "role": "root"}, headers=H).status_code == 400
    tok = c.post("/api/auth/tokens", json={"name": "web-2", "role": "sync"}, headers=H).json()["token"]
    b = {"Authorization": f"Bearer {tok}"}
    hello = c.get("/api/sync/hello", headers=b)
    assert hello.status_code == 200 and hello.json()["scope"] == "sync" and hello.json()["role"] == "admin"
    assert c.post("/api/sync/netsec/export", headers=b).status_code == 200
    for path in ("/api/sites", "/api/firewall", "/api/auth/me"):
        r = c.get(path, headers=b)
        assert r.status_code == 403 and "синхронизации" in r.json()["detail"], path
    assert c.get("/api/sync/hello").json()["scope"] == ""


def test_api_firewall_versions(api):
    c, nm = api
    n = len(c.get("/api/firewall/versions").json())
    vid = nm.firewall.record_version(FirewallSettings(rules=[FirewallRule(name="web", ports="80").model_dump()])
                                     .model_dump(), "admin")
    nm.firewall.save(FirewallSettings())
    d = c.get(f"/api/firewall/versions/{vid}").json()
    assert d["diff"]["removed"] == ["web"] and d["settings"]["rules"][0]["name"] == "web"
    assert c.get("/api/firewall/versions/99999").status_code == 404
    assert c.post("/api/firewall/versions/99999/restore", headers=H).status_code == 404
    r = c.post(f"/api/firewall/versions/{vid}/restore", headers=H)
    assert r.status_code == 200 and nm.firewall.settings().rules[0].name == "web"
    assert len(c.get("/api/firewall/versions").json()) == n + 1
    nm.firewall.pending = {"deadline": time.time() + 60}
    assert c.post(f"/api/firewall/versions/{vid}/restore", headers=H).status_code == 409
    nm.firewall.pending = None


def test_api_ids_reports_files_and_secret(api, monkeypatch):
    c, nm = api
    monkeypatch.setattr(nm.ids, "installed", lambda: True)
    monkeypatch.setattr(nm.ids, "test_config", lambda: (True, ""))
    assert c.get("/api/ids/updates").json() == [] and c.get("/api/ids/updates/5").status_code == 404
    f = c.get("/api/ids/files").json()
    assert f["files"] == [] and f["total"] == 0 and "reputation" in f
    nm.ids.save(IdsSettings(abusech_key="s3cret"))
    d = c.get("/api/ids").json()
    assert d["settings"]["abusech_key"] == "••••••" and set(d["reputation"]) == {"ja3", "files", "state"}
    body = {**d["settings"], "notify_dga": False}
    r = c.put("/api/ids", json=body, headers=H)
    assert r.status_code == 200, r.text
    assert nm.ids.settings().abusech_key == "s3cret" and nm.ids.settings().notify_dga is False


def test_api_netsec_pull_and_export(api, monkeypatch):
    from app.models import Peer
    from app.services import peers as P
    c, nm = api
    exp = c.post("/api/sync/netsec/export", headers=H).json()
    assert {"origin", "firewall", "fail2ban", "f2b_filters", "ids", "local_rules"} <= set(exp)
    panel = nm.panel()
    panel.peers = [Peer(name="web-1", url="https://web-1.example:8088", token="nm_" + "a" * 30)]
    nm.save_panel(panel)
    pid = panel.peers[0].id
    nm.firewall.save(FirewallSettings(enabled=False, ssh_ports="2200"))
    bundle = {"origin": {"id": "other0000000001", "name": "web-1"},
              "firewall": FirewallSettings(enabled=True, ssh_ports="22", rules=[
                  FirewallRule(name="pulled", ports="8443").model_dump()]).model_dump(),
              "fail2ban": Fail2banSettings().model_dump(), "ids": IdsSettings().model_dump(),
              "f2b_filters": {"nginx-manager-t215pull": FILTER}, "local_rules": ""}
    monkeypatch.setattr(P, "call", lambda peer, m, path, body, v, timeout=30: (200, bundle))
    try:
        r = c.post(f"/api/peers/{pid}/netsec/pull", headers=H)
        assert r.status_code == 200, r.text
        fw = nm.firewall.settings()
        assert fw.rules[0].name == "pulled" and fw.ssh_ports == "2200" and fw.enabled is False
        assert (F.filter_dir() / "nginx-manager-t215pull.conf").read_text() == FILTER
        assert nm.db.one("SELECT 1 FROM audit_log WHERE action='netsec_pulled'")
    finally:
        (F.filter_dir() / "nginx-manager-t215pull.conf").unlink(missing_ok=True)
    monkeypatch.setattr(P, "call", lambda peer, m, path, body, v, timeout=30: (404, "Not Found"))
    assert "старая версия" in c.post(f"/api/peers/{pid}/netsec/pull", headers=H).json()["detail"]
    assert c.post("/api/peers/nope/netsec/pull", headers=H).status_code == 404
    # сравнение: сводка включает сетевую защиту, старый сервер без неё — «не поддерживается»
    from app.services import compare
    mine = compare.summary(nm)
    assert set(mine["netsec"]) == {"firewall", "fail2ban", "ids"}
    old = {**mine, "netsec": None}
    assert compare.diff(mine, old)["netsec"]["unsupported"] and compare.diff(mine, mine)["netsec"]["total"] == 0


def test_api_knock_pages(api, monkeypatch):
    c, nm = api
    nm.firewall.save(FirewallSettings(enabled=True))
    token = nm.firewall.knock_create("22", "tcp", 2, "telegram:@boss")
    monkeypatch.setattr(nm.auth, "client_ip", lambda request: "198.51.100.77")
    page = c.get(f"/knock/{token}")
    assert page.status_code == 200 and "Открыть порт 22/tcp?" in page.text and "198.51.100.77" in page.text
    assert page.headers["cache-control"] == "no-store" and "<form method=post>" in page.text
    done = c.post(f"/knock/{token}")
    assert "Порт открыт" in done.text and nm.firewall.settings().rules[0].sources == ["198.51.100.77"]
    assert "недействительна" in c.get(f"/knock/{token}").text and "Не открыто" in c.post(f"/knock/{token}").text
    assert nm.db.one("SELECT ip FROM audit_log WHERE action='firewall_knock'")["ip"] == "198.51.100.77"
    assert "&lt;" in c.get("/knock/<x>").text or "недействительна" in c.get("/knock/x").text


def test_settings_backup_keeps_netsec_files(api, tmp_path):
    from app.services import settings_backup as SB
    c, nm = api
    local = I.local_rules_path()
    flt = F.filter_dir() / "nginx-manager-t215bak.conf"
    old = local.read_text() if local.exists() else None
    try:
        local.write_text('alert tcp any any -> any 22 (msg:"ours"; sid:1000077;)\n')
        F.filter_dir().mkdir(parents=True, exist_ok=True)
        flt.write_text(FILTER)
        data, files, summary = SB.collect(nm, ["netsec"])
        assert files["netsec/local.rules"].startswith(b"alert") and "netsec/fail2ban/nginx-manager-t215bak.conf" in files
        assert summary["netsec_files"] >= 2
        path = SB.create(nm, "t215", ["netsec"], dest_dir=tmp_path)
        local.write_text("")
        flt.unlink()
        _, _, got = SB.read(path)
        assert "netsec/local.rules" in got
        SB.restore(nm, path, ["netsec"], user="admin")
        assert "sid:1000077" in local.read_text() and flt.read_text() == FILTER
    finally:
        flt.unlink(missing_ok=True)
        if old is None:
            local.unlink(missing_ok=True)
        else:
            local.write_text(old)
