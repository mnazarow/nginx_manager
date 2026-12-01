"""Фаззинг брандмауэра: случайные правила и настройки → таблицы nftables панели, которые принимает nft (nft -c).

Каждое сочетание, прошедшее проверку моделей, должно собираться в текст, который ядро примет: иначе «Применить»
завершилось бы ошибкой на сервере. Нужны nft и root (проверка nft -c ничего не меняет в ядре).
NM_FUZZ=500 — больше примеров (и случайные, а не одни и те же).
"""
import ipaddress
import os
import shutil
import subprocess
import time

import pytest
from hypothesis import HealthCheck, assume, given, settings as hsettings, strategies as st
from pydantic import ValidationError

from app.netsec import firewall as FW
from app.netsec.models import FirewallRule, FirewallSettings

ROOT = os.geteuid() == 0 if hasattr(os, "geteuid") else False
pytestmark = pytest.mark.skipif(not (shutil.which("nft") and ROOT), reason="нужны nft и root (только nft -c)")

COUNTRIES = {"DE": (["192.0.2.0/25", "198.51.100.0/26"], ["2001:db8:2::/48"]), "NL": (["203.0.113.0/27"], []),
             "US": ([], ["2001:db8:9::/48"])}

ports = st.lists(st.one_of(st.integers(1, 65535).map(str),
                           st.tuples(st.integers(1, 60000), st.integers(0, 5000)).map(lambda t: f"{t[0]}-{t[0] + t[1]}")),
                 max_size=4).map(", ".join)
v4 = st.tuples(st.integers(0, 2 ** 32 - 1), st.integers(8, 32)).map(
    lambda t: str(ipaddress.ip_network((t[0], t[1]), strict=False)))
v6 = st.tuples(st.integers(0, 2 ** 128 - 1), st.integers(16, 128)).map(
    lambda t: str(ipaddress.ip_network((t[0], t[1]), strict=False)))
days = st.lists(st.sampled_from(["mon", "tue", "wed", "thu", "fri", "sat", "sun"]), max_size=3, unique=True)
hhmm = st.one_of(st.just(""), st.tuples(st.integers(0, 23), st.sampled_from([0, 15, 30, 45])).map(lambda t: f"{t[0]:02d}:{t[1]:02d}"))

rule = st.fixed_dictionaries({
    "name": st.text("абвгдеёжзabcxyz 0123-", max_size=20),
    "action": st.sampled_from(["allow", "deny", "reject", "limit"]),
    "direction": st.sampled_from(["in", "in", "out"]),
    "proto": st.sampled_from(["tcp", "udp", "tcp+udp", "icmp", "any"]),
    "ports": ports,
    "sources": st.lists(st.one_of(v4, v6), max_size=3),
    "countries": st.lists(st.sampled_from(sorted(COUNTRIES)), max_size=2, unique=True),
    "source_set": st.sampled_from(["", "", "trusted", "bans", "feeds"]),
    "iface": st.sampled_from(["", "", "eth0", "wg*", "ens3"]),
    "rate": st.integers(1, 1000), "per": st.sampled_from(["second", "minute", "hour"]),
    "log": st.booleans(), "enabled": st.booleans(),
    "days": days, "time_from": hhmm, "time_to": hhmm,
})
settings_st = st.fixed_dictionaries({
    "default_in": st.sampled_from(["drop", "reject", "accept"]), "default_out": st.sampled_from(["accept", "drop"]),
    "default_fwd": st.sampled_from(["accept", "drop"]), "docker_ports": st.sampled_from(["open", "rules"]),
    "docker_protect": st.booleans(), "honeyports": st.sampled_from(["", "23", "23, 3389, 5900-5902"]),
    "syn_rate": st.sampled_from([0, 50]), "conn_limit": st.sampled_from([0, 100]), "rpfilter": st.booleans(),
    "drop_invalid": st.booleans(), "log_dropped": st.booleans(), "trusted_bypass": st.booleans(),
    "bans_to_firewall": st.booleans(), "feeds_to_firewall": st.booleans(),
    "block_countries": st.lists(st.sampled_from(sorted(COUNTRIES)), max_size=2, unique=True),
    "allow_ping": st.sampled_from(["allow", "limit", "deny"]), "ipv6": st.booleans(),
})


@hsettings(max_examples=int(os.environ.get("NM_FUZZ", "40")), deadline=None, derandomize=not os.environ.get("NM_FUZZ"),
           suppress_health_check=list(HealthCheck))
@given(st.lists(rule, max_size=6), settings_st, st.booleans())
def test_random_rules_pass_nft_check(rules, cfg, docker):
    ok_rules = []
    for r in rules:
        try:
            ok_rules.append(FirewallRule(**r).model_dump())
        except ValidationError:
            continue  # отклонено моделью — тоже правильно
    try:
        c = FirewallSettings(enabled=True, rules=ok_rules, **cfg)
    except ValidationError:
        assume(False)
    ctx = FW.Context(c, trusted=["198.51.100.0/24", "2001:db8::/48"], bans=[("203.0.113.5", None),
                                                                            ("2001:db8:5::/64", time.time() + 600)],
                     feeds=["192.0.2.128/25", "2001:db8:7::/48"], countries=COUNTRIES, ssh=[22], panel_ports=[8088],
                     listening_ports=[22, 80, 443, 8088], env={"docker": docker}, now=time.time())
    text = FW.script(FW.render_guard(ctx), FW.render_main(ctx), drop_main=False)
    p = subprocess.run(["nft", "-c", "-f", "-"], input=text, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr[-2000:] + "\n---\n" + text[-6000:]
