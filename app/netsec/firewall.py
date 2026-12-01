"""Брандмауэр сервера.

Две таблицы nftables:

* ``inet nm_guard`` — защита, работает при любом брандмауэре (ufw, firewalld, своём): блокировки IP панели, ловушки
  для сканеров, страны, списки угроз, SYN-флуд и лимит соединений, некорректные пакеты, очередь IPS для Suricata.
  Приоритет раньше filter — отброшенный здесь пакет не дойдёт ни до одного порта.
* ``inet nginx_manager`` — политика и правила, если брандмауэром управляет сама панель (движок nftables).

Если на сервере включены ufw или firewalld, правила панели добавляются в них (с пометкой «nm:»), чужие правила не
трогаются. После применения из браузера панель ждёт подтверждения: если доступ пропал, прежние правила возвращаются.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import re
import shlex
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..config import settings
from ..utils import atomic_write, has_systemd, run, which
from .models import FirewallRule, FirewallSettings, ports_list

log = logging.getLogger("nm.firewall")

GUARD = "nm_guard"
MAIN = "nginx_manager"
KV = "firewall_settings"
KV_APPLIED = "firewall_applied"
UNIT = "/etc/systemd/system/nginx-manager-firewall.service"
KMSG = "/dev/kmsg"  # журнал ядра (в тестах — подменяется)
LOG_PREFIX = "nmfw:"
GUARD_COUNTERS = {"ban": "Блокировки IP панели", "honey": "Порты-ловушки", "honeyhit": "Пойманы ловушкой",
                  "feeds": "Списки угроз", "geo": "Запрещённые страны", "invalid": "Некорректные пакеты",
                  "flags": "Невозможные TCP-флаги", "rpf": "Подмена адреса", "syn": "SYN-флуд",
                  "conn": "Лимит соединений", "ips": "Очередь IPS"}
MAIN_COUNTERS = {"antilock": "Защита от потери доступа", "policy": "Политика по умолчанию (запрещено)",
                 "essential": "Служебное (ICMP, DHCP)", "docker": "Порты Docker без разрешающего правила"}
DOCKER_IIF = 'iifname != "docker0" iifname != "br-*"'  # не трогаем обращения контейнеров друг к другу
PROTO_NAMES = {"6": "TCP", "17": "UDP", "1": "ICMP", "58": "ICMPv6"}
WELL_KNOWN = {22: "SSH", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 443: "HTTPS",
              465: "SMTPS", 587: "Submission", 993: "IMAPS", 995: "POP3S", 3306: "MySQL", 5432: "PostgreSQL",
              6379: "Redis", 8080: "HTTP-alt", 27017: "MongoDB", 3389: "RDP", 23: "Telnet", 445: "SMB",
              1433: "MSSQL", 5900: "VNC", 9200: "Elasticsearch", 11211: "Memcached", 2375: "Docker API",
              51820: "WireGuard", 1194: "OpenVPN", 21: "FTP", 8088: "Панель"}


def state_dir() -> Path:
    d = settings.data_dir / "firewall"
    d.mkdir(parents=True, exist_ok=True)
    return d


# =============================================================================
#  Определение окружения
# =============================================================================
def detect() -> Dict[str, Any]:
    """Что установлено и что включено: nftables, ufw, firewalld, iptables, Docker."""
    out: Dict[str, Any] = {"nft": bool(which("nft")), "ufw": {"installed": bool(which("ufw")), "active": False},
                           "firewalld": {"installed": bool(which("firewall-cmd")), "running": False},
                           "iptables": bool(which("iptables")), "docker": False, "tables": []}
    if out["nft"]:
        code, text = run(["nft", "list", "tables"], timeout=10)
        if code == 0:
            out["tables"] = [ln.split()[-1] if len(ln.split()) >= 3 else ln for ln in text.splitlines()
                             if ln.startswith("table ")]
            out["tables_full"] = [" ".join(ln.split()[1:]) for ln in text.splitlines() if ln.startswith("table ")]
    if out["ufw"]["installed"]:
        code, text = run(["ufw", "status"], timeout=15)
        out["ufw"]["active"] = code == 0 and "Status: active" in text
    if out["firewalld"]["installed"]:
        code, text = run(["firewall-cmd", "--state"], timeout=15)
        out["firewalld"]["running"] = code == 0 and text.strip() == "running"
    out["docker"] = os.path.exists("/sys/class/net/docker0") or bool(which("dockerd"))
    return out


def resolve_engine(cfg: FirewallSettings, env: Dict[str, Any]) -> str:
    if cfg.engine != "auto":
        return cfg.engine
    if env["firewalld"]["running"]:
        return "firewalld"
    if env["ufw"]["active"]:
        return "ufw"
    return "nftables"


def ssh_ports() -> List[int]:
    """Порты sshd: sshd -T, иначе sshd_config, иначе 22."""
    ports: List[int] = []
    if which("sshd"):
        code, text = run(["sshd", "-T"], timeout=10)
        if code == 0:
            ports = [int(m) for m in re.findall(r"^port (\d+)$", text, re.M)]
    if not ports:
        try:
            text = Path("/etc/ssh/sshd_config").read_text(errors="replace")
            ports = [int(m) for m in re.findall(r"^\s*Port\s+(\d+)", text, re.M | re.I)]
        except OSError:
            pass
    return sorted(set(p for p in ports if 0 < p < 65536)) or [22]


_SS_RE = re.compile(r"^(?P<proto>tcp|udp)\s+\S+\s+\d+\s+\d+\s+(?P<local>\S+)\s+(?P<peer>\S+)(?:\s+(?P<proc>.*))?$")


def _split_hostport(s: str) -> Tuple[str, int]:
    host, _, port = s.rpartition(":")
    host = host.strip("[]")
    if "%" in host:
        host = host.split("%")[0]
    try:
        return host, int(port)
    except ValueError:
        return host, 0


def listening() -> List[Dict[str, Any]]:
    """Слушающие порты (ss -tulpn): протокол, адрес, порт, процесс."""
    code, text = run(["ss", "-H", "-tulpn"], timeout=15)
    if code != 0:
        return []
    out, seen = [], set()
    for ln in text.splitlines():
        m = _SS_RE.match(ln.strip())
        if not m:
            continue
        host, port = _split_hostport(m.group("local"))
        proc = re.findall(r'"([^"]+)",pid=(\d+)', m.group("proc") or "")
        key = (m.group("proto"), host, port)
        if key in seen:
            continue
        seen.add(key)
        out.append({"proto": m.group("proto"), "addr": host, "port": port,
                    "process": proc[0][0] if proc else "", "pid": int(proc[0][1]) if proc else 0,
                    "local_only": host in ("127.0.0.1", "::1", "127.0.0.53", "127.0.0.54") or
                    host.startswith("127.")})
    return sorted(out, key=lambda x: (x["port"], x["proto"]))


def connections(limit: int = 2000) -> List[Dict[str, Any]]:
    """Установленные соединения (ss -tunp state established)."""
    code, text = run(["ss", "-H", "-tunp", "state", "established"], timeout=15)
    if code != 0:
        return []
    out = []
    for ln in text.splitlines()[:limit * 2]:
        parts = ln.split()
        if len(parts) < 5:
            continue
        proto = parts[0]
        lh, lp = _split_hostport(parts[3])
        rh, rp = _split_hostport(parts[4])
        proc = re.findall(r'"([^"]+)"', " ".join(parts[5:]))
        out.append({"proto": proto, "local": lh, "lport": lp, "remote": rh, "rport": rp,
                    "process": proc[0] if proc else ""})
        if len(out) >= limit:
            break
    return out


# =============================================================================
#  Сборка правил nftables
# =============================================================================
def _split_families(nets: Iterable[str]) -> Tuple[List[str], List[str]]:
    v4, v6 = [], []
    for n in nets:
        try:
            net = ipaddress.ip_network(n, strict=False)
        except ValueError:
            continue
        if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped:
            net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{max(0, net.prefixlen - 96)}")
        (v4 if net.version == 4 else v6).append(net)
    return ([str(x) for x in ipaddress.collapse_addresses(v4)], [str(x) for x in ipaddress.collapse_addresses(v6)])


def _disjoint(items: Iterable[Tuple[str, Optional[float]]]) -> Tuple[List[Tuple[str, Optional[float]]],
                                                                      List[Tuple[str, Optional[float]]]]:
    """Сети с временем истечения без пересечений (интервальный набор nftables их не принимает): вложенная сеть
    отбрасывается в пользу широкой, срок — наибольший из перекрытых."""
    parsed = []
    for n, exp in items:
        try:
            parsed.append((ipaddress.ip_network(n, strict=False), exp))
        except ValueError:
            continue
    parsed.sort(key=lambda x: (x[0].version, x[0].prefixlen))
    kept: List[List[Any]] = []
    for net, exp in parsed:
        hit = next((k for k in kept if k[0].version == net.version and net.subnet_of(k[0])), None)
        if hit is not None:
            if hit[1] is not None and (exp is None or exp > hit[1]):
                hit[1] = exp
            continue
        kept.append([net, exp])
    v4 = [(str(n), e) for n, e in kept if n.version == 4]
    v6 = [(str(n), e) for n, e in kept if n.version == 6]
    return v4, v6


def _elements(nets: Sequence[str]) -> str:
    return ", ".join(nets)


def _timed_elements(items: Sequence[Tuple[str, Optional[float]]], now: float) -> str:
    out = []
    for n, exp in items:
        if exp is None:
            out.append(n)
        else:
            left = int(exp - now)
            if left > 0:
                out.append(f"{n} timeout {left}s")
    return ", ".join(out)


def _ports_expr(ports: str) -> str:
    items = ports_list(ports)
    if not items:
        return ""
    return items[0] if len(items) == 1 else "{ " + ", ".join(items) + " }"


def _set_decl(name: str, family: int, elements: str, flags: str = "interval", extra: str = "") -> List[str]:
    typ = "ipv4_addr" if family == 4 else "ipv6_addr"
    lines = [f"  set {name} {{", f"    type {typ}", f"    flags {flags}"]
    if extra:
        lines.append(f"    {extra}")
    if elements:
        lines.append(f"    elements = {{ {elements} }}")
    lines.append("  }")
    return lines


class Context:
    """Всё, что нужно для сборки правил: настройки и данные панели на момент применения."""

    def __init__(self, cfg: FirewallSettings, *, trusted: Sequence[str] = (), bans: Sequence[Tuple[str, Optional[float]]] = (),
                 feeds: Sequence[str] = (), countries: Optional[Dict[str, Tuple[List[Any], List[Any]]]] = None,
                 ssh: Sequence[int] = (22,), panel_ports: Sequence[int] = (), listening_ports: Sequence[int] = (),
                 ips: Optional[Dict[str, Any]] = None, now: Optional[float] = None, env: Optional[Dict[str, Any]] = None,
                 engine: str = "nftables"):
        self.cfg = cfg
        self.trusted = list(trusted)
        self.bans = list(bans)
        self.feeds = list(feeds)
        self.countries = countries or {}
        self.ssh = list(ssh)
        self.panel_ports = list(panel_ports)
        self.listening_ports = set(listening_ports)
        self.ips = ips
        self.now = now or time.time()
        self.env = env or {}
        self.engine = engine
        self.warnings: List[str] = []

    @property
    def lockout_ports(self) -> List[int]:
        return sorted(set(self.ssh) | set(self.panel_ports))


def render_guard(ctx: Context) -> str:
    """Таблица защиты inet nm_guard."""
    c = ctx.cfg
    L: List[str] = [f"table inet {GUARD} {{"]
    for name in GUARD_COUNTERS:
        L.append(f"  counter c_{name} {{ }}")
    t4, t6 = _split_families(ctx.trusted)
    L += _set_decl("trusted4", 4, _elements(t4), "interval") + _set_decl("trusted6", 6, _elements(t6), "interval")
    b4, b6 = _disjoint(ctx.bans if c.bans_to_firewall else [])
    L += _set_decl("ban4", 4, _timed_elements(b4, ctx.now), "interval, timeout")
    L += _set_decl("ban6", 6, _timed_elements(b6, ctx.now), "interval, timeout")
    honey_min = max(1, c.honey_ban_minutes)
    L += _set_decl("honey4", 4, "", "dynamic, timeout", f"timeout {honey_min}m\n    size 131072")
    L += _set_decl("honey6", 6, "", "dynamic, timeout", f"timeout {honey_min}m\n    size 131072")
    f4, f6 = _split_families(ctx.feeds if c.feeds_to_firewall else [])
    L += _set_decl("feeds4", 4, _elements(f4)) + _set_decl("feeds6", 6, _elements(f6))
    g4: List[Any] = []
    g6: List[Any] = []
    for cc in c.block_countries:
        n4, n6 = ctx.countries.get(cc, ([], []))
        g4 += [ipaddress.ip_network(str(x), strict=False) for x in n4]
        g6 += [ipaddress.ip_network(str(x), strict=False) for x in n6]
        if cc not in ctx.countries:
            ctx.warnings.append(f"Страна {cc}: нет сетей в базе GeoIP — запрет не действует")
    gs4 = [str(x) for x in ipaddress.collapse_addresses(g4)]
    gs6 = [str(x) for x in ipaddress.collapse_addresses(g6)]
    L += _set_decl("geo4", 4, _elements(gs4)) + _set_decl("geo6", 6, _elements(gs6))
    if c.syn_rate:
        L += _set_decl("syn4", 4, "", "dynamic, timeout", "timeout 1m\n    size 131072")
        L += _set_decl("syn6", 6, "", "dynamic, timeout", "timeout 1m\n    size 131072")
    if c.conn_limit:
        L += _set_decl("conn4", 4, "", "dynamic", "size 131072")
        L += _set_decl("conn6", 6, "", "dynamic", "size 131072")
    honey = [p for p in ports_list(c.honeyports) if not _port_in(p, ctx.listening_ports | set(ctx.lockout_ports))]
    removed = len(ports_list(c.honeyports)) - len(honey)
    if removed:
        ctx.warnings.append(f"Портов-ловушек пропущено: {removed} — их слушает сервер или это SSH/панель")
    log = c.log_dropped
    rate = f"limit rate {c.log_rate}/second burst {c.log_rate * 3} packets "  # всплеск: скан сотни портов за раз

    def drop(match: str, counter: str, tag: Optional[str] = None) -> None:
        if log:
            L.append(f"    {match} {rate}log prefix \"{LOG_PREFIX}{tag or counter} \" level info")
        L.append(f"    {match} counter name \"c_{counter}\" drop")

    L += ["  chain input {", "    type filter hook input priority filter - 5; policy accept;", "    iif \"lo\" accept"]
    if c.trusted_bypass:
        L += ["    ip saddr @trusted4 accept", "    ip6 saddr @trusted6 accept"]
    drop("ip saddr @ban4", "ban")
    drop("ip6 saddr @ban6", "ban")
    drop("ip saddr @honey4", "honey", "honeyhit")
    drop("ip6 saddr @honey6", "honey", "honeyhit")
    if f4 or f6:
        drop("ip saddr @feeds4", "feeds")
        drop("ip6 saddr @feeds6", "feeds")
    if gs4 or gs6:
        drop("ip saddr @geo4", "geo")
        drop("ip6 saddr @geo6", "geo")
    if c.drop_invalid:
        L.append("    ct state invalid counter name \"c_invalid\" drop")
        for expr in ("tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0",
                     "tcp flags & (fin|syn) == fin|syn",
                     "tcp flags & (syn|rst) == syn|rst",
                     "tcp flags & (fin|psh|urg) == fin|psh|urg"):
            L.append(f"    {expr} counter name \"c_flags\" drop")
    if c.rpfilter:
        L.append("    fib saddr . iif oif missing counter name \"c_rpf\" drop")
    if honey:
        hp = "{ " + ", ".join(honey) + " }"
        L.append(f"    meta nfproto ipv4 tcp dport {hp} ct state new add @honey4 {{ ip saddr }} "
                 f"{rate}log prefix \"{LOG_PREFIX}honey \" level info")
        L.append(f"    meta nfproto ipv4 tcp dport {hp} ct state new add @honey4 {{ ip saddr }} "
                 f"counter name \"c_honey\" drop")
        L.append(f"    meta nfproto ipv6 tcp dport {hp} ct state new add @honey6 {{ ip6 saddr }} "
                 f"counter name \"c_honey\" drop")
    if c.syn_rate:
        burst = max(c.syn_rate * 2, 10)
        L.append(f"    tcp flags & (syn|ack) == syn ct state new update @syn4 {{ ip saddr limit rate over "
                 f"{c.syn_rate}/second burst {burst} packets }} counter name \"c_syn\" drop")
        L.append(f"    tcp flags & (syn|ack) == syn ct state new update @syn6 {{ ip6 saddr limit rate over "
                 f"{c.syn_rate}/second burst {burst} packets }} counter name \"c_syn\" drop")
    if c.conn_limit:
        lp = "{ " + ", ".join(str(p) for p in ctx.lockout_ports) + " }"
        L.append(f"    meta l4proto tcp tcp dport != {lp} ct state new add @conn4 {{ ip saddr ct count over "
                 f"{c.conn_limit} }} counter name \"c_conn\" reject with tcp reset")
        L.append(f"    meta l4proto tcp tcp dport != {lp} ct state new add @conn6 {{ ip6 saddr ct count over "
                 f"{c.conn_limit} }} counter name \"c_conn\" reject with tcp reset")
    if ctx.ips:
        q = ctx.ips
        qn = str(q["queue"]) if q.get("queues", 1) <= 1 else f"{q['queue']}-{q['queue'] + q['queues'] - 1}"
        flags = ",".join(x for x in (("fanout" if q.get("queues", 1) > 1 else ""),
                                     ("bypass" if q.get("fail_open", True) else "")) if x)
        flags = f" {flags}" if flags else ""
        ports = q.get("ports") or ""
        lp = "{ " + ", ".join(str(p) for p in ctx.lockout_ports) + " }"
        if ports:
            L.append(f"    meta l4proto {{ tcp, udp }} th dport {_ports_expr(ports)} counter name \"c_ips\" "
                     f"queue num {qn}{flags}")
        else:
            # SSH и панель — мимо Suricata: зависание IPS не должно отрезать администратора
            L.append(f"    meta l4proto {{ tcp, udp }} th dport != {lp} counter name \"c_ips\" queue num {qn}{flags}")
    L.append("  }")
    if c.docker_protect and ctx.env.get("docker"):
        # к опубликованным портам контейнеров трафик идёт через forward (после DNAT), а не input
        L += ["  chain forward {", "    type filter hook forward priority filter - 5; policy accept;"]
        if c.trusted_bypass:
            L += ["    ip saddr @trusted4 accept", "    ip6 saddr @trusted6 accept"]
        dn = f"ct status dnat {DOCKER_IIF}"
        drop(f"{dn} ip saddr @ban4", "ban")
        drop(f"{dn} ip6 saddr @ban6", "ban")
        drop(f"{dn} ip saddr @honey4", "honey", "honeyhit")
        drop(f"{dn} ip6 saddr @honey6", "honey", "honeyhit")
        if f4 or f6:
            drop(f"{dn} ip saddr @feeds4", "feeds")
            drop(f"{dn} ip6 saddr @feeds6", "feeds")
        if gs4 or gs6:
            drop(f"{dn} ip saddr @geo4", "geo")
            drop(f"{dn} ip6 saddr @geo6", "geo")
        L.append("  }")
    L.append("}")
    return "\n".join(L) + "\n"


def _port_in(item: str, ports: Iterable[int]) -> bool:
    a, _, b = item.partition("-")
    lo, hi = int(a), int(b or a)
    return any(lo <= p <= hi for p in ports)


def _rule_matches(r: FirewallRule, ctx: Context, sets: Dict[str, Tuple[List[str], List[str]]]) -> List[str]:
    """Части выражения «откуда/куда» для правила — по семействам (одно правило может стать двумя)."""
    out_dir = r.direction == "out"
    key = "daddr" if out_dir else "saddr"
    v4, v6 = _split_families(r.sources)
    set_refs: List[Tuple[str, str]] = []
    if r.countries:
        name = "cc_" + "_".join(r.countries[:6]).lower() + ("_" + r.id if len(r.countries) > 6 else "")
        n4, n6 = [], []
        for cc in r.countries:
            a, b = ctx.countries.get(cc, ([], []))
            n4 += [ipaddress.ip_network(str(x), strict=False) for x in a]
            n6 += [ipaddress.ip_network(str(x), strict=False) for x in b]
        sets[name] = ([str(x) for x in ipaddress.collapse_addresses(n4)],
                      [str(x) for x in ipaddress.collapse_addresses(n6)])
        set_refs.append((name + "4", name + "6"))
    if r.source_set:
        set_refs.append((f"{r.source_set}4", f"{r.source_set}6"))
    if not (v4 or v6 or set_refs):
        return [""]
    parts = []
    if v4:
        parts.append(f"ip {key} {{ {', '.join(v4)} }}")
    if v6:
        parts.append(f"ip6 {key} {{ {', '.join(v6)} }}")
    for s4, s6 in set_refs:
        parts += [f"ip {key} @{s4}", f"ip6 {key} @{s6}"]
    return parts


def _proto_parts(r: FirewallRule) -> str:
    p = _ports_expr(r.ports) if r.proto in ("tcp", "udp", "tcp+udp") else ""
    if r.proto == "tcp":
        return "meta l4proto tcp" + (f" tcp dport {p}" if p else "")
    if r.proto == "udp":
        return "meta l4proto udp" + (f" udp dport {p}" if p else "")
    if r.proto == "tcp+udp":
        return "meta l4proto { tcp, udp }" + (f" th dport {p}" if p else "")
    if r.proto == "icmp":
        return "meta l4proto { icmp, ipv6-icmp }"
    return ""


def _docker_proto(r: FirewallRule) -> str:
    """Порт контейнера — по исходному адресу назначения (до DNAT): номер порта на сервере, как в правиле."""
    p = _ports_expr(r.ports) if r.proto in ("tcp", "udp", "tcp+udp") else ""
    l4 = {"tcp": "meta l4proto tcp", "udp": "meta l4proto udp", "tcp+udp": "meta l4proto { tcp, udp }"}.get(r.proto, "")
    return " ".join(x for x in (l4, f"ct original proto-dst {p}" if p else "") if x)


def render_main(ctx: Context) -> str:
    """Таблица политики и правил inet nginx_manager (движок nftables)."""
    c = ctx.cfg
    sets: Dict[str, Tuple[List[str], List[str]]] = {}
    rules_in: List[str] = []
    rules_out: List[str] = []
    docker_rules: List[str] = []
    docker_chain = c.docker_ports == "rules" and bool(ctx.env.get("docker"))
    counters: List[str] = [k for k in MAIN_COUNTERS if k != "docker" or docker_chain]
    dyn_sets: List[str] = []
    for r in c.rules:
        if not r.active_at(ctx.now):
            continue
        counters.append(f"r_{r.id}")
        target = rules_out if r.direction == "out" else rules_in
        iface = (f"oifname \"{r.iface}\" " if r.direction == "out" else f"iifname \"{r.iface}\" ") if r.iface else ""
        proto = _proto_parts(r)
        dests = ""
        if r.dests and r.direction == "in":
            d4, d6 = _split_families(r.dests)
            if d4 and not d6:
                dests = f"ip daddr {{ {', '.join(d4)} }} "
            elif d6 and not d4:
                dests = f"ip6 daddr {{ {', '.join(d6)} }} "
            else:
                ctx.warnings.append(f"Правило «{r.name or r.id}»: адреса сервера IPv4 и IPv6 вместе — "
                                    "используются только IPv4")
                dests = f"ip daddr {{ {', '.join(d4)} }} "
        verdict = {"allow": "accept", "limit": "accept", "deny": "drop",
                   "reject": "reject with tcp reset" if r.proto == "tcp" else "reject"}[r.action]
        if r.direction == "in" and c.docker_ports == "rules" and r.proto not in ("icmp",):
            dproto = _docker_proto(r)
            for m in _rule_matches(r, ctx, sets):
                base = " ".join(x for x in (f"ct status dnat ct state new {DOCKER_IIF}", iface.strip(), m, dproto) if x)
                docker_rules.append(f"    {base} counter name \"c_r_{r.id}\" "
                                    f"{'accept' if r.action in ('allow', 'limit') else 'drop'}")
        for m in _rule_matches(r, ctx, sets):
            fam6 = m.startswith("ip6 ")
            base = " ".join(x for x in (iface.strip(), m, dests.strip(), proto) if x)
            if r.log:
                target.append(f"    {base} limit rate 10/second log prefix \"{LOG_PREFIX}r_{r.id} \" level info")
            if r.action == "limit":
                per = {"second": "second", "minute": "minute", "hour": "hour"}[r.per]
                sname = f"lim_{r.id}_{6 if fam6 else 4}"
                if sname not in dyn_sets:
                    dyn_sets.append(sname)
                addr = "ip6 saddr" if fam6 else "ip saddr"
                if not m:  # без адресов — два правила (IPv4 и IPv6)
                    for fam, a, sn in (("ipv4", "ip saddr", f"lim_{r.id}_4"), ("ipv6", "ip6 saddr", f"lim_{r.id}_6")):
                        if sn not in dyn_sets:
                            dyn_sets.append(sn)
                        target.append(f"    meta nfproto {fam} {base} ct state new update @{sn} {{ {a} limit rate "
                                      f"over {r.rate}/{per} }} counter name \"c_r_{r.id}\" drop")
                else:
                    target.append(f"    {base} ct state new update @{sname} {{ {addr} limit rate over "
                                  f"{r.rate}/{per} }} counter name \"c_r_{r.id}\" drop")
                target.append(f"    {base} accept")
            else:
                target.append(f"    {base} counter name \"c_r_{r.id}\" {verdict}")
    L = [f"table inet {MAIN} {{"]
    for name in counters:
        L.append(f"  counter c_{name} {{ }}")
    needed = {s for line in rules_in + rules_out + docker_rules for s in re.findall(r"@(\w+)", line)}
    if {"trusted4", "trusted6"} & needed:
        t4, t6 = _split_families(ctx.trusted)
        L += _set_decl("trusted4", 4, _elements(t4)) + _set_decl("trusted6", 6, _elements(t6))
    if {"bans4", "bans6"} & needed:
        b4, b6 = _disjoint(ctx.bans)
        L += _set_decl("bans4", 4, _timed_elements(b4, ctx.now), "interval, timeout")
        L += _set_decl("bans6", 6, _timed_elements(b6, ctx.now), "interval, timeout")
    if {"feeds4", "feeds6"} & needed:
        f4, f6 = _split_families(ctx.feeds)
        L += _set_decl("feeds4", 4, _elements(f4)) + _set_decl("feeds6", 6, _elements(f6))
    for name, (n4, n6) in sets.items():
        L += _set_decl(name + "4", 4, _elements(n4)) + _set_decl(name + "6", 6, _elements(n6))
    for sname in dyn_sets:
        L += _set_decl(sname, 6 if sname.endswith("_6") else 4, "", "dynamic, timeout", "timeout 1h\n    size 65536")
    pol_in = "accept" if c.default_in == "accept" else "drop"
    L += ["  chain input {", f"    type filter hook input priority filter; policy {pol_in};", "    iif \"lo\" accept",
          "    ct state established,related accept", "    ct state invalid drop"]
    if c.anti_lockout and ctx.lockout_ports:
        lp = "{ " + ", ".join(str(p) for p in ctx.lockout_ports) + " }"
        L.append(f"    tcp dport {lp} counter name \"c_antilock\" accept")
    # без этого перестают работать IPv6 (обнаружение соседей), получение адреса по DHCP и диагностика сети
    L += ["    icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert, nd-router-solicit, "
          "mld-listener-query, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } "
          "counter name \"c_essential\" accept",
          "    icmp type { destination-unreachable, time-exceeded, parameter-problem } counter name \"c_essential\" "
          "accept",
          "    udp sport 67 udp dport 68 counter name \"c_essential\" accept",
          "    udp sport 547 udp dport 546 counter name \"c_essential\" accept"]
    if c.allow_ping == "allow":
        L += ["    icmp type echo-request accept", "    icmpv6 type echo-request accept"]
    elif c.allow_ping == "limit":
        L += ["    icmp type echo-request limit rate 5/second burst 10 packets accept",
              "    icmpv6 type echo-request limit rate 5/second burst 10 packets accept"]
    if not c.ipv6:
        rules_in = [r for r in rules_in if " ip6 " not in r]
    L += rules_in
    if c.log_dropped and c.default_in != "accept":
        L.append(f"    limit rate {c.log_rate}/second burst {c.log_rate * 3} packets log prefix \"{LOG_PREFIX}policy \" level info")
    if c.default_in == "reject":
        L += ["    counter name \"c_policy\" reject with icmpx type admin-prohibited"]
    elif c.default_in == "drop":
        L += ["    counter name \"c_policy\" drop"]
    L.append("  }")
    if rules_out or c.default_out == "drop":
        pol_out = "drop" if c.default_out == "drop" else "accept"
        L += ["  chain output {", f"    type filter hook output priority filter; policy {pol_out};",
              "    oif \"lo\" accept", "    ct state established,related accept"]
        if c.default_out == "drop":
            L += ["    meta l4proto { icmp, ipv6-icmp } accept", "    udp dport { 53, 67, 123, 547 } accept",
                  "    tcp dport 53 accept"]
        L += rules_out + ["  }"]
    if docker_chain:
        L += ["  chain docker {", "    type filter hook forward priority filter - 1; policy accept;"]
        L += docker_rules
        if c.log_dropped:
            L.append(f"    ct status dnat ct state new {DOCKER_IIF} limit rate {c.log_rate}/second burst "
                     f"{c.log_rate * 3} packets log prefix \"{LOG_PREFIX}docker \" level info")
        L += [f"    ct status dnat ct state new {DOCKER_IIF} counter name \"c_docker\" drop", "  }"]
    elif c.docker_ports == "rules" and not ctx.env.get("docker"):
        ctx.warnings.append("«Опубликованные порты Docker — только по правилам»: Docker на сервере не найден")
    if c.default_fwd == "drop":
        if ctx.env.get("docker"):
            ctx.warnings.append("На сервере Docker: транзит запрещён — контейнеры могут потерять сеть")
        L += ["  chain forward {", "    type filter hook forward priority filter; policy drop;",
              "    ct state established,related accept", "  }"]
    L.append("}")
    return "\n".join(L) + "\n"


def script(guard: str, main: Optional[str], drop_main: bool) -> str:
    """Один атомарный файл для nft -f: пересоздать таблицы целиком."""
    parts = [f"table inet {GUARD} {{ }}", f"delete table inet {GUARD}", guard]
    if main is not None:
        parts += [f"table inet {MAIN} {{ }}", f"delete table inet {MAIN}", main]
    elif drop_main:
        parts += [f"table inet {MAIN} {{ }}", f"delete table inet {MAIN}"]
    return "\n".join(parts)


def nft_check(text: str) -> Tuple[bool, str]:
    path = state_dir() / "check.nft"
    atomic_write(path, text, 0o600)
    code, out = run(["nft", "-c", "-f", str(path)], timeout=60)
    return code == 0, explain_nft(out)


def nft_apply(text: str) -> Tuple[bool, str]:
    path = state_dir() / "apply.nft"
    atomic_write(path, text, 0o600)
    code, out = run(["nft", "-f", str(path)], timeout=120)
    return code == 0, explain_nft(out)


def explain_nft(out: str) -> str:
    hints = []
    if "Operation not permitted" in out:
        hints.append("Нет прав на изменение брандмауэра: панель должна работать от root (или с CAP_NET_ADMIN)")
    if "No such file or directory" in out and "Could not process rule" in out:
        hints.append("Ядро без нужного модуля nftables (например, nft_fib, nft_connlimit или nfnetlink_queue)")
    if "conflicting intervals" in out or "interval overlaps" in out:
        hints.append("Пересекающиеся сети в наборе")
    return out.strip() + ("\n" + "\n".join(hints) if hints else "")


# =============================================================================
#  ufw и firewalld
# =============================================================================
def ufw_commands(rules: Sequence[FirewallRule], now: float) -> List[List[str]]:
    """Команды ufw для правил панели (каждое правило может стать несколькими: протоколы × адреса)."""
    out: List[List[str]] = []
    for r in rules:
        if not r.active_at(now) or r.direction not in ("in", "out"):
            continue
        action = {"allow": "allow", "deny": "deny", "reject": "reject", "limit": "limit"}[r.action]
        protos = {"tcp": ["tcp"], "udp": ["udp"], "tcp+udp": ["tcp", "udp"], "icmp": [None], "any": [None]}[r.proto]
        srcs = r.sources or ["any"]
        ports = ",".join(p.replace("-", ":") for p in ports_list(r.ports))
        for proto in protos:
            for src in srcs:
                cmd = ["ufw", action, r.direction]
                if r.iface:
                    cmd += ["on", r.iface]
                if proto:
                    cmd += ["proto", proto]
                if r.direction == "in":
                    cmd += ["from", src, "to", r.dests[0] if r.dests else "any"]
                else:
                    cmd += ["from", "any", "to", src]
                if ports and proto:
                    cmd += ["port", ports]
                cmd += ["comment", f"nm:{r.id} {r.name}"[:250]]
                out.append(cmd)
    return out


def ufw_numbered(text: str) -> List[Dict[str, Any]]:
    """Разбор «ufw status numbered»: номер, правило, пометка панели."""
    out = []
    for ln in text.splitlines():
        m = re.match(r"^\[\s*(\d+)\]\s+(.*?)\s*$", ln)
        if not m:
            continue
        body = m.group(2)
        cm = re.search(r"#\s*(.*)$", body)
        comment = cm.group(1) if cm else ""
        out.append({"num": int(m.group(1)), "rule": re.sub(r"\s+#.*$", "", body).strip(), "comment": comment,
                    "ours": comment.startswith("nm:"), "id": comment[3:].split()[0] if comment.startswith("nm:")
                    and len(comment) > 3 else ""})
    return out


def firewalld_rich(rules: Sequence[FirewallRule], now: float) -> List[str]:
    out = []
    for r in rules:
        if not r.active_at(now) or r.direction != "in":
            continue
        protos = {"tcp": ["tcp"], "udp": ["udp"], "tcp+udp": ["tcp", "udp"], "icmp": ["icmp"], "any": [None]}[r.proto]
        srcs = r.sources or [None]
        verdict = {"allow": "accept", "deny": "drop", "reject": "reject", "limit": 'accept limit value="%d/%s"' %
                   (r.rate, {"second": "s", "minute": "m", "hour": "h"}[r.per])}[r.action]
        ports = ports_list(r.ports)
        for proto in protos:
            for src in srcs:
                fam = ""
                srcp = ""
                if src:
                    fam = ' family="ipv6"' if ":" in src else ' family="ipv4"'
                    srcp = f' source address="{src}"'
                if proto == "icmp":
                    out.append(f'rule{fam}{srcp} protocol value="icmp" {verdict}')
                elif proto and ports:
                    for p in ports:
                        out.append(f'rule{fam}{srcp} port port="{p}" protocol="{proto}" {verdict}')
                elif proto:
                    out.append(f'rule{fam}{srcp} protocol value="{proto}" {verdict}')
                else:
                    out.append(f'rule{fam}{srcp} {verdict}')
    return out


# =============================================================================
#  Сервис
# =============================================================================
class FirewallService:
    def __init__(self, app) -> None:
        self.app = app
        self.db = app.db
        self.pending: Optional[Dict[str, Any]] = None  # ожидание подтверждения: {deadline, prev, user}
        self.last_apply: Dict[str, Any] = self.db.kv_get("firewall_last_apply", {}) or {}
        self.env_cache: Tuple[float, Dict[str, Any]] = (0.0, {})
        self.counters_prev: Dict[str, Tuple[int, int]] = {}
        self.scan: Dict[str, Dict[str, float]] = defaultdict(dict)
        self.drop_buf: Counter = Counter()
        self.drop_totals: Counter = Counter()  # с запуска панели, по метке — для /metrics
        self.sched_state: Optional[Dict[str, bool]] = None  # правила с расписанием: id → действует сейчас
        self.last_log_ts = 0.0
        self.kmsg = None
        self.task: Optional[asyncio.Task] = None
        self._lock: Optional[asyncio.Lock] = None  # создаётся в цикле событий (Python 3.9)
        self.ban_dirty = False

    @property
    def lock(self) -> asyncio.Lock:
        if self._lock is None:
            self._lock = asyncio.Lock()
        return self._lock

    # ---------------------------------------------------------------- настройки
    def settings(self) -> FirewallSettings:
        return FirewallSettings.model_validate(self.db.kv_get(KV, {}) or {})

    def save(self, cfg: FirewallSettings) -> None:
        self.db.kv_set(KV, cfg.model_dump())

    def env(self, fresh: bool = False) -> Dict[str, Any]:
        ts, data = self.env_cache
        if fresh or time.time() - ts > 30:
            data = detect()
            self.env_cache = (time.time(), data)
        return data

    # ---------------------------------------------------------------- контекст
    def panel_ports(self) -> List[int]:
        out = []
        if settings.bind_host not in ("127.0.0.1", "::1", "localhost"):
            out.append(settings.bind_port)
        if self.app.panel().panel_domain:
            out += [80, 443]
        return out

    def context(self, cfg: Optional[FirewallSettings] = None, engine: Optional[str] = None) -> Context:
        cfg = cfg or self.settings()
        env = self.env()
        bans = [(b["net"], b["expires_at"]) for b in self.app.bans.active()]
        feeds: List[str] = []
        if cfg.feeds_to_firewall or any(r.source_set == "feeds" for r in cfg.rules):
            feeds = self.feed_nets()
        countries: Dict[str, Any] = {}
        want = set(cfg.block_countries) | {cc for r in cfg.rules if r.enabled for cc in r.countries}
        if want:
            from ..services import geoblock
            db = self.app.nginx.geo_db()
            if db:
                try:
                    countries = geoblock.networks(db, want)
                except Exception as e:  # noqa: BLE001
                    log.warning("сети стран для брандмауэра: %s", e)
        ssh = [int(p) for p in ports_list(cfg.ssh_ports)] if cfg.ssh_ports else ssh_ports()
        listen_ports = [x["port"] for x in listening() if not x["local_only"]]
        ips = self.app.ids.nft_queue() if getattr(self.app, "ids", None) else None
        return Context(cfg, trusted=self.app.trusted() + ["127.0.0.0/8", "::1"], bans=bans, feeds=feeds,
                       countries=countries, ssh=ssh, panel_ports=self.panel_ports(), listening_ports=listen_ports,
                       ips=ips, env=env, engine=engine or resolve_engine(cfg, env))

    def feed_nets(self) -> List[str]:
        prot = self.app.protection
        out: List[str] = []
        for f in prot.settings().threat_feeds:
            if not f.enabled or f.action != "block":
                continue
            path = prot.feed_dir() / f"{f.id}.txt"
            if path.exists():
                out += path.read_text().split()
        return out

    # ---------------------------------------------------------------- предпросмотр и применение
    def closed_listening(self, cfg: FirewallSettings, ctx: Context) -> List[Dict[str, Any]]:
        """Порты, которые сервер слушает для всех, но новые правила закроют (частая ошибка — забыть 80/443)."""
        if not cfg.enabled or ctx.engine != "nftables" or cfg.default_in == "accept":
            return []
        out = []
        seen = set()
        for item in listening():
            key = (item["port"], item["proto"])
            if item["local_only"] or key in seen:
                continue
            seen.add(key)
            v = self.simulate("203.0.113.1", item["port"], item["proto"], cfg=cfg, ctx=ctx)
            if v["verdict"] in ("drop", "reject") and v.get("rule") == "policy":
                out.append({"port": item["port"], "proto": item["proto"], "process": item.get("process", ""),
                            "service": WELL_KNOWN.get(item["port"], "")})
        return sorted(out, key=lambda x: (x["port"], x["proto"]))

    def _warn_closed(self, cfg: FirewallSettings, ctx: Context) -> List[Dict[str, Any]]:
        closed = self.closed_listening(cfg, ctx)
        if closed:
            ctx.warnings.append("Закрыты порты, которые сервер слушает для всех: " + ", ".join(
                f"{c['port']}/{c['proto']}" + (f" ({c['service'] or c['process']})" if c['service'] or c['process']
                                               else "") for c in closed[:12]) + " — добавьте правила «разрешить» "
                "(кнопка «Разрешить слушающие порты»), если они нужны снаружи")
        return closed

    def suggest_rules(self, cfg: Optional[FirewallSettings] = None) -> List[FirewallRule]:
        """Правила «разрешить» для всего, что сервер слушает снаружи и что новые правила закрыли бы."""
        cfg = cfg or self.settings()
        probe = FirewallSettings.model_validate({**cfg.model_dump(), "enabled": True,
                                                 "default_in": "drop" if cfg.default_in == "accept" else cfg.default_in})
        ctx = self.context(probe, engine="nftables")
        groups: Dict[Tuple[str, str], List[int]] = defaultdict(list)
        for c in self.closed_listening(probe, ctx):
            groups[(c["service"] or c["process"] or "", c["proto"])].append(c["port"])
        out = []
        for (name, proto), ports in sorted(groups.items(), key=lambda x: min(x[1])):
            out.append(FirewallRule(name=name or f"Порт {ports[0]}", proto=proto,
                                    ports=", ".join(str(p) for p in sorted(set(ports))),
                                    comment="добавлено по списку слушающих портов"))
        return out

    def preview(self, cfg: Optional[FirewallSettings] = None) -> Dict[str, Any]:
        cfg = cfg or self.settings()
        ctx = self.context(cfg)
        guard = render_guard(ctx)
        closed = self._warn_closed(cfg, ctx)
        out: Dict[str, Any] = {"engine": ctx.engine, "guard": guard, "warnings": ctx.warnings,
                               "lockout_ports": ctx.lockout_ports, "closed": closed}
        if ctx.engine == "nftables":
            out["main"] = render_main(ctx)
        elif ctx.engine == "ufw":
            out["commands"] = [" ".join(shlex.quote(x) for x in c) for c in ufw_commands(cfg.rules, ctx.now)]
        else:
            out["rich_rules"] = firewalld_rich(cfg.rules, ctx.now)
        return out

    def _apply_sync(self, cfg: FirewallSettings) -> Dict[str, Any]:
        if not which("nft"):
            raise ValueError("Не найдена программа nft (пакет nftables) — установите его")
        ctx = self.context(cfg)
        if not cfg.enabled:
            text = f"table inet {GUARD} {{ }}\ndelete table inet {GUARD}\n"
            if ctx.engine == "nftables":
                text += f"table inet {MAIN} {{ }}\ndelete table inet {MAIN}\n"
            ok, out = nft_apply(text)
            if not ok:
                raise ValueError(f"Не удалось снять правила панели: {out}")
            if ctx.engine == "ufw":
                self._ufw_reconcile([], cfg)
            elif ctx.engine == "firewalld":
                self._firewalld_reconcile([])
            self._boot_unit(False)
            return {"engine": ctx.engine, "warnings": [], "output": "Правила панели сняты"}
        guard = render_guard(ctx)
        main = render_main(ctx) if ctx.engine == "nftables" else None
        self._warn_closed(cfg, ctx)
        text = script(guard, main, drop_main=ctx.engine != "nftables")
        ok, out = nft_check(text)
        if not ok:
            raise ValueError("nftables не принял правила:\n" + out)
        ok, out = nft_apply(text)
        if not ok:
            raise ValueError("Не удалось применить правила:\n" + out)
        outputs = []
        if ctx.engine != "nftables" and cfg.docker_ports == "rules":
            ctx.warnings.append(f"«Порты Docker — только по правилам» работает только с движком nftables, сейчас "
                                f"{ctx.engine}: опубликованные порты контейнеров остаются открытыми")
        if ctx.engine == "ufw":
            outputs.append(self._ufw_reconcile(cfg.rules, cfg))
        elif ctx.engine == "firewalld":
            outputs.append(self._firewalld_reconcile(firewalld_rich(cfg.rules, ctx.now)))
        atomic_write(state_dir() / "active.nft", script(render_guard(self._boot_ctx(ctx)), main,
                                                        drop_main=False), 0o600)
        self._boot_unit(True)
        return {"engine": ctx.engine, "warnings": ctx.warnings, "output": "\n".join(x for x in outputs if x)}

    @staticmethod
    def _boot_ctx(ctx: Context) -> Context:
        """Правила для загрузки при старте сервера: без очереди IPS (Suricata может не успеть запуститься)."""
        b = Context(ctx.cfg, trusted=ctx.trusted, bans=ctx.bans, feeds=ctx.feeds, countries=ctx.countries, ssh=ctx.ssh,
                    panel_ports=ctx.panel_ports, listening_ports=ctx.listening_ports, ips=None, now=ctx.now,
                    env=ctx.env, engine=ctx.engine)
        return b

    def _boot_unit(self, on: bool) -> None:
        if not has_systemd() or not os.path.isdir(os.path.dirname(UNIT)):
            return
        if on:
            unit = ("[Unit]\nDescription=Nginx Manager: правила брандмауэра\nDefaultDependencies=no\n"
                    "Before=network-pre.target\nWants=network-pre.target\nAfter=local-fs.target\n\n"
                    "[Service]\nType=oneshot\nRemainAfterExit=yes\n"
                    f"ExecStart=/bin/sh -c '[ -s {state_dir()}/active.nft ] && {which('nft') or '/usr/sbin/nft'} "
                    f"-f {state_dir()}/active.nft || true'\n\n[Install]\nWantedBy=sysinit.target\n")
            try:
                if not os.path.exists(UNIT) or Path(UNIT).read_text() != unit:
                    atomic_write(Path(UNIT), unit, 0o644)
                    run(["systemctl", "daemon-reload"], timeout=60)
                run(["systemctl", "enable", "nginx-manager-firewall.service"], timeout=60)
            except OSError as e:
                log.warning("служба загрузки правил брандмауэра: %s", e)
        elif os.path.exists(UNIT):
            run(["systemctl", "disable", "nginx-manager-firewall.service"], timeout=60)

    def _ufw_reconcile(self, rules: Sequence[FirewallRule], cfg: FirewallSettings) -> str:
        code, text = run(["ufw", "status", "numbered"], timeout=30)
        if code != 0:
            raise ValueError(f"ufw: {text.strip()}")
        ours = [r for r in ufw_numbered(text) if r["ours"]]
        log_out = []
        for r in sorted(ours, key=lambda x: -x["num"]):
            c, o = run(["ufw", "--force", "delete", str(r["num"])], timeout=30)
            if c != 0:
                log_out.append(o.strip())
        cmds = ufw_commands(rules, time.time())
        code, text = run(["ufw", "status", "numbered"], timeout=30)
        have = len(ufw_numbered(text))
        for cmd in reversed(cmds):  # в начало списка в обратном порядке — порядок правил панели сохраняется
            if have:
                cmd = cmd[:1] + ["insert", "1"] + cmd[1:]
            c, o = run(cmd, timeout=30)
            if c != 0:
                raise ValueError(f"ufw не принял правило «{' '.join(cmd[1:])}»: {o.strip()}")
            have += 1
        if cfg.enabled and self.env()["ufw"]["active"]:
            policy = {"drop": "deny", "reject": "reject", "accept": "allow"}[cfg.default_in]
            run(["ufw", "default", policy, "incoming"], timeout=30)
            run(["ufw", "default", "allow" if cfg.default_out == "accept" else "deny", "outgoing"], timeout=30)
        return "\n".join(log_out)

    def _firewalld_reconcile(self, rich: Sequence[str]) -> str:
        prev = self.db.kv_get("firewall_firewalld_rich", []) or []
        out = []
        for r in prev:
            if r not in rich:
                c, o = run(["firewall-cmd", "--permanent", f"--remove-rich-rule={r}"], timeout=30)
                out.append(o.strip())
        for r in rich:
            if r not in prev:
                c, o = run(["firewall-cmd", "--permanent", f"--add-rich-rule={r}"], timeout=30)
                if c != 0:
                    raise ValueError(f"firewalld не принял правило «{r}»: {o.strip()}")
        c, o = run(["firewall-cmd", "--reload"], timeout=60)
        if c != 0:
            raise ValueError(f"firewall-cmd --reload: {o.strip()}")
        self.db.kv_set("firewall_firewalld_rich", list(rich))
        return "\n".join(x for x in out if x)

    async def apply(self, cfg: FirewallSettings, username: str = "system", confirm: bool = True) -> Dict[str, Any]:
        """Применить настройки. confirm=True — ждать подтверждения из браузера, иначе откат."""
        async with self.lock:
            prev = self.db.kv_get(KV_APPLIED)
            res = await asyncio.to_thread(self._apply_sync, cfg)
            self.save(cfg)
            self.db.kv_set(KV_APPLIED, cfg.model_dump())
            now = time.time()
            self.last_apply = {"ts": now, "user": username, "engine": res["engine"], "ok": True,
                               "warnings": res["warnings"]}
            self.db.kv_set("firewall_last_apply", self.last_apply)
            if confirm and cfg.enabled and cfg.confirm_seconds:
                self.pending = {"deadline": now + cfg.confirm_seconds, "prev": prev, "user": username, "ts": now}
                self.db.kv_set("firewall_pending", self.pending)
                res["confirm_by"] = self.pending["deadline"]
            else:
                self.pending = None
                self.db.kv_set("firewall_pending", None)
                self.record_version(cfg.model_dump(), username)
            self.db.event("info", "firewall", f"Правила брандмауэра применены ({res['engine']})"
                          + (" — ждут подтверждения" if self.pending else ""), {"user": username,
                                                                                 "warnings": res["warnings"]})
            return res

    # ---------------------------------------------------------------- открыть порт по ссылке («стук»)
    KNOCK_TTL = 900  # ссылка действует 15 минут и только один раз

    def knock_create(self, ports: str, proto: str, hours: float, who: str) -> str:
        """Одноразовая ссылка: кто её откроет, тому порт откроется на hours часов с его адреса."""
        import hashlib
        import secrets
        ports = ", ".join(ports_list(ports))
        if not ports:
            raise ValueError("Укажите порт")
        if proto not in ("tcp", "udp", "tcp+udp"):
            raise ValueError("Протокол — tcp, udp или tcp+udp")
        if not 0 < hours <= 24 * 7:
            raise ValueError("Срок — от нескольких минут до недели")
        token = secrets.token_urlsafe(24)
        now = time.time()
        knocks = {k: v for k, v in (self.db.kv_get("fw_knocks", {}) or {}).items() if v.get("expires", 0) > now}
        knocks[hashlib.sha256(token.encode()).hexdigest()] = {"ports": ports, "proto": proto, "hours": hours,
                                                              "who": who[:120], "created": now,
                                                              "expires": now + self.KNOCK_TTL}
        self.db.kv_set("fw_knocks", knocks)
        return token

    def knock_info(self, token: str) -> Optional[Dict[str, Any]]:
        import hashlib
        k = (self.db.kv_get("fw_knocks", {}) or {}).get(hashlib.sha256(token.encode()).hexdigest())
        return k if k and k.get("expires", 0) > time.time() else None

    async def knock_use(self, token: str, ip: str) -> Dict[str, Any]:
        """Открыть порт адресу, открывшему ссылку: разрешающее правило с этим адресом и сроком — первым в списке;
        применяется без подтверждения (правило только разрешает — доступ им не потерять)."""
        import hashlib
        h = hashlib.sha256(token.encode()).hexdigest()
        knocks = self.db.kv_get("fw_knocks", {}) or {}
        k = knocks.pop(h, None)
        self.db.kv_set("fw_knocks", knocks)
        if not k or k.get("expires", 0) <= time.time():
            raise ValueError("Ссылка устарела или уже использована — запросите новую")
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError("Не удалось определить ваш адрес") from None
        cfg = self.settings()
        if not cfg.enabled:
            raise ValueError("Брандмауэр панели выключен — порты закрывает системный брандмауэр, панель их не открывает")
        rule = FirewallRule(name=f"По ссылке: {k['who']}"[:80], ports=k["ports"], proto=k["proto"],
                            sources=[str(addr)], expires=time.time() + k["hours"] * 3600,
                            comment=f"открыто по одноразовой ссылке ({k['who']})")
        cfg.rules.insert(0, rule)
        cfg = FirewallSettings.model_validate(cfg.model_dump())
        if self.pending:
            raise ValueError("Сейчас другие правила ждут подтверждения — повторите через пару минут")
        await self.apply(cfg, f"ссылка из Telegram ({k['who']})", confirm=False)
        self.db.event("info", "firewall", f"Порт {k['ports']}/{k['proto']} открыт для {addr} на "
                      f"{k['hours']:g} ч по одноразовой ссылке ({k['who']})", {"ip": str(addr)})
        return {"ip": str(addr), "ports": k["ports"], "proto": k["proto"], "until": rule.expires}

    def confirm(self, username: str) -> bool:
        if not self.pending:
            return False
        who = self.pending.get("user") or username
        self.pending = None
        self.db.kv_set("firewall_pending", None)
        self.db.event("info", "firewall", f"Применение правил брандмауэра подтверждено ({username})")
        applied = self.db.kv_get(KV_APPLIED)
        if applied:
            self.record_version(applied, who, f"подтверждено: {username}" if username != who else "")
        return True

    # ---------------------------------------------------------------- версии применённых правил
    @staticmethod
    def _hash(cfg: Dict[str, Any]) -> str:
        import hashlib
        return hashlib.sha256(json.dumps(cfg, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]

    def record_version(self, cfg: Dict[str, Any], user: str, note: str = "") -> Optional[int]:
        """Запомнить применённые (и подтверждённые) правила — для истории, сравнения и возврата. Одинаковые подряд не
        повторяются; хранится 100 последних."""
        h = self._hash(cfg)
        last = self.db.one("SELECT id, hash FROM fw_versions ORDER BY id DESC LIMIT 1")
        if last and last["hash"] == h:
            return None
        vid = self.db.execute("INSERT INTO fw_versions(ts, user, note, hash, cfg) VALUES(?,?,?,?,?)",
                              (time.time(), user[:120], note[:200], h, json.dumps(cfg, ensure_ascii=False)))
        self.db.execute("DELETE FROM fw_versions WHERE id NOT IN (SELECT id FROM fw_versions ORDER BY id DESC "
                        "LIMIT 100)")
        return vid

    def versions(self) -> List[Dict[str, Any]]:
        applied = self.db.kv_get(KV_APPLIED)
        cur = self._hash(applied) if applied else ""
        out = []
        for r in self.db.query("SELECT id, ts, user, note, hash, cfg FROM fw_versions ORDER BY id DESC"):
            cfg = json.loads(r.pop("cfg"))
            out.append({**r, "rules": len(cfg.get("rules") or []), "enabled": cfg.get("enabled"),
                        "current": r["hash"] == cur})
        return out

    def version(self, vid: int) -> FirewallSettings:
        r = self.db.one("SELECT cfg FROM fw_versions WHERE id=?", (vid,))
        if not r:
            raise ValueError("Версия не найдена")
        return FirewallSettings.model_validate(json.loads(r["cfg"]))

    def version_diff(self, vid: int) -> Dict[str, Any]:
        """Чем версия отличается от сохранённых сейчас настроек: правила (по идентификатору) и поля."""
        old = self.version(vid).model_dump()
        new = self.settings().model_dump()
        ro = {r["id"]: r for r in old.get("rules") or []}
        rn = {r["id"]: r for r in new.get("rules") or []}
        from .models import FirewallSettings as FS

        def label(k: str) -> str:
            f = FS.model_fields.get(k)
            extra = (f.json_schema_extra if f else None) or {}
            return (extra.get("label") or k) if isinstance(extra, dict) else k
        return {
            "id": vid,
            "removed": [ro[k].get("name") or k for k in ro if k not in rn],  # есть в версии, нет сейчас
            "added": [rn[k].get("name") or k for k in rn if k not in ro],  # появились после версии
            "changed": [rn[k].get("name") or k for k in rn if k in ro and rn[k] != ro[k]],
            "order": [k for k in ro if k in rn] != [k for k in rn if k in ro],
            "fields": [label(k) for k in sorted(set(old) | set(new)) if k != "rules" and old.get(k) != new.get(k)],
        }

    async def rollback(self, reason: str = "нет подтверждения") -> Dict[str, Any]:
        pend = self.pending or self.db.kv_get("firewall_pending") or {}
        self.pending = None
        self.db.kv_set("firewall_pending", None)
        prev = pend.get("prev")
        cfg = FirewallSettings.model_validate(prev) if prev else FirewallSettings(enabled=False)
        async with self.lock:
            try:
                res = await asyncio.to_thread(self._apply_sync, cfg)
            except Exception as e:  # noqa: BLE001
                # прежние правила не встали — снять правила панели совсем, чтобы точно не потерять доступ
                await asyncio.to_thread(self._apply_sync, FirewallSettings(enabled=False))
                res = {"output": f"прежние правила не применились ({e}) — правила панели сняты"}
            self.save(cfg)
            self.db.kv_set(KV_APPLIED, cfg.model_dump() if prev else None)
        self.db.event("warning", "firewall", f"Правила брандмауэра возвращены к прежним: {reason}",
                      {"output": res.get("output", "")})
        return res

    async def tick_pending(self) -> None:
        pend = self.pending or self.db.kv_get("firewall_pending")
        if pend and time.time() > pend.get("deadline", 0):
            self.pending = pend
            await self.rollback()

    async def resync(self) -> None:
        """Обновить наборы (блокировки, доверенные, списки) без ожидания подтверждения."""
        cfg = self.settings()
        if not cfg.enabled or self.pending:
            return
        applied = self.db.kv_get(KV_APPLIED)
        if not applied:
            return
        async with self.lock:
            try:
                await asyncio.to_thread(self._apply_sync, FirewallSettings.model_validate(applied))
            except Exception as e:  # noqa: BLE001
                self.db.event("error", "firewall", "Не удалось обновить наборы адресов брандмауэра",
                              {"output": str(e)[-2000:]})

    def bans_changed(self) -> None:
        self.ban_dirty = True

    # ---------------------------------------------------------------- статистика
    def read_counters(self) -> Dict[str, Tuple[int, int]]:
        out: Dict[str, Tuple[int, int]] = {}
        for table in (GUARD, MAIN):
            code, text = run(["nft", "-j", "list", "counters", "table", "inet", table], timeout=20)
            if code != 0:
                continue
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for item in data.get("nftables", []):
                c = item.get("counter")
                if c:
                    name = c["name"][2:] if c["name"].startswith("c_") else c["name"]
                    key = ("g:" if table == GUARD else "m:") + name
                    out[key] = (int(c.get("packets", 0)), int(c.get("bytes", 0)))
        return out

    def sample_counters(self) -> int:
        cur = self.read_counters()
        ts = int(time.time() // 60 * 60)
        rows = []
        for k, (p, b) in cur.items():
            pp, pb = self.counters_prev.get(k, (p, b))
            dp, db_ = p - pp, b - pb
            if dp < 0 or db_ < 0:  # таблица пересоздана — счётчики с нуля
                dp, db_ = p, b
            if dp or db_:
                rows.append((ts, k, dp, db_))
        self.counters_prev = cur
        if rows:
            self.db.executemany("INSERT INTO fw_minute(ts, counter, packets, bytes) VALUES(?,?,?,?) "
                                "ON CONFLICT(ts, counter) DO UPDATE SET packets=packets+excluded.packets, "
                                "bytes=bytes+excluded.bytes", rows)
        return len(rows)

    def counters_now(self) -> List[Dict[str, Any]]:
        cur = self.read_counters()
        cfg = self.settings()
        names = {**{f"g:{k}": v for k, v in GUARD_COUNTERS.items()}, **{f"m:{k}": v for k, v in MAIN_COUNTERS.items()}}
        for r in cfg.rules:
            names[f"m:r_{r.id}"] = r.name or f"Правило {r.id}"
        return [{"key": k, "title": names.get(k, k), "packets": p, "bytes": b} for k, (p, b) in sorted(cur.items())]

    # ---------------------------------------------------------------- журнал отброшенных пакетов
    def ingest_log_lines(self, lines: Iterable[Tuple[float, str]]) -> int:
        """Строки ядра «nmfw:метка IN=… SRC=… DPT=…» → поминутная статистика и обнаружение сканирования."""
        n = 0
        geo = self.app.stats.geoip if getattr(self.app, "stats", None) else None
        for ts, line in lines:
            i = line.find(LOG_PREFIX)
            if i < 0:
                continue
            tag = line[i + len(LOG_PREFIX):].split(" ", 1)[0]
            f = dict(re.findall(r"\b(SRC|DST|PROTO|DPT|SPT|IN)=(\S*)", line))
            src = f.get("SRC", "")
            if not src:
                continue
            proto = f.get("PROTO", "")
            proto = PROTO_NAMES.get(proto, proto)
            try:
                dport = int(f.get("DPT", "0") or 0)
            except ValueError:
                dport = 0
            minute = int(ts // 60 * 60)
            cc = geo.country(src) if geo else ""
            self.drop_buf[(minute, tag, src, dport, proto, cc)] += 1
            self.drop_totals[tag] += 1
            n += 1
            if tag in ("policy", "honey") and dport:
                self.scan[src][str(dport)] = ts
        return n

    def flush_drops(self) -> None:
        buf, self.drop_buf = self.drop_buf, Counter()
        if buf:
            self.db.executemany(
                "INSERT INTO fw_drop_minute(ts, tag, src, dport, proto, country, n) VALUES(?,?,?,?,?,?,?) "
                "ON CONFLICT(ts, tag, src, dport, proto) DO UPDATE SET n=n+excluded.n",
                [(*k, v) for k, v in buf.items()])

    def detect_scans(self, now: Optional[float] = None) -> List[Dict[str, Any]]:
        cfg = self.settings()
        now = now or time.time()
        found = []
        for src in list(self.scan):
            ports = {p: t for p, t in self.scan[src].items() if now - t < 60}
            if not ports:
                del self.scan[src]
                continue
            self.scan[src] = ports
            if cfg.portscan_ports and len(ports) >= cfg.portscan_ports:
                found.append({"ip": src, "ports": sorted(int(p) for p in ports)})
                del self.scan[src]
        for f in found:
            try:
                self.app.bans.add(f["ip"], cfg.portscan_ban_minutes, f"Сканирование портов: {len(f['ports'])} "
                                  f"закрытых портов за минуту", source="auto", rule="portscan",
                                  details={"ports": f["ports"][:50]})
                self.db.event("warning", "firewall", f"Сканирование портов с {f['ip']}: {len(f['ports'])} портов "
                              f"— адрес заблокирован на {cfg.portscan_ban_minutes} мин", {"ip": f["ip"]})
            except ValueError:
                pass  # доверенный адрес
        return found

    def open_kmsg(self) -> bool:
        if self.kmsg is not None:
            return True
        try:
            fd = os.open(KMSG, os.O_RDONLY | os.O_NONBLOCK)
            os.lseek(fd, 0, os.SEEK_END)
            self.kmsg = fd
            return True
        except OSError:
            self.kmsg = -1
            return False

    def read_kmsg(self, limit: int = 20000) -> List[Tuple[float, str]]:
        if self.kmsg is None:
            self.open_kmsg()
        if not self.kmsg or self.kmsg < 0:
            return []
        try:
            boot = time.time() - float(Path("/proc/uptime").read_text().split()[0])
        except (OSError, ValueError, IndexError):
            boot = 0.0
        out = []
        for _ in range(limit):
            try:
                rec = os.read(self.kmsg, 8192)
            except BlockingIOError:
                break
            except OSError:  # EPIPE: записи перезаписаны, читаем дальше
                continue
            text = rec.decode("utf-8", "replace")
            head, _, msg = text.partition(";")
            if LOG_PREFIX not in msg:
                continue
            try:
                ts = boot + int(head.split(",")[2]) / 1e6
            except (IndexError, ValueError):
                ts = time.time()
            out.append((ts, msg.strip()))
        return out

    async def run(self) -> None:
        last_counters = 0.0
        last_clean = time.time() - 3000  # первая чистка — через 10 минут после запуска
        last_docker = time.time() - 240
        while True:
            try:
                now = time.time()
                if now - last_clean >= 3600:
                    last_clean = now
                    await asyncio.to_thread(self.cleanup_history)
                await self.tick_pending()
                lines = await asyncio.to_thread(self.read_kmsg)
                if lines:
                    self.ingest_log_lines(lines)
                self.detect_scans(now)
                if now - last_counters >= 60:
                    last_counters = now
                    if self.settings().enabled:
                        await asyncio.to_thread(self.sample_counters)
                    self.flush_drops()
                    self.cleanup_expired_rules()
                    self.check_schedule(now)
                    if self.settings().watch_outbound:
                        await asyncio.to_thread(self.sample_outbound)
                if now - last_docker >= 300:
                    last_docker = now
                    await asyncio.to_thread(self.check_docker_ports)
                if self.ban_dirty and not self.pending:
                    self.ban_dirty = False
                    if self.settings().enabled and self.settings().bans_to_firewall:
                        await self.resync()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("брандмауэр")
            await asyncio.sleep(5)

    def start(self) -> None:
        self.task = asyncio.get_running_loop().create_task(self.run(), name="firewall")

    def cleanup_expired_rules(self) -> None:
        cfg = self.settings()
        now = time.time()
        keep = [r for r in cfg.rules if not (r.expires and r.expires <= now)]
        if len(keep) != len(cfg.rules):
            gone = [r.name or r.id for r in cfg.rules if r.expires and r.expires <= now]
            cfg.rules = keep
            self.save(cfg)
            self.db.event("info", "firewall", f"Истекли временные правила: {', '.join(gone)}")
            if cfg.enabled:
                self.db.kv_set(KV_APPLIED, cfg.model_dump())
                self.ban_dirty = True

    def check_schedule(self, now: float) -> List[str]:
        """Правила с расписанием: если какое-то включилось или выключилось — пересобрать правила (без подтверждения:
        это те же правила, что уже подтверждены)."""
        applied = self.db.kv_get(KV_APPLIED)
        if not applied or not self.settings().enabled:
            self.sched_state = None
            return []
        try:
            cfg = FirewallSettings.model_validate(applied)
        except Exception:  # noqa: BLE001
            return []
        state = {r.id: r.active_at(now) for r in cfg.rules if r.scheduled}
        prev, self.sched_state = self.sched_state, state
        if prev is None or prev == state:
            return []
        changed = [r for r in cfg.rules if r.id in state and prev.get(r.id) != state[r.id]]
        if changed:
            self.ban_dirty = True
            self.db.event("info", "firewall", "По расписанию: " + "; ".join(
                f"«{r.name or r.id}» {'включено' if state[r.id] else 'выключено'}" for r in changed)[:400])
        return [r.id for r in changed]

    def sample_outbound(self) -> int:
        """Исходящие соединения сервера (ss): адрес, порт, программа — по часам."""
        conns = connections(5000)
        if not conns:
            return 0
        listen = {(x["proto"], x["port"]) for x in listening()}
        geo = self.app.stats.geoip if getattr(self.app, "stats", None) else None
        hour = int(time.time() // 3600 * 3600)
        agg: Counter = Counter()
        cc: Dict[str, str] = {}
        for c in conns:
            r = c["remote"]
            try:
                a = ipaddress.ip_address(r.split("%")[0])
            except ValueError:
                continue
            if a.is_loopback or (c["proto"], c["lport"]) in listen:
                continue  # входящие (к нашим портам) и локальные — не исходящие
            key = (hour, str(a), int(c["rport"] or 0), c["proto"], (c["process"] or "")[:60])
            agg[key] += 1
            if str(a) not in cc:
                cc[str(a)] = (geo.country(str(a)) if geo and a.is_global else "") or ""
        if agg:
            self.notify_new_outbound(agg, cc)
            self.db.executemany("INSERT INTO fw_out_hour(ts, dst, dport, proto, process, n, country) "
                                "VALUES(?,?,?,?,?,?,?) ON CONFLICT(ts, dst, dport, proto, process) DO UPDATE SET "
                                "n=n+excluded.n", [(*k, v, cc.get(k[1], "")) for k, v in agg.items()])
        return len(agg)

    def notify_new_outbound(self, agg: Counter, cc: Dict[str, str]) -> List[Tuple[str, str, int]]:
        """Веб-сервер или приложение из списка впервые подключается к адресу — событие (раз на адрес и программу).
        Первые сутки сбора — обучение: событий нет."""
        cfg = self.settings()
        if not cfg.watch_outbound or not cfg.notify_new_outbound:
            return []
        first = self.db.scalar("SELECT MIN(ts) FROM fw_out_hour")
        if not first or time.time() - first < 86400:
            return []
        watch = tuple(w.lower() for w in cfg.outbound_watch if w)
        found = []
        for (_h, dst, dport, proto, proc), _n in agg.items():
            name = (proc or "").lower()
            if not name or not name.startswith(watch):
                continue
            if self.db.scalar("SELECT 1 FROM fw_out_hour WHERE dst=? AND dport=? AND process=? LIMIT 1",
                              (dst, dport, proc)):
                continue
            found.append((proc, dst, dport))
            self.db.event("warning", "firewall",
                          f"Новый адресат: {proc} подключается к {dst}:{dport}/{proto}"
                          + (f" ({cc[dst]})" if cc.get(dst) else "") + " — раньше не подключался. Если это не "
                          "обновление или новая интеграция сайта, проверьте сервер", {"ip": dst, "process": proc,
                                                                                    "port": dport, "outbound": True})
        return found

    def check_docker_ports(self) -> List[Dict[str, Any]]:
        """Контейнер опубликовал порт, открытый всем мимо правил брандмауэра, — событие (раз на контейнер и порт)."""
        cfg = self.settings()
        if not cfg.notify_docker_ports or cfg.docker_ports == "rules" or not self.env().get("docker"):
            return []
        pubs = [x for x in self.docker_published() if not x["local_only"]]
        seen = set(self.db.kv_get("fw_docker_seen", []) or [])
        new = [x for x in pubs if f"{x['container']}:{x['port']}/{x['proto']}" not in seen]
        for x in new:
            self.db.event("warning", "firewall",
                          f"Docker: контейнер {x['container']} ({x['image']}) опубликовал порт {x['port']}/{x['proto']} "
                          "— он открыт всему интернету мимо правил брандмауэра. Опубликуйте его на 127.0.0.1 или "
                          "включите «Опубликованные порты Docker — только по правилам входящих»",
                          {"container": x["container"], "port": x["port"]})
        if new or len(seen) > 500:
            self.db.kv_set("fw_docker_seen", sorted({f"{x['container']}:{x['port']}/{x['proto']}" for x in pubs}
                                                    | (seen if len(seen) <= 500 else set())))
        return new

    def outbound(self, start: float, end: float, limit: int = 50) -> Dict[str, Any]:
        """Куда ходит сервер: по портам, по программам, по адресам; что разрешают правила исходящих."""
        a, b = int(start) // 3600 * 3600, int(end)
        cfg = self.settings()
        ports = self.db.query("SELECT dport, proto, SUM(n) n, COUNT(DISTINCT dst) dsts, GROUP_CONCAT(DISTINCT process) "
                              "processes FROM fw_out_hour WHERE ts>=? AND ts<? GROUP BY dport, proto ORDER BY n DESC "
                              "LIMIT ?", (a, b, limit))
        allowed = [r for r in cfg.rules if r.direction == "out" and r.enabled and r.action in ("allow", "limit")]
        for r in ports:
            r["name"] = WELL_KNOWN.get(r["dport"], "")
            r["processes"] = sorted({x for x in (r["processes"] or "").split(",") if x})[:8]
            r["allowed"] = any(x.proto in ("any", "tcp+udp", r["proto"]) and
                               (not x.ports or any(_port_in(pp, [r["dport"]]) for pp in ports_list(x.ports)))
                               and not (x.sources or x.countries or x.source_set) for x in allowed)
        return {
            "watch": cfg.watch_outbound, "default_out": cfg.default_out,
            "ports": ports,
            "processes": self.db.query("SELECT process key, SUM(n) n, COUNT(DISTINCT dst) dsts, COUNT(DISTINCT dport) "
                                       "ports FROM fw_out_hour WHERE ts>=? AND ts<? GROUP BY process ORDER BY n DESC "
                                       "LIMIT ?", (a, b, limit)),
            "destinations": self.db.query("SELECT dst key, dport, proto, MAX(country) country, GROUP_CONCAT(DISTINCT "
                                          "process) processes, SUM(n) n, MIN(ts) first, MAX(ts) last FROM fw_out_hour "
                                          "WHERE ts>=? AND ts<? GROUP BY dst, dport, proto ORDER BY n DESC LIMIT ?",
                                          (a, b, limit)),
            "countries": self.db.query("SELECT country key, SUM(n) n, COUNT(DISTINCT dst) dsts FROM fw_out_hour WHERE "
                                       "ts>=? AND ts<? AND country!='' GROUP BY country ORDER BY n DESC LIMIT ?",
                                       (a, b, limit)),
            "new": self.db.query("SELECT dst key, dport, proto, GROUP_CONCAT(DISTINCT process) processes, MIN(ts) first "
                                 "FROM fw_out_hour GROUP BY dst, dport, proto HAVING first>=? AND first<? AND "
                                 "first>(SELECT MIN(ts) FROM fw_out_hour)+86400 ORDER BY first DESC LIMIT ?",
                                 (a, b, limit)),
            "series": self.db.query("SELECT ts, SUM(n) n, COUNT(DISTINCT dst) dsts FROM fw_out_hour WHERE ts>=? AND "
                                    "ts<? GROUP BY ts ORDER BY ts", (a, b)),
        }

    def outbound_rules(self, ports: Sequence[Tuple[int, str]]) -> List[FirewallRule]:
        """Разрешающие правила исходящих для выбранных портов (по одному на порт и протокол)."""
        out = []
        for port, proto in ports:
            name = WELL_KNOWN.get(int(port), "")
            out.append(FirewallRule(name=f"Исходящие {name or port}/{proto}"[:80], direction="out",
                                    proto=proto if proto in ("tcp", "udp") else "tcp", ports=str(int(port)),
                                    comment="создано по наблюдению за исходящими соединениями"))
        return out

    def docker_published(self) -> List[Dict[str, Any]]:
        """Опубликованные порты контейнеров (docker ps), если Docker установлен."""
        if not which("docker"):
            return []
        code, text = run(["docker", "ps", "--format", "{{.Names}}\t{{.Image}}\t{{.Ports}}"], timeout=15)
        if code != 0:
            return []
        out = []
        for ln in text.splitlines():
            name, _, rest = ln.partition("\t")
            image, _, ports = rest.partition("\t")
            for m in re.finditer(r"(?:(\[?[0-9a-f.:]*\]?):)?(\d+)(?:-(\d+))?->(\d+)(?:-\d+)?/(tcp|udp)", ports):
                host = (m.group(1) or "").strip("[]")
                out.append({"container": name, "image": image, "host": host or "0.0.0.0", "port": int(m.group(2)),
                            "port_to": int(m.group(3) or m.group(2)), "target": int(m.group(4)),
                            "proto": m.group(5), "local_only": host.startswith("127.") or host == "::1"})
        seen, uniq = set(), []
        for x in out:
            k = (x["container"], x["port"], x["proto"])
            if k not in seen:
                seen.add(k)
                uniq.append(x)
        return uniq

    def cleanup_history(self) -> None:
        cut = time.time() - self.settings().log_days * 86400
        self.db.execute("DELETE FROM fw_minute WHERE ts<?", (cut,))
        self.db.execute("DELETE FROM fw_drop_minute WHERE ts<?", (cut,))
        self.db.execute("DELETE FROM fw_out_hour WHERE ts<?", (cut,))
        from .rollup import rollup
        try:  # минуты старше двух суток — в часы (все разделы сетевой защиты)
            rollup(self.db)
        except Exception:  # noqa: BLE001
            log.exception("сжатие статистики сетевой защиты")

    # ---------------------------------------------------------------- отчёты для интерфейса
    def status(self) -> Dict[str, Any]:
        cfg = self.settings()
        env = self.env()
        engine = resolve_engine(cfg, env)
        tables = env.get("tables", [])
        pend = self.pending
        return {"enabled": cfg.enabled, "engine": engine, "engine_setting": cfg.engine, "env": env,
                "guard_loaded": GUARD in tables, "main_loaded": MAIN in tables,
                "pending": {"deadline": pend["deadline"], "user": pend["user"]} if pend else None,
                "last_apply": self.last_apply, "applied": bool(self.db.kv_get(KV_APPLIED)),
                "unapplied": self.unapplied(cfg),
                "rules": len(cfg.rules), "rules_enabled": sum(1 for r in cfg.rules if r.enabled),
                "default_in": cfg.default_in, "ssh_ports": ssh_ports(), "panel_ports": self.panel_ports(),
                "honey_caught": self.honey_caught()[:200], "kmsg": bool(self.kmsg and self.kmsg > 0)}

    def unapplied(self, cfg: FirewallSettings) -> bool:
        """Сохранённые настройки отличаются от применённых (применённые — через модель: новые поля после обновления
        панели получают значения по умолчанию и не считаются изменением)."""
        applied = self.db.kv_get(KV_APPLIED)
        if not applied:
            return False
        try:
            return FirewallSettings.model_validate(applied).model_dump() != cfg.model_dump()
        except Exception:  # noqa: BLE001
            return True

    def honey_caught(self) -> List[Dict[str, Any]]:
        out = []
        for name in ("honey4", "honey6"):
            code, text = run(["nft", "-j", "list", "set", "inet", GUARD, name], timeout=15)
            if code != 0:
                continue
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for item in data.get("nftables", []):
                s = item.get("set")
                if not s:
                    continue
                for e in s.get("elem", []) or []:
                    if isinstance(e, dict) and "elem" in e:
                        out.append({"ip": e["elem"].get("val"), "expires": e["elem"].get("expires")})
                    elif isinstance(e, str):
                        out.append({"ip": e, "expires": None})
        return out

    def series(self, start: float, end: float) -> Dict[str, Any]:
        span = max(60, end - start)
        step = 60 if span <= 6 * 3600 else 300 if span <= 2 * 86400 else 3600
        rows = self.db.query("SELECT ts/? * ? t, counter, SUM(packets) p, SUM(bytes) b FROM fw_minute WHERE ts>=? AND "
                             "ts<? GROUP BY t, counter", (step, step, int(start), int(end)))
        drops = self.db.query("SELECT ts/? * ? t, tag, SUM(n) n FROM fw_drop_minute WHERE ts>=? AND ts<? "
                              "GROUP BY t, tag", (step, step, int(start), int(end)))
        ts = list(range(int(start) // step * step, int(end), step))
        idx = {t: i for i, t in enumerate(ts)}
        series: Dict[str, List[int]] = {}
        for r in rows:
            if r["t"] in idx:
                series.setdefault(r["counter"], [0] * len(ts))[idx[r["t"]]] += r["p"]
        tags: Dict[str, List[int]] = {}
        for r in drops:
            if r["t"] in idx:
                tags.setdefault(r["tag"], [0] * len(ts))[idx[r["t"]]] += r["n"]
        return {"ts": ts, "step": step, "counters": series, "drops": tags}

    def tops(self, start: float, end: float, limit: int = 20) -> Dict[str, Any]:
        q = lambda sql: self.db.query(sql, (int(start), int(end), limit))  # noqa: E731
        return {
            "sources": q("SELECT src key, SUM(n) n, MAX(country) country, COUNT(DISTINCT dport) ports FROM "
                         "fw_drop_minute WHERE ts>=? AND ts<? GROUP BY src ORDER BY n DESC LIMIT ?"),
            "ports": q("SELECT dport key, proto, SUM(n) n, COUNT(DISTINCT src) sources FROM fw_drop_minute WHERE "
                       "ts>=? AND ts<? AND dport>0 GROUP BY dport, proto ORDER BY n DESC LIMIT ?"),
            "countries": q("SELECT country key, SUM(n) n, COUNT(DISTINCT src) sources FROM fw_drop_minute WHERE "
                           "ts>=? AND ts<? AND country!='' GROUP BY country ORDER BY n DESC LIMIT ?"),
            "tags": q("SELECT tag key, SUM(n) n, COUNT(DISTINCT src) sources FROM fw_drop_minute WHERE ts>=? AND "
                      "ts<? GROUP BY tag ORDER BY n DESC LIMIT ?"),
            "scanners": q("SELECT src key, COUNT(DISTINCT dport) ports, SUM(n) n, MAX(country) country FROM "
                          "fw_drop_minute WHERE ts>=? AND ts<? AND dport>0 GROUP BY src HAVING ports>=5 "
                          "ORDER BY ports DESC LIMIT ?"),
            "heatmap": self.db.query("SELECT CAST(strftime('%w', ts, 'unixepoch', 'localtime') AS INTEGER) dow, "
                                     "CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) hour, SUM(n) n "
                                     "FROM fw_drop_minute WHERE ts>=? AND ts<? GROUP BY dow, hour",
                                     (int(start), int(end))),
        }

    def drops_log(self, start: float, end: float, src: str = "", port: int = 0, tag: str = "",
                  limit: int = 500) -> List[Dict[str, Any]]:
        where, params = ["ts>=?", "ts<?"], [int(start), int(end)]
        if src:
            where.append("src=?")
            params.append(src)
        if port:
            where.append("dport=?")
            params.append(port)
        if tag:
            where.append("tag=?")
            params.append(tag)
        params.append(limit)
        return self.db.query(f"SELECT * FROM fw_drop_minute WHERE {' AND '.join(where)} ORDER BY ts DESC, n DESC "
                             "LIMIT ?", params)

    # ---------------------------------------------------------------- открытые порты и проверка пакета
    def exposure(self) -> List[Dict[str, Any]]:
        """Слушающие порты и что с ними сделает брандмауэр для адреса из интернета."""
        cfg = self.settings()
        ctx = self.context(cfg)
        out = []
        for item in listening():
            if item["local_only"]:
                verdict = {"verdict": "local", "reason": "слушает только локальный адрес — снаружи недоступен"}
            else:
                verdict = self.simulate("203.0.113.1", item["port"], item["proto"], cfg=cfg, ctx=ctx)
            out.append({**item, **verdict, "service": WELL_KNOWN.get(item["port"], "")})
        return out

    def simulate(self, ip: str, port: int, proto: str = "tcp", cfg: Optional[FirewallSettings] = None,
                 ctx: Optional[Context] = None) -> Dict[str, Any]:
        """Что брандмауэр панели сделает с новым входящим соединением (по правилам панели; чужие правила ufw и
        firewalld учитываются только как «разрешено ими же» для движков ufw/firewalld)."""
        cfg = cfg or self.settings()
        ctx = ctx or self.context(cfg)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError("Укажите IP-адрес") from None
        if not cfg.enabled:
            return {"verdict": "unmanaged", "reason": "брандмауэр панели выключен — решают правила сервера"}
        if addr.is_loopback:
            return {"verdict": "accept", "reason": "локальный адрес"}

        def inside(nets: Iterable[str]) -> bool:
            for n in nets:
                try:
                    net = ipaddress.ip_network(n, strict=False)
                except ValueError:
                    continue
                if net.version == addr.version and addr in net:
                    return True
            return False
        trusted = inside(ctx.trusted)
        if not (trusted and cfg.trusted_bypass):
            if cfg.bans_to_firewall and inside(n for n, _ in ctx.bans):
                return {"verdict": "drop", "reason": "адрес заблокирован (блокировки IP панели)", "rule": "ban"}
            if cfg.feeds_to_firewall and inside(ctx.feeds):
                return {"verdict": "drop", "reason": "адрес в списке угроз", "rule": "feeds"}
            for cc in cfg.block_countries:
                n4, n6 = ctx.countries.get(cc, ([], []))
                if inside(str(x) for x in (n4 if addr.version == 4 else n6)):
                    return {"verdict": "drop", "reason": f"страна {cc} запрещена", "rule": "geo"}
            if proto == "tcp" and any(_port_in(p, [port]) for p in ports_list(cfg.honeyports)) and \
                    port not in ctx.listening_ports and port not in ctx.lockout_ports:
                return {"verdict": "drop", "reason": "порт-ловушка: адрес будет заблокирован", "rule": "honey"}
        if cfg.anti_lockout and proto == "tcp" and port in ctx.lockout_ports and ctx.engine == "nftables":
            return {"verdict": "accept", "reason": "защита от потери доступа (SSH и панель открыты всегда)",
                    "rule": "antilock"}
        for r in cfg.rules:
            if r.direction != "in" or not r.active_at(ctx.now):
                continue
            if r.proto not in ("any", "tcp+udp", proto):
                continue
            if r.ports and r.proto != "icmp" and not any(_port_in(p, [port]) for p in ports_list(r.ports)):
                continue
            src_ok = not (r.sources or r.countries or r.source_set)
            if r.sources and inside(r.sources):
                src_ok = True
            for cc in r.countries:
                n4, n6 = ctx.countries.get(cc, ([], []))
                if inside(str(x) for x in (n4 if addr.version == 4 else n6)):
                    src_ok = True
            if r.source_set == "trusted" and trusted:
                src_ok = True
            if r.source_set == "bans" and inside(n for n, _ in ctx.bans):
                src_ok = True
            if r.source_set == "feeds" and inside(ctx.feeds):
                src_ok = True
            if not src_ok:
                continue
            v = {"allow": "accept", "limit": "accept", "deny": "drop", "reject": "reject"}[r.action]
            return {"verdict": v, "reason": f"правило «{r.name or r.id}»", "rule": r.id}
        if ctx.engine != "nftables":
            return {"verdict": "external", "reason": f"правила панели не подходят — решает {ctx.engine}"}
        return {"verdict": {"drop": "drop", "reject": "reject", "accept": "accept"}[cfg.default_in],
                "reason": "политика по умолчанию", "rule": "policy"}

    def external_rules(self) -> Dict[str, Any]:
        """Правила сервера, которые панель не ведёт: ufw, firewalld, другие таблицы nftables."""
        env = self.env()
        out: Dict[str, Any] = {"tables": [t for t in env.get("tables_full", []) if not t.endswith((GUARD, MAIN))]}
        if env["ufw"]["active"]:
            code, text = run(["ufw", "status", "numbered"], timeout=30)
            out["ufw"] = [r for r in ufw_numbered(text) if not r["ours"]] if code == 0 else []
        if env["firewalld"]["running"]:
            code, zone = run(["firewall-cmd", "--get-default-zone"], timeout=15)
            zone = zone.strip()
            code, text = run(["firewall-cmd", f"--zone={zone}", "--list-all"], timeout=15)
            out["firewalld"] = {"zone": zone, "text": text}
        return out

    def ruleset_text(self) -> str:
        code, text = run(["nft", "list", "ruleset"], timeout=30)
        return text if code == 0 else ""
