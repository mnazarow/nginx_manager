"""Fail2ban: состояние, jail'ы панели, фильтры, бан и разбан, история банов и статистика.

Панель не меняет файлы администратора: свои jail'ы и общие параметры она пишет в
``jail.d/nginx-manager.local`` и ``fail2ban.d/nginx-manager.local``, свои фильтры — в ``filter.d/nginx-manager-*``.
История банов копируется из базы fail2ban (она по умолчанию хранит сутки) в базу панели для аналитики.
"""
from __future__ import annotations

import asyncio
import glob
import ipaddress
import json
import logging
import os
import re
import sqlite3
import tempfile
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..config import settings
from ..utils import atomic_write, has_systemd, run, tail_lines, which
from .models import Fail2banJail, Fail2banSettings

log = logging.getLogger("nm.fail2ban")

KV = "fail2ban_settings"
CONF_DIR = Path("/etc/fail2ban")
OURS = "nginx-manager"
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")


def jail_file() -> Path:
    return CONF_DIR / "jail.d" / f"{OURS}.local"


def main_file() -> Path:
    return CONF_DIR / "fail2ban.d" / f"{OURS}.local"


def filter_dir() -> Path:
    return CONF_DIR / "filter.d"


def security_log() -> Path:
    return settings.log_dir / "nm-security.log"


# ---------------------------------------------------------------- свои фильтры панели
EPOCH = 'datepattern = "t":"{EPOCH}"'
FILTERS: Dict[str, Dict[str, str]] = {
    "nginx-manager-auth": {
        "title": "Вход в панель: неверный пароль",
        "body": "[Definition]\n# дата в начале строки fail2ban вырезает сам — шаблон проверяет остаток\nfailregex = ^\\s*auth ip=<HOST>(?:\\s|$)\nignoreregex =\n",
        "log": "security"},
    "nginx-manager-attacks": {
        "title": "Атаки, отражённые защитой панели (фильтр запросов, ловушки, правила)",
        "body": "[Definition]\nfailregex = ^\\s*attack ip=<HOST>(?:\\s|$)\nignoreregex =\n",
        "log": "security"},
    "nginx-manager-404": {
        "title": "Поиск файлов и уязвимостей: много ответов 404",
        "body": f"[Definition]\nfailregex = \"ip\":\"<HOST>\".*\"s\":\"404\"\nignoreregex = \"u\":\"[^\"]*\\.(?:css|js|png|jpe?g|gif|"
                f"svg|ico|woff2?|webp|map)(?:\\?[^\"]*)?\"\n{EPOCH}\n",
        "log": "access"},
    "nginx-manager-401": {
        "title": "Подбор пароля к сайтам (401)",
        "body": f"[Definition]\nfailregex = \"ip\":\"<HOST>\".*\"s\":\"401\"\nignoreregex =\n{EPOCH}\n", "log": "access"},
    "nginx-manager-wplogin": {
        "title": "Подбор пароля WordPress (wp-login.php, xmlrpc.php)",
        "body": f"[Definition]\nfailregex = \"ip\":\"<HOST>\",\"m\":\"POST\",\"u\":\"/(?:wp-login\\.php|xmlrpc\\.php)\nignoreregex =\n"
                f"{EPOCH}\n", "log": "access"},
    "nginx-manager-limitreq": {
        "title": "Превышение ограничения частоты запросов",
        "body": f"[Definition]\nfailregex = \"ip\":\"<HOST>\".*\"rs\":\"REJECTED\"\nignoreregex =\n{EPOCH}\n", "log": "access"},
    "nginx-manager-badrequest": {
        "title": "Некорректные запросы (400, 444)",
        "body": f"[Definition]\nfailregex = \"ip\":\"<HOST>\".*\"s\":\"(?:400|444)\"\nignoreregex =\n{EPOCH}\n", "log": "access"},
}

# ---------------------------------------------------------------- каталог готовых jail'ов
TEMPLATES: List[Dict[str, Any]] = [
    {"name": "sshd", "title": "SSH: подбор пароля", "filter": "sshd", "port": "ssh", "maxretry": 5,
     "bantime": 3600, "logs": ["/var/log/auth.log", "/var/log/secure"], "journalmatch": "_SYSTEMD_UNIT=ssh.service "
     "+ _SYSTEMD_UNIT=sshd.service + _COMM=sshd", "needs": "sshd", "rec": True,
     "description": "Самая частая атака на сервер — перебор паролей SSH"},
    {"name": "nginx-manager-auth", "title": "Панель: подбор пароля", "filter": "nginx-manager-auth", "port": "",
     "maxretry": 5, "bantime": 3600, "logs": ["@security"], "rec": True,
     "description": "Неудачные входы в Nginx Manager — бан на уровне сети (все порты)"},
    {"name": "nginx-manager-attacks", "title": "Сайты: повторные атаки", "filter": "nginx-manager-attacks",
     "port": "http,https", "maxretry": 10, "findtime": 600, "bantime": 86400, "logs": ["@security"], "rec": True,
     "description": "Адрес, атаки которого защита панели отразила 10 раз за 10 минут, блокируется брандмауэром"},
    {"name": "nginx-manager-404", "title": "Сайты: поиск файлов (много 404)", "filter": "nginx-manager-404",
     "port": "http,https", "maxretry": 40, "findtime": 120, "bantime": 3600, "logs": ["@access"],
     "description": "Сканеры перебирают адреса (/.env, /backup.zip, /wp-admin) и получают 404"},
    {"name": "nginx-manager-401", "title": "Сайты: подбор пароля (401)", "filter": "nginx-manager-401",
     "port": "http,https", "maxretry": 10, "bantime": 3600, "logs": ["@access"],
     "description": "Перебор паролей Basic Auth и API"},
    {"name": "nginx-manager-wplogin", "title": "WordPress: подбор пароля", "filter": "nginx-manager-wplogin",
     "port": "http,https", "maxretry": 8, "findtime": 300, "bantime": 7200, "logs": ["@access"],
     "description": "Запросы POST к wp-login.php и xmlrpc.php"},
    {"name": "nginx-manager-limitreq", "title": "Сайты: превышение частоты", "filter": "nginx-manager-limitreq",
     "port": "http,https", "maxretry": 50, "findtime": 60, "bantime": 1800, "logs": ["@access"],
     "description": "Адрес постоянно упирается в ограничение частоты запросов"},
    {"name": "nginx-manager-badrequest", "title": "Сайты: некорректные запросы", "filter": "nginx-manager-badrequest",
     "port": "http,https", "maxretry": 20, "findtime": 300, "bantime": 3600, "logs": ["@access"],
     "description": "Ответы 400 и 444 — мусор и обращения по IP"},
    {"name": "nginx-http-auth", "title": "nginx: Basic Auth (журнал ошибок)", "filter": "nginx-http-auth",
     "port": "http,https", "maxretry": 5, "logs": ["@error", "/var/log/nginx/error.log"],
     "description": "Стандартный фильтр fail2ban по журналу ошибок nginx"},
    {"name": "nginx-limit-req", "title": "nginx: limit_req (журнал ошибок)", "filter": "nginx-limit-req",
     "port": "http,https", "maxretry": 30, "findtime": 60, "logs": ["@error", "/var/log/nginx/error.log"],
     "description": "Стандартный фильтр fail2ban по журналу ошибок nginx"},
    {"name": "recidive", "title": "Повторные нарушители (все jail'ы)", "filter": "recidive", "port": "",
     "maxretry": 5, "findtime": 86400, "bantime": 604800, "logs": ["/var/log/fail2ban.log"], "rec": True,
     "description": "Забаненный 5 раз за сутки в любых jail'ах — на неделю на всех портах"},
    {"name": "postfix", "title": "Postfix (почта)", "filter": "postfix", "port": "smtp,465,submission",
     "logs": ["/var/log/mail.log", "/var/log/maillog"], "needs": "postfix"},
    {"name": "postfix-sasl", "title": "Postfix: подбор пароля SMTP", "filter": "postfix[mode=auth]",
     "port": "smtp,465,submission,imap,imaps,pop3,pop3s", "logs": ["/var/log/mail.log", "/var/log/maillog"],
     "needs": "postfix"},
    {"name": "dovecot", "title": "Dovecot (IMAP/POP3)", "filter": "dovecot",
     "port": "pop3,pop3s,imap,imaps,submission,465,sieve", "logs": ["/var/log/mail.log", "/var/log/maillog"],
     "needs": "dovecot"},
    {"name": "vsftpd", "title": "vsftpd (FTP)", "filter": "vsftpd", "port": "ftp,ftp-data,ftps,ftps-data",
     "logs": ["/var/log/vsftpd.log"], "needs": "vsftpd"},
    {"name": "proftpd", "title": "ProFTPD (FTP)", "filter": "proftpd", "port": "ftp,ftp-data,ftps,ftps-data",
     "logs": ["/var/log/proftpd/proftpd.log"], "needs": "proftpd"},
    {"name": "mysqld-auth", "title": "MySQL/MariaDB: подбор пароля", "filter": "mysqld-auth", "port": "3306",
     "logs": ["/var/log/mysql/error.log", "/var/log/mariadb/mariadb.log"], "needs": "mysqld"},
    {"name": "phpmyadmin-syslog", "title": "phpMyAdmin", "filter": "phpmyadmin-syslog", "port": "http,https",
     "logs": ["/var/log/auth.log", "/var/log/syslog"]},
    {"name": "named-refused", "title": "BIND: отказы DNS", "filter": "named-refused", "port": "domain,953",
     "protocol": "udp", "logs": ["/var/log/named/security.log"], "needs": "named"},
    {"name": "grafana", "title": "Grafana", "filter": "grafana", "port": "3000",
     "logs": ["/var/log/grafana/grafana.log"], "needs": "grafana-server"},
    {"name": "gitlab", "title": "GitLab", "filter": "gitlab", "port": "http,https",
     "logs": ["/var/log/gitlab/gitlab-rails/application.log"]},
    {"name": "asterisk", "title": "Asterisk (SIP)", "filter": "asterisk", "port": "5060,5061", "protocol": "all",
     "logs": ["/var/log/asterisk/messages"], "needs": "asterisk"},
]


def _logs_for(t: Dict[str, Any]) -> List[str]:
    out = []
    for p in t.get("logs", []):
        if p == "@security":
            out.append(str(security_log()))
        elif p == "@access":
            out.append(str(settings.access_log))
        elif p == "@error":
            out.append(str(settings.error_log))
        else:
            out.append(p)
    return out


def template_jail(t: Dict[str, Any], ssh: Sequence[int] = ()) -> Fail2banJail:
    logs = [p for p in _logs_for(t) if os.path.exists(p) or p.startswith(str(settings.log_dir))]
    backend = "auto"
    jm = ""
    if not logs and t.get("journalmatch") and which("journalctl"):
        backend, jm = "systemd", t["journalmatch"]
    port = t.get("port", "")
    if port == "ssh" and ssh:
        port = ",".join(str(p) for p in ssh)
    return Fail2banJail(name=t["name"], filter=t["filter"], logpath=" ".join(logs[:3]), backend=backend,
                        journalmatch=jm, port=port, protocol=t.get("protocol", "tcp"),
                        maxretry=t.get("maxretry", 5), findtime=t.get("findtime", 600),
                        bantime=t.get("bantime", 3600), comment=t.get("title", ""))


def catalog(installed_jails: Sequence[str] = ()) -> List[Dict[str, Any]]:
    out = []
    for t in TEMPLATES:
        logs = _logs_for(t)
        present = [p for p in logs if os.path.exists(p)]
        svc = t.get("needs")
        available = bool(present) or bool(t.get("journalmatch") and which("journalctl")) or \
            any(p.startswith(str(settings.log_dir)) for p in logs)
        if svc and not which(svc):
            available = False
        out.append({**{k: v for k, v in t.items() if k != "logs"}, "logs": logs, "present_logs": present,
                    "available": available, "active": t["name"] in installed_jails})
    return out


# ---------------------------------------------------------------- журнал безопасности панели
def _secline(kind: str, ip: str, fields: Dict[str, Any]) -> str:
    extra = " ".join(f"{k}={re.sub(r'[^A-Za-z0-9_.:/@-]', '_', str(v))[:80]}" for k, v in fields.items()
                     if v not in (None, ""))
    ip = re.sub(r"[^0-9A-Fa-f.:]", "", ip)[:45]
    return f"{time.strftime('%Y-%m-%d %H:%M:%S')} {kind} ip={ip}" + (f" {extra}" if extra else "") + "\n"


def seclog(kind: str, ip: str, **fields: Any) -> None:
    """Строка для фильтров fail2ban панели: «2026-11-30 10:00:00 attack ip=1.2.3.4 site=3 rule=sqli»."""
    if ip:
        seclog_many([(kind, ip, fields)])


def seclog_many(entries: Sequence[Tuple[str, str, Dict[str, Any]]]) -> None:
    text = "".join(_secline(k, ip, f) for k, ip, f in entries if ip)
    if not text:
        return
    try:
        with open(security_log(), "a", encoding="utf-8") as f:
            f.write(text)
    except OSError:
        pass


# ---------------------------------------------------------------- генерация конфигурации
def _secs(v: int) -> str:
    return str(v)


def render_jail_local(cfg: Fail2banSettings, trusted: Sequence[str], banaction: str) -> str:
    ignore = ["127.0.0.1/8", "::1"] + (list(trusted) if cfg.ignore_trusted else []) + list(cfg.ignoreip)
    seen: List[str] = []
    for i in ignore:
        if i not in seen:
            seen.append(i)
    L = ["# Nginx Manager: jail'ы и общие параметры fail2ban. Файл пишет панель — правьте в разделе «Fail2ban».",
         "[DEFAULT]", f"bantime = {_secs(cfg.bantime)}", f"findtime = {_secs(cfg.findtime)}",
         f"maxretry = {cfg.maxretry}", f"ignoreip = {' '.join(seen)}"]
    if cfg.increment:
        L += ["bantime.increment = true", "bantime.factor = 2", f"bantime.maxtime = {cfg.increment_max}",
              "bantime.overalljails = true"]
    L += [f"banaction = {banaction}", f"banaction_allports = {allports_action(banaction)}", ""]
    for j in cfg.jails:
        L.append(f"[{j.name}]")
        L.append(f"enabled = {'true' if j.enabled else 'false'}")
        L.append(f"filter = {j.filter or j.name}")
        if j.backend != "auto" or j.logpath:
            # явно: в Debian 12+ и Ubuntu 24.04 [DEFAULT] backend = systemd, и jail с файлом журнала без этой строки
            # читал бы journald, а не файл
            L.append(f"backend = {j.backend}")
        if j.backend == "systemd":
            if j.journalmatch:
                L.append(f"journalmatch = {j.journalmatch}")
        elif j.logpath:
            paths = j.logpath.split()
            L.append("logpath = " + paths[0])
            L += [f"          {p}" for p in paths[1:]]
        if j.port:
            L.append(f"port = {j.port}")
        else:
            L.append("banaction = %(banaction_allports)s")
        if j.protocol != "tcp":
            L.append(f"protocol = {j.protocol}")
        L += [f"maxretry = {j.maxretry}", f"findtime = {j.findtime}", f"bantime = {j.bantime}"]
        if not j.increment and cfg.increment:
            L.append("bantime.increment = false")
        if j.ignoreip:
            L.append(f"ignoreip = %(known/ignoreip)s {' '.join(j.ignoreip)}")
        if j.action == "notify":
            L.append("action = ")
        L.append("")
    return "\n".join(L)


def _explain_reload(out: str, cfg: Fail2banSettings) -> str:
    """Ошибка перезагрузки fail2ban понятными словами: чаще всего не запускается системный jail (не из панели) —
    например sshd с журналом systemd на сервере без journald — и из-за него fail2ban не запускает ни одного."""
    m = re.search(r"(?:backend|Jail)\s+'([^']+)'", out) or re.search(r"jail '([^']+)'", out, re.I)
    ours = {j.name for j in cfg.jails}
    text = "fail2ban не перезагрузился: " + _short(out)
    if m and m.group(1) not in ours:
        text += (f"\n\nJail «{m.group(1)}» задан в системных настройках fail2ban (не в панели) и не запускается — "
                 "из-за него fail2ban не запускает ни одного jail. Добавьте jail с тем же именем в панели (шаблон в "
                 "каталоге), указав подходящий журнал, или выключите его там же — настройки панели переопределяют "
                 "системные.")
    return text


def allports_action(banaction: str) -> str:
    return {"nftables-multiport": "nftables-allports", "nftables": "nftables[type=allports]",
            "iptables-multiport": "iptables-allports", "ufw": "ufw", "firewallcmd-rich-rules":
            "firewallcmd-allports"}.get(banaction, "nftables-allports")


def render_main_local(cfg: Fail2banSettings) -> str:
    return ("# Nginx Manager: параметры fail2ban (журнал, база).\n[Definition]\n"
            f"loglevel = {cfg.loglevel}\ndbpurgeage = {cfg.dbpurgeage_days}d\n")


def parse_status(text: str) -> Dict[str, Any]:
    """«fail2ban-client status <jail>» → числа и список адресов."""
    out: Dict[str, Any] = {}
    for key, rx in (("failed", r"Currently failed:\s*(\d+)"), ("failed_total", r"Total failed:\s*(\d+)"),
                    ("banned", r"Currently banned:\s*(\d+)"), ("banned_total", r"Total banned:\s*(\d+)")):
        m = re.search(rx, text)
        out[key] = int(m.group(1)) if m else 0
    m = re.search(r"Banned IP list:\s*(.*)$", text, re.M)
    out["ips"] = m.group(1).split() if m else []
    m = re.search(r"(?:File list|Journal matches):\s*(.*)$", text, re.M)
    out["files"] = m.group(1).strip() if m else ""
    return out


def parse_regex_output(text: str) -> Dict[str, Any]:
    m = re.search(r"Lines:\s*(\d+) lines,\s*(\d+) ignored,\s*(\d+) matched,\s*(\d+) missed", text)
    res: Dict[str, Any] = {"lines": 0, "ignored": 0, "matched": 0, "missed": 0}
    if m:
        res.update(lines=int(m.group(1)), ignored=int(m.group(2)), matched=int(m.group(3)), missed=int(m.group(4)))
    sect = text.split("|- Matched line(s):", 1)
    lines = []
    if len(sect) > 1:
        for ln in sect[1].splitlines():
            if ln.startswith("`-"):
                break
            if ln.startswith("|  "):
                lines.append(ln[3:])
    hosts: Counter = Counter()
    for ln in lines:  # адрес — первый настоящий IP в совпавшей строке (время «10:00:00» на IPv6 не похоже)
        for cand in re.findall(r"(?<![\w:.])(\d{1,3}(?:\.\d{1,3}){3}|[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7})"
                               r"(?![\w:.])", ln):
            try:
                ipaddress.ip_address(cand)
            except ValueError:
                continue
            hosts[cand] += 1
            break
    res["sample"] = lines[:50]
    res["ips"] = [{"ip": ip, "n": n} for ip, n in hosts.most_common(20)]
    err = re.findall(r"^(?:ERROR|Error).*$", text, re.M)
    res["errors"] = err[:5]
    return res


# =============================================================================
#  Сервис
# =============================================================================
class Fail2banService:
    def __init__(self, app) -> None:
        self.app = app
        self.db = app.db
        self.task: Optional[asyncio.Task] = None
        self.cache: Tuple[float, Dict[str, Any]] = (0.0, {})

    def settings(self) -> Fail2banSettings:
        return Fail2banSettings.model_validate(self.db.kv_get(KV, {}) or {})

    def save(self, cfg: Fail2banSettings) -> None:
        self.db.kv_set(KV, cfg.model_dump())

    @staticmethod
    def client(*args: str, timeout: float = 30) -> Tuple[int, str]:
        if not which("fail2ban-client"):
            return 127, "fail2ban не установлен"
        return run(["fail2ban-client", *args], timeout=timeout)

    def installed(self) -> bool:
        return bool(which("fail2ban-client"))

    def running(self) -> bool:
        code, out = self.client("ping", timeout=10)
        return code == 0 and "pong" in out

    def version(self) -> str:
        code, out = self.client("version", timeout=10)
        return out.strip().splitlines()[-1] if code == 0 and out.strip() else ""

    def jails(self) -> List[str]:
        code, out = self.client("status", timeout=15)
        m = re.search(r"Jail list:\s*(.*)$", out, re.M)
        return [j.strip() for j in m.group(1).split(",") if j.strip()] if code == 0 and m else []

    def jail_status(self, name: str) -> Dict[str, Any]:
        if not NAME_RE.match(name):
            raise ValueError("Некорректное имя jail")
        code, out = self.client("status", name, timeout=15)
        if code != 0:
            raise ValueError(out.strip() or f"jail {name} не найден")
        st = parse_status(out)
        for key in ("bantime", "findtime", "maxretry"):
            c, o = self.client("get", name, key, timeout=10)
            try:
                st[key] = int(o.strip().splitlines()[-1]) if c == 0 else None
            except (ValueError, IndexError):
                st[key] = None
        c, o = self.client("get", name, "actions", timeout=10)
        st["actions"] = o.strip().splitlines()[-1].split(",") if c == 0 and o.strip() else []
        return {"name": name, **st}

    def overview(self, fresh: bool = False) -> Dict[str, Any]:
        ts, data = self.cache
        if not fresh and time.time() - ts < 10 and data:
            return data
        cfg = self.settings()
        res: Dict[str, Any] = {"installed": self.installed(), "running": False, "version": "", "jails": [],
                               "managed": cfg.managed, "banaction": self.banaction(cfg),
                               "files": {"jail": str(jail_file()), "main": str(main_file())}}
        if res["installed"]:
            res["running"] = self.running()
            res["version"] = self.version()
        if res["running"]:
            ours = {j.name for j in cfg.jails}

            def one(name: str) -> Dict[str, Any]:
                try:
                    st = self.jail_status(name)
                except ValueError as e:
                    st = {"name": name, "error": str(e)}
                st["ours"] = name in ours
                return st
            from concurrent.futures import ThreadPoolExecutor
            names = self.jails()
            with ThreadPoolExecutor(max_workers=max(1, min(8, len(names)))) as ex:  # по 5 вызовов fail2ban-client на jail
                res["jails"] = list(ex.map(one, names))
        res["totals"] = {k: sum(j.get(k, 0) or 0 for j in res["jails"]) for k in ("failed", "failed_total", "banned",
                                                                                 "banned_total")}
        self.cache = (time.time(), res)
        return res

    def banaction(self, cfg: Fail2banSettings) -> str:
        if cfg.banaction != "auto":
            return cfg.banaction
        fw = getattr(self.app, "firewall", None)
        if fw is not None:
            from .firewall import resolve_engine
            eng = resolve_engine(fw.settings(), fw.env())
            if eng == "ufw":
                return "ufw"
            if eng == "firewalld":
                return "firewallcmd-rich-rules"
        return "nftables-multiport" if which("nft") else "iptables-multiport"

    # ---------------------------------------------------------------- применение настроек
    def ensure_filters(self, cfg: Fail2banSettings) -> List[str]:
        made = []
        for j in cfg.jails:
            name = (j.filter or j.name).split("[")[0]
            if name in FILTERS:
                path = filter_dir() / f"{name}.conf"
                body = "# Nginx Manager: фильтр панели («" + FILTERS[name]["title"] + "»)\n" + FILTERS[name]["body"]
                if not path.exists() or path.read_text() != body:
                    atomic_write(path, body, 0o644)
                    made.append(name)
        if any((j.filter or j.name).startswith("nginx-manager-") for j in cfg.jails):
            security_log().parent.mkdir(parents=True, exist_ok=True)
            security_log().touch(exist_ok=True)
        return made

    def apply_sync(self, cfg: Fail2banSettings) -> Dict[str, Any]:
        if not self.installed():
            raise ValueError("fail2ban не установлен — установите его кнопкой «Установить» или командой "
                             "apt install fail2ban / dnf install fail2ban")
        jf, mf = jail_file(), main_file()
        backup = {p: (p.read_text() if p.exists() else None) for p in (jf, mf)}
        warnings = []
        for j in cfg.jails:
            if not j.enabled:
                continue
            fname = (j.filter or j.name).split("[")[0]
            if fname not in FILTERS and not (filter_dir() / f"{fname}.conf").exists() and \
                    not (filter_dir() / f"{fname}.local").exists():
                raise ValueError(f"Jail «{j.name}»: нет фильтра {fname} в {filter_dir()}")
            if j.backend != "systemd" and j.logpath and not any(glob.glob(p) for p in j.logpath.split()):
                warnings.append(f"Jail «{j.name}»: журнал {j.logpath} пока не существует — fail2ban начнёт "
                                "читать его, когда он появится")
        if cfg.managed:
            self.ensure_filters(cfg)
            jf.parent.mkdir(parents=True, exist_ok=True)
            mf.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(jf, render_jail_local(cfg, self.app.trusted(), self.banaction(cfg)), 0o644)
            atomic_write(mf, render_main_local(cfg), 0o644)
        else:
            for p in (jf, mf):
                if p.exists():
                    p.unlink()
        code, out = run(["fail2ban-client", "-t"], timeout=60)
        if code != 0:
            for p, text in backup.items():
                if text is None:
                    p.unlink(missing_ok=True)
                else:
                    atomic_write(p, text, 0o644)
            raise ValueError("fail2ban не принял настройки, прежние файлы возвращены:\n" + _short(out))
        if self.running():
            code, out = self.client("reload", timeout=120)
            if code != 0:
                raise ValueError(_explain_reload(out, cfg))
        else:
            ok, out = self.start()
            if not ok:
                warnings.append("fail2ban не запустился: " + _short(out))
        self.cache = (0.0, {})
        return {"warnings": warnings, "output": _short(out)}

    async def apply(self, cfg: Fail2banSettings, username: str = "system") -> Dict[str, Any]:
        res = await asyncio.to_thread(self.apply_sync, cfg)
        self.save(cfg)
        self.db.event("info", "fail2ban", f"Настройки fail2ban применены ({len(cfg.jails)} jail'ов панели)",
                      {"user": username, "warnings": res["warnings"]})
        return res

    def start(self) -> Tuple[bool, str]:
        if has_systemd():
            code, out = run(["systemctl", "enable", "--now", "fail2ban"], timeout=120)
        else:
            code, out = self.client("start", timeout=60)
            if code != 0 and "socket exists" in out:
                # после сбоя или перезапуска контейнера остался файл сокета — -x удаляет его и запускает сервер
                code, out = self.client("-x", "start", timeout=60)
        return code == 0, out

    def control(self, action: str, jail: str = "") -> Tuple[bool, str]:
        if jail and not NAME_RE.match(jail):
            raise ValueError("Некорректное имя jail")
        if action == "reload":
            code, out = self.client(*(["reload", jail] if jail else ["reload"]), timeout=120)
        elif action == "restart":
            code, out = (run(["systemctl", "restart", "fail2ban"], timeout=120) if has_systemd()
                         else self.client("restart", timeout=120))
        elif action == "stop" and jail:
            code, out = self.client("stop", jail, timeout=60)
        elif action == "start" and jail:
            code, out = self.client("start", jail, timeout=60)
        elif action == "start":
            ok, out = self.start()
            code = 0 if ok else 1
        elif action == "stop":
            code, out = (run(["systemctl", "stop", "fail2ban"], timeout=120) if has_systemd()
                         else self.client("stop", timeout=60))
        else:
            raise ValueError("Неизвестное действие")
        self.cache = (0.0, {})
        return code == 0, _short(out)

    def ban(self, jail: str, ip: str) -> str:
        from ..services.bans import normalize_net
        ip = normalize_net(ip)
        if "/" in ip:
            raise ValueError("fail2ban банит отдельные адреса, не подсети")
        hit = self.app.bans.trusted_entry(ip) if getattr(self.app, "bans", None) else None
        if hit:
            raise ValueError(f"{ip} в доверенных ({hit}) — не баним")
        code, out = self.client("set", jail, "banip", ip, timeout=30)
        if code != 0:
            raise ValueError(_short(out))
        self.cache = (0.0, {})
        return out.strip()

    def unban(self, ip: str, jail: str = "") -> str:
        from ..services.bans import normalize_net
        ip = normalize_net(ip)
        if jail:
            code, out = self.client("set", jail, "unbanip", ip, timeout=30)
        else:
            code, out = self.client("unban", ip, timeout=30)
        if code != 0:
            raise ValueError(_short(out))
        self.cache = (0.0, {})
        if self.settings().to_panel_bans:
            self.unmirror(ip)
        return out.strip()

    def unban_all(self) -> str:
        code, out = self.client("unban", "--all", timeout=60)
        if code != 0:
            raise ValueError(_short(out))
        self.cache = (0.0, {})
        return out.strip()

    # ---------------------------------------------------------------- фильтры
    def filters(self) -> List[Dict[str, Any]]:
        out = []
        for p in sorted(filter_dir().glob("*.conf")) if filter_dir().exists() else []:
            name = p.stem
            out.append({"name": name, "ours": name.startswith(OURS + "-"), "title": FILTERS.get(name, {}).get("title",
                                                                                                          ""),
                        "local": (filter_dir() / f"{name}.local").exists()})
        return out

    def filter_text(self, name: str) -> str:
        if not NAME_RE.match(name):
            raise ValueError("Некорректное имя фильтра")
        p = filter_dir() / f"{name}.conf"
        if not p.exists():
            raise ValueError("Фильтр не найден")
        text = p.read_text(errors="replace")
        loc = filter_dir() / f"{name}.local"
        if loc.exists():
            text += f"\n\n# ---- {loc.name}\n" + loc.read_text(errors="replace")
        return text

    def save_filter(self, name: str, failregex: str, ignoreregex: str = "", datepattern: str = "") -> str:
        if not re.fullmatch(r"nginx-manager-[a-z0-9-]{1,40}", name):
            raise ValueError("Свои фильтры называются nginx-manager-… (латиница в нижнем регистре, цифры, «-»)")
        if not failregex.strip():
            raise ValueError("Укажите хотя бы одно выражение failregex")
        for rx in failregex.splitlines():
            if rx.strip() and "<HOST>" not in rx and "<ADDR>" not in rx and "<IP4>" not in rx:
                raise ValueError(f"В выражении «{rx[:60]}» нет <HOST> — fail2ban не поймёт, какой адрес банить")
            try:
                re.compile(rx.replace("<HOST>", "(?P<host>\\S+)").replace("<ADDR>", "(\\S+)").replace("<IP4>", "(\\S+)"))
            except re.error as e:
                raise ValueError(f"Ошибка в выражении «{rx[:60]}»: {e}") from None
        def block(key: str, val: str) -> str:
            lines = [x for x in val.splitlines() if x.strip()]
            if not lines:
                return f"{key} =\n"
            return f"{key} = {lines[0]}\n" + "".join(f"            {x}\n" for x in lines[1:])
        body = f"# Nginx Manager: свой фильтр\n[Definition]\n{block('failregex', failregex)}{block('ignoreregex', ignoreregex)}"
        if datepattern.strip():
            body += f"datepattern = {datepattern.strip().splitlines()[0]}\n"
        atomic_write(filter_dir() / f"{name}.conf", body, 0o644)
        return body

    def custom_filters(self) -> Dict[str, str]:
        """Свои фильтры, созданные в панели («nginx-manager-…», не встроенные): имя → текст файла."""
        out: Dict[str, str] = {}
        if not filter_dir().exists():
            return out
        for p in sorted(filter_dir().glob(f"{OURS}-*.conf")):
            if p.stem in FILTERS:
                continue
            try:
                text = p.read_text(errors="replace")
            except OSError:
                continue
            if text.startswith("# Nginx Manager: свой фильтр"):
                out[p.stem] = text
        return out

    def restore_filters(self, filters: Dict[str, Any]) -> List[str]:
        """Записать свои фильтры (из копии настроек или с другого сервера); встроенные и чужие файлы не трогаются."""
        done = []
        for name, text in (filters or {}).items():
            if not isinstance(text, str) or not re.fullmatch(r"nginx-manager-[a-z0-9-]{1,40}", str(name)) or \
                    name in FILTERS or "[Definition]" not in text or len(text) > 100_000:
                continue
            filter_dir().mkdir(parents=True, exist_ok=True)
            atomic_write(filter_dir() / f"{name}.conf", text, 0o644)
            done.append(name)
        return done

    def delete_filter(self, name: str) -> None:
        if not re.fullmatch(r"nginx-manager-[a-z0-9-]{1,40}", name) or name in FILTERS:
            raise ValueError("Удалять можно только свои фильтры (не встроенные фильтры панели)")
        if any((j.filter or j.name).split("[")[0] == name for j in self.settings().jails):
            raise ValueError("Фильтр используется jail'ом панели")
        (filter_dir() / f"{name}.conf").unlink(missing_ok=True)

    def test_regex(self, filter_name: str = "", regex: str = "", logpath: str = "", text: str = "",
                   datepattern: str = "") -> Dict[str, Any]:
        if not which("fail2ban-regex"):
            raise ValueError("Нет программы fail2ban-regex (пакет fail2ban)")
        tmp = None
        try:
            if text:
                fd, tmp = tempfile.mkstemp(prefix="nm-f2b-", suffix=".log")
                with os.fdopen(fd, "w") as f:
                    f.write(text[:2_000_000])
                source = tmp
            elif logpath:
                if not logpath.startswith("/") or not os.path.isfile(logpath):
                    raise ValueError("Файл журнала не найден")
                source = logpath
            else:
                raise ValueError("Укажите журнал или вставьте строки")
            if filter_name:
                if not NAME_RE.match(filter_name.split("[")[0]):
                    raise ValueError("Некорректное имя фильтра")
                target = str(filter_dir() / f"{filter_name.split('[')[0]}.conf")
            elif regex:
                target = regex
            else:
                raise ValueError("Укажите фильтр или выражение")
            cmd = ["fail2ban-regex", "--print-all-matched"]
            if datepattern:
                cmd += ["-d", datepattern]
            cmd += [source, target]
            code, out = run(cmd, timeout=180)
            res = parse_regex_output(out)
            res["ok"] = code == 0
            if code != 0 and not res["errors"]:
                res["errors"] = [_short(out, 600)]
            return res
        finally:
            if tmp:
                os.unlink(tmp)

    def log_tail(self, lines: int = 300, jail: str = "", ip: str = "") -> List[Dict[str, Any]]:
        path = Path("/var/log/fail2ban.log")
        code, out = self.client("get", "logtarget", timeout=10)
        m = re.search(r"(/\S+)", out or "")
        if code == 0 and m:
            path = Path(m.group(1))
        out_rows = []
        for ln in tail_lines(path, max(lines * 4, 2000)):
            if jail and f"[{jail}]" not in ln:
                continue
            if ip and ip not in ln:
                continue
            m = re.match(r"^(\S+ \S+)\s+(\S+)\s+\[\d+\]:\s+(\w+)\s+(?:\[([^\]]+)\]\s+)?(.*)$", ln)
            if m:
                out_rows.append({"time": m.group(1), "component": m.group(2), "level": m.group(3),
                                 "jail": m.group(4) or "", "message": m.group(5)})
            else:
                out_rows.append({"time": "", "component": "", "level": "", "jail": "", "message": ln})
        return out_rows[-lines:]

    # ---------------------------------------------------------------- история и статистика
    def dbfile(self) -> Optional[str]:
        code, out = self.client("get", "dbfile", timeout=10)
        m = re.search(r"(/\S+)", out or "")
        if code == 0 and m and os.path.exists(m.group(1)):
            return m.group(1)
        for p in ("/var/lib/fail2ban/fail2ban.sqlite3",):
            if os.path.exists(p):
                return p
        return None

    def sync_history(self, dbpath: Optional[str] = None) -> int:
        """Новые баны из базы fail2ban → таблица f2b_bans панели (+ события и уведомления)."""
        dbpath = dbpath or self.dbfile()
        if not dbpath:
            return 0
        last = float(self.db.kv_get("f2b_last_ban", 0) or 0)
        try:
            con = sqlite3.connect(f"file:{dbpath}?mode=ro", uri=True, timeout=5)
            con.row_factory = sqlite3.Row
            rows = con.execute("SELECT jail, ip, timeofban, bantime, bancount, data FROM bans WHERE timeofban>? "
                               "ORDER BY timeofban LIMIT 20000", (int(last),)).fetchall()
            con.close()
        except sqlite3.Error as e:
            log.warning("история fail2ban: %s", e)
            return 0
        geo = self.app.stats.geoip if getattr(self.app, "stats", None) else None
        cfg = self.settings()
        notify_jails = {j.name for j in cfg.jails if j.action in ("ban+notify", "notify")}
        out = []
        for r in rows:
            if r["timeofban"] <= last:
                continue
            try:
                data = json.loads(r["data"] or "{}")
            except ValueError:
                data = {}
            matches = data.get("matches") or []
            if isinstance(matches, list):
                matches = [" ".join(m) if isinstance(m, list) else str(m) for m in matches][-5:]
            out.append((r["jail"], r["ip"], float(r["timeofban"]), int(r["bantime"] or 0), int(r["bancount"] or 1),
                        geo.country(r["ip"]) if geo else "", int(data.get("failures") or 0),
                        json.dumps(matches, ensure_ascii=False)[:4000]))
        if not out:
            return 0
        self.db.executemany("INSERT OR IGNORE INTO f2b_bans(jail, ip, ts, bantime, bancount, country, failures, "
                            "matches) VALUES(?,?,?,?,?,?,?,?)", out)
        self.db.kv_set("f2b_last_ban", max(r[2] for r in out))
        if cfg.to_panel_bans and getattr(self.app, "bans", None):
            self.mirror_bans(out)
        for jail, ip, ts, bantime, bancount, cc, failures, _m in out[-50:]:
            if cfg.notify_bans or jail in notify_jails:
                dur = "навсегда" if bantime < 0 else f"на {max(1, bantime // 60)} мин"
                self.db.event("warning", "fail2ban", f"Fail2ban: {ip} забанен в {jail} {dur} "
                              f"({failures} попыток{', бан №' + str(bancount) if bancount > 1 else ''})",
                              {"ip": ip, "jail": jail})
        return len(out)

    def mirror_bans(self, rows: Sequence[Tuple]) -> int:
        """Действующие баны fail2ban → «Блокировки IP» панели (сайты, брандмауэр, другие серверы)."""
        now = time.time()
        n = 0
        for jail, ip, ts, bantime, bancount, cc, failures, _m in rows:
            if bantime >= 0 and ts + bantime <= now:
                continue  # уже истёк (история при первом чтении базы fail2ban)
            minutes = None if bantime < 0 else max(1, int((ts + bantime - now) // 60))
            try:
                self.app.bans.add(ip, minutes, f"fail2ban: {jail}" + (f" ({failures} попыток)" if failures else ""),
                                  source="auto",
                                  rule="fail2ban", details={"jail": jail, "bancount": bancount}, country=cc)
                n += 1
            except ValueError:
                pass  # доверенный или адрес самого сервера
        return n

    def unmirror(self, ip: str) -> None:
        """Разбан в fail2ban снимает и блокировку панели, пришедшую из fail2ban (не ручную и не другие)."""
        bans = getattr(self.app, "bans", None)
        if bans is None:
            return
        for r in self.db.query("SELECT id, net FROM bans WHERE rule='fail2ban' AND source='auto'"):
            if r["net"].split("/")[0] == ip.split("/")[0]:
                bans.remove(r["id"])

    def sample_status(self) -> None:
        if not self.installed() or not self.running():
            return
        ov = self.overview(fresh=True)
        ts = int(time.time() // 60 * 60)
        rows = [(ts, j["name"], j.get("failed", 0), j.get("failed_total", 0), j.get("banned", 0),
                 j.get("banned_total", 0)) for j in ov["jails"] if "error" not in j]
        if rows:
            self.db.executemany("INSERT OR REPLACE INTO f2b_status(ts, jail, failed, failed_total, banned, "
                                "banned_total) VALUES(?,?,?,?,?,?)", rows)

    def cleanup(self) -> None:
        cut = time.time() - self.settings().keep_days * 86400
        self.db.execute("DELETE FROM f2b_bans WHERE ts<?", (cut,))
        self.db.execute("DELETE FROM f2b_status WHERE ts<?", (cut,))

    def current_bans(self) -> List[Dict[str, Any]]:
        """Действующие баны: адреса из статуса jail'ов + время и причина из истории."""
        ov = self.overview()
        out = []
        now = time.time()
        for j in ov["jails"]:
            for ip in j.get("ips", []):
                h = self.db.one("SELECT * FROM f2b_bans WHERE jail=? AND ip=? ORDER BY ts DESC LIMIT 1",
                                (j["name"], ip))
                until = None
                if h and h["bantime"] >= 0:
                    until = h["ts"] + h["bantime"]
                out.append({"jail": j["name"], "ip": ip, "since": h["ts"] if h else None, "until": until,
                            "left": (until - now) if until else None, "bancount": h["bancount"] if h else None,
                            "country": h["country"] if h else "", "failures": h["failures"] if h else None,
                            "matches": json.loads(h["matches"]) if h and h["matches"] else []})
        return out

    def series(self, start: float, end: float) -> Dict[str, Any]:
        span = max(60, end - start)
        step = 300 if span <= 2 * 86400 else 3600 if span <= 14 * 86400 else 86400
        rows = self.db.query("SELECT CAST(ts AS INTEGER)/? * ? t, jail, COUNT(*) n FROM f2b_bans WHERE ts>=? AND ts<? "
                             "GROUP BY t, jail", (step, step, start, end))
        ts = list(range(int(start) // step * step, int(end), step))
        idx = {t: i for i, t in enumerate(ts)}
        by: Dict[str, List[int]] = {}
        for r in rows:
            if r["t"] in idx:
                by.setdefault(r["jail"], [0] * len(ts))[idx[r["t"]]] += r["n"]
        st = self.db.query("SELECT ts/? * ? t, jail, MAX(failed_total) ft, MAX(banned) b FROM f2b_status WHERE ts>=? "
                           "AND ts<? GROUP BY t, jail", (step, step, int(start), int(end)))
        failed: Dict[str, List[int]] = {}
        banned_now: List[int] = [0] * len(ts)
        prev: Dict[str, int] = {}
        for r in sorted(st, key=lambda x: x["t"]):
            if r["t"] not in idx:
                continue
            i = idx[r["t"]]
            p = prev.get(r["jail"], r["ft"])
            failed.setdefault(r["jail"], [0] * len(ts))[i] += max(0, r["ft"] - p)
            prev[r["jail"]] = r["ft"]
            banned_now[i] += r["b"]
        return {"ts": ts, "step": step, "bans": by, "failures": failed, "banned": banned_now}

    def tops(self, start: float, end: float, limit: int = 20) -> Dict[str, Any]:
        p = (start, end, limit)
        return {
            "ips": self.db.query("SELECT ip key, COUNT(*) n, MAX(bancount) maxcount, GROUP_CONCAT(DISTINCT jail) jails, "
                                 "MAX(country) country, MAX(ts) last FROM f2b_bans WHERE ts>=? AND ts<? GROUP BY ip "
                                 "ORDER BY n DESC LIMIT ?", p),
            "jails": self.db.query("SELECT jail key, COUNT(*) n, COUNT(DISTINCT ip) ips, SUM(failures) failures FROM "
                                   "f2b_bans WHERE ts>=? AND ts<? GROUP BY jail ORDER BY n DESC LIMIT ?", p),
            "countries": self.db.query("SELECT country key, COUNT(*) n, COUNT(DISTINCT ip) ips FROM f2b_bans WHERE "
                                       "ts>=? AND ts<? AND country!='' GROUP BY country ORDER BY n DESC LIMIT ?", p),
            "repeat": self.db.query("SELECT ip key, COUNT(*) n, MAX(bancount) maxcount, MAX(country) country FROM "
                                    "f2b_bans WHERE ts>=? AND ts<? GROUP BY ip HAVING n>1 ORDER BY n DESC LIMIT ?", p),
            "durations": self.db.query(
                "SELECT CASE WHEN bantime<0 THEN 'навсегда' WHEN bantime<=600 THEN '≤10 мин' WHEN bantime<=3600 "
                "THEN '≤1 ч' WHEN bantime<=86400 THEN '≤1 сут' WHEN bantime<=604800 THEN '≤1 нед' ELSE '>1 нед' END "
                "key, COUNT(*) n FROM f2b_bans WHERE ts>=? AND ts<? GROUP BY key ORDER BY MIN(bantime)", (start, end)),
            "heatmap": self.db.query("SELECT CAST(strftime('%w', ts, 'unixepoch', 'localtime') AS INTEGER) dow, "
                                     "CAST(strftime('%H', ts, 'unixepoch', 'localtime') AS INTEGER) hour, COUNT(*) n "
                                     "FROM f2b_bans WHERE ts>=? AND ts<? GROUP BY dow, hour", (start, end)),
            "total": self.db.scalar("SELECT COUNT(*) FROM f2b_bans WHERE ts>=? AND ts<?", (start, end)) or 0,
            "unique": self.db.scalar("SELECT COUNT(DISTINCT ip) FROM f2b_bans WHERE ts>=? AND ts<?", (start, end)) or 0,
        }

    def history(self, start: float, end: float, jail: str = "", ip: str = "", limit: int = 500) -> List[Dict[str, Any]]:
        where, params = ["ts>=?", "ts<?"], [start, end]
        if jail:
            where.append("jail=?")
            params.append(jail)
        if ip:
            where.append("ip=?")
            params.append(ip)
        params.append(limit)
        rows = self.db.query(f"SELECT * FROM f2b_bans WHERE {' AND '.join(where)} ORDER BY ts DESC LIMIT ?", params)
        for r in rows:
            r["matches"] = json.loads(r["matches"]) if r.get("matches") else []
        return rows

    async def run(self) -> None:
        last_status = last_clean = 0.0
        while True:
            try:
                now = time.time()
                if self.installed():
                    await asyncio.to_thread(self.sync_history)
                    if now - last_status >= 60:
                        last_status = now
                        await asyncio.to_thread(self.sample_status)
                if now - last_clean > 3600:
                    last_clean = now
                    self.cleanup()
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("fail2ban")
            await asyncio.sleep(20)

    def start_loop(self) -> None:
        self.task = asyncio.get_running_loop().create_task(self.run(), name="fail2ban")


def _short(text: str, n: int = 3000) -> str:
    text = (text or "").strip()
    return text if len(text) <= n else "…" + text[-n:]
