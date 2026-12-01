"""Правила Suricata: разбор, категории и профили, загрузка и распаковка источников, индекс правил.

Отдельный модуль ради размера ids.py; всё отсюда доступно и как ``ids.<имя>``.
"""
from __future__ import annotations

import io
import os
import re
import shutil
import socket
import sqlite3
import tarfile
import urllib.error
import urllib.request
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from .models import IdsSource

MAX_DOWNLOAD = 300 * 1024 * 1024
SEVERITY = {1: "высокая", 2: "средняя", 3: "низкая"}
RULE_RE = re.compile(r"^\s*(#+\s*)?(alert|drop|reject|rejectsrc|rejectdst|rejectboth|pass)\s+(\w[\w-]*)\s+(.*?)\s*"
                     r"\((.*)\)\s*$", re.S)
ET_CATEGORIES = {
    "ATTACK_RESPONSE": "Ответы скомпрометированных систем", "COINMINER": "Майнеры", "CURRENT_EVENTS": "Текущие кампании",
    "DNS": "DNS", "DOS": "Отказ в обслуживании", "EXPLOIT": "Эксплойты", "EXPLOIT_KIT": "Наборы эксплойтов",
    "FTP": "FTP", "GAMES": "Игры", "HUNTING": "Охота за угрозами", "ICMP": "ICMP", "IMAP": "IMAP",
    "INAPPROPRIATE": "Нежелательный контент", "INFO": "Информационные", "JA3": "Отпечатки TLS (JA3)",
    "MALWARE": "Вредоносное ПО", "MISC": "Разное", "MOBILE_MALWARE": "Мобильные вредоносы", "NETBIOS": "NetBIOS",
    "P2P": "P2P", "PHISHING": "Фишинг", "POLICY": "Нарушения политики", "POP3": "POP3", "RPC": "RPC",
    "SCADA": "Промышленные системы", "SCAN": "Сканирование", "SHELLCODE": "Шелл-код", "SMTP": "SMTP",
    "SNMP": "SNMP", "SQL": "SQL", "TELNET": "Telnet", "TFTP": "TFTP", "USER_AGENTS": "Подозрительные User-Agent",
    "VOIP": "VoIP", "WEB_CLIENT": "Атаки на браузеры", "WEB_SERVER": "Атаки на веб-серверы",
    "WEB_SPECIFIC_APPS": "Атаки на веб-приложения", "WORM": "Черви", "TOR": "Tor", "COMPROMISED": "Скомпрометированные",
    "CIARMY": "CI Army", "DROP": "Spamhaus DROP", "DSHIELD": "DShield", "BOTCC": "Ботнеты (C&C)",
    "CHAT": "Мессенджеры", "DELETED": "Удалённые", "RETIRED": "Устаревшие", "ADWARE_PUP": "Рекламное ПО",
    "3CORESEC": "3CORESec", "ATTACK": "Атаки", "DECODER_EVENTS": "События декодера Suricata", "LOCAL": "Свои правила",
}



NOISY_CATEGORIES = {"INFO", "POLICY", "HUNTING", "GAMES", "CHAT", "P2P", "INAPPROPRIATE", "USER_AGENTS", "MISC",
                    "DNS", "ICMP", "TOR", "JA3", "DECODER_EVENTS"}
_NOT_WEB = {"GAMES", "CHAT", "P2P", "INAPPROPRIATE", "MOBILE_MALWARE", "WEB_CLIENT", "ADWARE_PUP", "SCADA", "VOIP",
            "TFTP", "NETBIOS", "IMAP", "POP3", "DELETED", "RETIRED", "EXPLOIT_KIT", "PHISHING"}
_ALWAYS_DROP = {"WEB_SERVER", "WEB_SPECIFIC_APPS", "EXPLOIT", "SHELLCODE", "ATTACK_RESPONSE", "COMPROMISED", "CIARMY",
                "DROP", "DSHIELD", "BOTCC", "WORM", "COINMINER"}
PROFILES: Dict[str, Dict[str, Any]] = {
    "web": {"title": "Веб-сервер", "description":
            "Атаки на веб-серверы и приложения, эксплойты, сканеры, ботнеты. Выключены категории для рабочих "
            "станций и других служб: браузеры, игры, мессенджеры, P2P, почтовые протоколы, VoIP, SCADA, "
            "информационные и «охота за угрозами». В IPS блокируются атаки на веб и известные плохие адреса.",
            "disable": _NOT_WEB | {"INFO", "POLICY", "HUNTING"}, "drop": _ALWAYS_DROP,
            "set": {"drop_severity": 0, "autoban_severity": 1, "autoban_count": 3, "notify_severity": 1}},
    "quiet": {"title": "Минимальный шум", "description":
              "Только то, что почти всегда — настоящая атака: эксплойты, шелл-код, вредоносы, ботнеты, атаки на "
              "веб. Выключены сканирование, ICMP, DNS, Tor, JA3, User-Agent и всё информационное. Подходит для "
              "нагруженных серверов: меньше событий и нагрузки на процессор.",
              "disable": _NOT_WEB | NOISY_CATEGORIES | {"SCAN", "CURRENT_EVENTS", "SMTP", "SNMP", "TELNET", "FTP",
                                                        "RPC", "SQL"},
              "drop": _ALWAYS_DROP,
              "set": {"drop_severity": 0, "autoban_severity": 1, "autoban_count": 5, "notify_severity": 1}},
    "max": {"title": "Максимальная защита", "description":
            "Все категории, кроме устаревших; дополнительно источники abuse.ch (C&C-сертификаты и раздача "
            "вредоносов). В IPS блокируется всё высокой важности, автоблокировка — после трёх срабатываний высокой и "
            "средней важности. Больше событий и ложных срабатываний — следите за вкладкой «Шум».",
            "disable": {"DELETED", "RETIRED"}, "drop": _ALWAYS_DROP | {"SCAN", "EXPLOIT_KIT", "MALWARE", "PHISHING"},
            "sources_on": ("abuse.ch/sslbl-blacklist", "abuse.ch/urlhaus"),
            "set": {"drop_severity": 1, "autoban_severity": 2, "autoban_count": 3, "notify_severity": 1}},
}


# =============================================================================
#  Разбор правил
# =============================================================================
def _opt(body: str, name: str) -> Optional[str]:
    m = re.search(rf"(?:^|;)\s*{name}\s*:\s*((?:[^;\\]|\\.)*);", body)
    return m.group(1).strip() if m else None


def parse_rule(line: str) -> Optional[Dict[str, Any]]:
    m = RULE_RE.match(line)
    if not m:
        return None
    body = m.group(5)
    sid = _opt(body, "sid")
    if not sid or not sid.isdigit():
        return None
    msg = _opt(body, "msg") or ""
    if msg.startswith('"') and msg.endswith('"'):
        msg = msg[1:-1]
    msg = msg.replace('\\"', '"').replace("\\;", ";").replace("\\\\", "\\")
    meta = _opt(body, "metadata") or ""
    md: Dict[str, List[str]] = defaultdict(list)
    for part in meta.split(","):
        kv = part.strip().split(None, 1)
        if len(kv) == 2:
            md[kv[0].lower()].append(kv[1].strip())
    cves = sorted({c.strip().upper() if c.upper().startswith("CVE") else "CVE-" + c.strip()
                   for c in re.findall(r"reference\s*:\s*cve\s*,\s*([^;]+);", body, re.I)})
    for c in md.get("cve", []):  # в метаданных ET — «CVE_2021_44228»
        c = c.upper().replace("_", "-")
        if c.startswith("CVE") and c not in cves:
            cves.append(c)
    prio = _opt(body, "priority")
    return {"sid": int(sid), "gid": int(_opt(body, "gid") or 1), "rev": int(_opt(body, "rev") or 1),
            "enabled": not m.group(1), "action": m.group(2), "proto": m.group(3), "msg": msg[:500],
            "classtype": (_opt(body, "classtype") or "").strip(), "priority": int(prio) if prio and prio.isdigit() else None,
            "signature_severity": (md.get("signature_severity") or [""])[0],
            "mitre": ", ".join(sorted(set(md.get("mitre_tactic_name", []))))[:200],
            "created": (md.get("created_at") or [""])[0], "updated": (md.get("updated_at") or [""])[0],
            "cve": ", ".join(cves)[:300], "raw": re.sub(r"^#+\s*", "", line.strip())}


SIG_SEVERITY = {"critical": 1, "major": 1, "minor": 2, "informational": 3, "audit": 3, "info": 3}


def effective_severity(suricata_sev: Optional[int], signature_severity: Any = "") -> int:
    """Важность для панели: метка signature_severity авторов правил (ET, Stamus — Critical/Major/Minor/Informational)
    точнее приоритета классификации Suricata (у «policy-violation» он 1, хотя это обычно просто curl или Telegram)."""
    if isinstance(signature_severity, list):
        signature_severity = signature_severity[0] if signature_severity else ""
    lvl = SIG_SEVERITY.get(str(signature_severity or "").strip().lower())
    if lvl:
        return lvl
    try:
        return min(3, max(1, int(suricata_sev or 3)))
    except (TypeError, ValueError):
        return 3


def iter_rules(text: str) -> Iterable[str]:
    """Строки правил с учётом переноса «\\» в конце строки."""
    buf = ""
    for ln in text.splitlines():
        if ln.rstrip().endswith("\\"):
            buf += ln.rstrip()[:-1] + " "
            continue
        yield buf + ln
        buf = ""
    if buf:
        yield buf


def parse_classification(text: str) -> Dict[str, Tuple[str, int]]:
    out = {}
    for m in re.finditer(r"^\s*config classification:\s*([^,]+),([^,]*),\s*(\d+)", text, re.M):
        out[m.group(1).strip()] = (m.group(2).strip(), int(m.group(3)))
    return out


def category_of(file: str, msg: str) -> str:
    m = re.match(r"^(?:ET|ETPRO|GPL)\s+([A-Z0-9_]+)\b", msg)
    if m:
        return m.group(1)
    m = re.match(r"^([A-Z][A-Z0-9_]{2,})\s+\[", msg)  # «ATTACK [PTsecurity] …», «MALWARE [PTsecurity] …»
    if m:
        return m.group(1)
    stem = re.sub(r"[-_.]?rules$", "", Path(file).stem, flags=re.I)
    stem = re.sub(r"^(emerging|stamus|etn)[-_]", "", stem)
    return stem.upper().replace("-", "_")[:60] or "OTHER"



# =============================================================================
#  Источники: загрузка и распаковка
# =============================================================================
def source_url(src: IdsSource, version: str) -> str:
    v = version or "7.0.3"
    return src.url.replace("%(version)s", v).replace("%(secret)s", src.secret or "")


def _safe_members(tf: tarfile.TarFile) -> Iterable[Tuple[str, bytes]]:
    total = 0
    for m in tf.getmembers():
        if not m.isfile():
            continue
        name = os.path.basename(m.name)
        if not (name.endswith(".rules") or name in ("classification.config", "reference.config")):
            continue
        if not re.fullmatch(r"[A-Za-z0-9_.\-]{1,120}", name):
            continue
        total += m.size
        if total > MAX_DOWNLOAD:
            raise ValueError("архив правил слишком большой")
        f = tf.extractfile(m)
        if f:
            yield name, f.read()


def extract(blob: bytes, url: str, dest: Path) -> int:
    """Архив .tar.gz или одиночный файл правил → dest/*.rules. Возвращает число файлов."""
    tmp = dest.with_name(dest.name + ".new")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    n = 0
    if blob[:2] == b"\x1f\x8b" or url.endswith((".tar.gz", ".tgz")):
        try:
            with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tf:
                for name, data in _safe_members(tf):
                    (tmp / name).write_bytes(data)
                    n += 1
        except (tarfile.TarError, OSError, EOFError) as e:
            shutil.rmtree(tmp, ignore_errors=True)
            raise ValueError(f"архив не читается: {e}") from None
    else:
        text = blob.decode("utf-8", "replace")
        if not re.search(r"^\s*#?\s*(alert|drop|reject|pass)\s", text, re.M):
            shutil.rmtree(tmp, ignore_errors=True)
            raise ValueError("в файле нет правил Suricata")
        name = re.sub(r"[^A-Za-z0-9_.\-]", "_", os.path.basename(url.split("?")[0]) or "rules.rules")
        if not name.endswith(".rules"):
            name += ".rules"
        (tmp / name).write_bytes(blob)
        n = 1
    if not n:
        shutil.rmtree(tmp, ignore_errors=True)
        raise ValueError("в архиве нет файлов .rules")
    shutil.rmtree(dest, ignore_errors=True)
    tmp.rename(dest)
    return n


def fetch(url: str, etag: str = "", timeout: float = 120) -> Tuple[Optional[bytes], str]:
    """Скачать; (None, etag) — не изменилось."""
    if url.startswith("file://"):
        p = Path(url[7:])
        if p.is_dir():
            raise ValueError("каталог — укажите файл")
        with p.open("rb") as f:
            data = f.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise ValueError("файл слишком большой")
        return data, ""
    req = urllib.request.Request(url, headers={"User-Agent": "NginxManager-IDS/1.0"})
    if etag:
        req.add_header("If-None-Match", etag)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — адрес задаёт администратор
            data = r.read(MAX_DOWNLOAD + 1)
            if len(data) > MAX_DOWNLOAD:
                raise ValueError("ответ больше 300 МБ")
            return data, r.headers.get("ETag", "") or ""
    except urllib.error.HTTPError as e:
        if e.code == 304:
            return None, etag
        raise ValueError(f"сервер ответил {e.code} {e.reason}") from None
    except urllib.error.URLError as e:
        raise ValueError(f"нет связи с сервером: {e.reason}") from None
    except socket.timeout:
        raise ValueError("сервер не ответил вовремя") from None


# =============================================================================
#  Индекс правил (отдельная база — 50 000+ правил не раздувают основную базу и её копии)
# =============================================================================
class RulesDB:
    def __init__(self, path: Path) -> None:
        self.path = path
        con = self.conn()
        con.executescript("""
            CREATE TABLE IF NOT EXISTS rules (
                sid INTEGER PRIMARY KEY, gid INTEGER, rev INTEGER, action TEXT, proto TEXT, msg TEXT,
                classtype TEXT, severity INTEGER, category TEXT, source TEXT, file TEXT, enabled INTEGER,
                default_enabled INTEGER, final_action TEXT, cve TEXT, mitre TEXT, created TEXT, updated TEXT,
                raw TEXT, broken INTEGER NOT NULL DEFAULT 0
            );
            CREATE INDEX IF NOT EXISTS rules_cat ON rules(category);
            CREATE INDEX IF NOT EXISTS rules_src ON rules(source);
        """)
        con.close()

    def conn(self) -> sqlite3.Connection:
        con = sqlite3.connect(str(self.path), timeout=30)
        con.row_factory = sqlite3.Row
        return con

    def replace_all(self, rows: List[Tuple]) -> None:
        con = self.conn()
        with con:
            con.execute("DELETE FROM rules")
            con.executemany("INSERT OR REPLACE INTO rules(sid, gid, rev, action, proto, msg, classtype, severity, "
                            "category, source, file, enabled, default_enabled, final_action, cve, mitre, created, "
                            "updated, raw, broken) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        con.close()

    def query(self, sql: str, params: Sequence[Any] = ()) -> List[Dict[str, Any]]:
        con = self.conn()
        try:
            return [dict(r) for r in con.execute(sql, params).fetchall()]
        finally:
            con.close()
