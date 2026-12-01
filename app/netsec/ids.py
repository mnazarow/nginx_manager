"""IDS/IPS на Suricata.

* Конфигурация: ``/etc/suricata/nginx-manager.yaml`` подключает системный suricata.yaml и заменяет только свои
  разделы (сети, правила, журналы, захват трафика) — тонкая настройка администратора сохраняется.
* Правила панель скачивает сама из источников (ET Open и другие бесплатные наборы, свои адреса, загруженные файлы,
  свои правила), объединяет, применяет выключения и «блокировать», проверяет ``suricata -T`` и перечитывает
  правила без перезапуска. Обновление — по расписанию.
* IPS: трафик направляется в Suricata очередью NFQUEUE из таблицы защиты брандмауэра (с обходом при остановке).
* События (eve.json): срабатывания, статистика движка → журнал, графики, аналитика, автоблокировка атакующих.
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socket
import sqlite3
import tarfile
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..config import settings
from ..utils import atomic_write, has_systemd, run, which
from .models import IdsSettings, IdsSource, ports_list

log = logging.getLogger("nm.ids")

KV = "ids_settings"
SYS_CONF = Path("/etc/suricata/suricata.yaml")
OUR_CONF = Path("/etc/suricata/nginx-manager.yaml")
DROPIN = Path("/etc/systemd/system/suricata.service.d/nginx-manager.conf")
LOG_DIR = Path("/var/log/suricata")
PIDFILE = Path("/run/suricata.pid")
SOCKET = Path("/run/suricata-command.socket")
BUILTIN_RULE_DIRS = ["/etc/suricata/rules", "/usr/share/suricata/rules"]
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


EVENT_TYPE_RE = re.compile(r'"event_type"\s*:\s*"([a-z_]+)"')
INGEST_TYPES = {"alert", "stats", "drop", "tls", "dns", "anomaly"}
TRAFFIC_KEYS_PER_HOUR = 3000
TRAFFIC_KINDS = {"ja3": "Отпечатки TLS-клиентов (JA3)", "sni": "Запрошенные имена (SNI)",
                 "tls_out": "Исходящие TLS-соединения сервера", "dns": "DNS-запросы сервера",
                 "nxdomain": "Несуществующие домены (NXDOMAIN)", "anomaly": "Аномалии протоколов"}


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


def data_dir() -> Path:
    d = settings.data_dir / "ids"
    d.mkdir(parents=True, exist_ok=True)
    return d


def rules_dir() -> Path:
    d = data_dir() / "rules"
    d.mkdir(parents=True, exist_ok=True)
    return d


def merged_path() -> Path:
    return rules_dir() / "nginx-manager.rules"


def local_rules_path() -> Path:
    return data_dir() / "local.rules"


def threshold_path() -> Path:
    return data_dir() / "threshold.config"


LOGROTATE = Path("/etc/logrotate.d/nginx-manager-suricata")


def eve_dir() -> Path:
    """Свой подкаталог: системный logrotate Suricata (/var/log/suricata/*.json) его не трогает — у панели свой,
    с ограничением размера."""
    return LOG_DIR / "nginx-manager"


def eve_path() -> Path:
    return eve_dir() / "eve.json"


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
def suricata_version() -> str:
    if not which("suricata"):
        return ""
    code, out = run(["suricata", "-V"], timeout=20)
    m = re.search(r"version\s+(\d+\.\d+(?:\.\d+)?)", out)
    return m.group(1) if m else ""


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


# =============================================================================
#  Сервис
# =============================================================================
class IdsService:
    def __init__(self, app) -> None:
        self.app = app
        self.db = app.db
        self.rules_db = RulesDB(data_dir() / "rules.db")
        self.task: Optional[asyncio.Task] = None
        self.tailer = None
        self._update_lock: Optional[asyncio.Lock] = None  # создаётся в цикле событий (Python 3.9)
        self.update_state: Dict[str, Any] = self.db.kv_get("ids_update_state", {}) or {}
        self.minute: Counter = Counter()
        self.alert_totals: Counter = Counter()  # (важность, действие) с запуска панели — для /metrics
        self.traffic: Dict[Tuple[int, str, str], List[Any]] = {}  # (час, вид, ключ) → [число, пример]
        self.traffic_keys: Counter = Counter()  # (час, вид) → разных ключей (ограничение памяти и базы)
        self.src_minute: Dict[Tuple[int, str], List[Any]] = {}
        self.alert_rows: List[Tuple] = []
        self.perf: Dict[str, Any] = {}
        self.perf_prev: Dict[str, float] = {}
        self.autoban_hits: Dict[str, List[float]] = defaultdict(list)
        self.notified: Dict[int, float] = {}
        self.class_map: Dict[str, Tuple[str, int]] = {}
        self._ips_supported: Optional[bool] = None

    @property
    def update_lock(self) -> asyncio.Lock:
        if self._update_lock is None:
            self._update_lock = asyncio.Lock()
        return self._update_lock

    # ---------------------------------------------------------------- настройки
    def settings(self) -> IdsSettings:
        return IdsSettings.model_validate(self.db.kv_get(KV, {}) or {})

    def save(self, cfg: IdsSettings) -> None:
        self.db.kv_set(KV, cfg.model_dump())

    # ---------------------------------------------------------------- окружение
    def installed(self) -> bool:
        return bool(which("suricata"))

    def pid(self) -> Optional[int]:
        try:
            pid = int(PIDFILE.read_text().strip())
            os.kill(pid, 0)
            return pid
        except (OSError, ValueError):
            pass
        code, out = run(["pidof", "suricata"], timeout=10) if which("pidof") else (1, "")
        if code == 0 and out.strip():
            return int(out.split()[0])
        return None

    def pids(self) -> List[int]:
        """Все процессы Suricata (если когда-то запустилось два экземпляра — остановить оба)."""
        out: List[int] = []
        try:
            pid = int(PIDFILE.read_text().strip())
            os.kill(pid, 0)
            out.append(pid)
        except (OSError, ValueError):
            pass
        code, text = run(["pidof", "suricata"], timeout=10) if which("pidof") else (1, "")
        if code == 0:
            out += [int(x) for x in text.split() if x.isdigit() and int(x) not in out]
        return out

    def running(self) -> bool:
        return self.pid() is not None

    def build_info(self) -> Dict[str, bool]:
        if not self.installed():
            return {"af_packet": False, "nfqueue": False}
        code, out = run(["suricata", "--build-info"], timeout=20)
        return {"af_packet": bool(re.search(r"AF_PACKET support:\s+yes", out)),
                "nfqueue": bool(re.search(r"NFQueue support:\s+yes", out))}

    def ips_supported(self) -> bool:
        """Есть ли в ядре очередь NFQUEUE для nftables (проверка без изменения правил)."""
        if self._ips_supported is None:
            if not which("nft"):
                self._ips_supported = False
            else:
                path = data_dir() / "queue-check.nft"
                atomic_write(path, "table inet nm_qcheck {\n chain c {\n  type filter hook input priority 100; policy "
                                   "accept;\n  meta l4proto tcp tcp dport 1 queue num 0 bypass\n }\n}\n", 0o600)
                code, _ = run(["nft", "-c", "-f", str(path)], timeout=20)
                self._ips_supported = code == 0
        return self._ips_supported

    @staticmethod
    def default_iface() -> str:
        code, out = run(["ip", "-o", "route", "show", "default"], timeout=10) if which("ip") else (1, "")
        m = re.search(r"\bdev\s+(\S+)", out or "")
        return m.group(1) if m else "eth0"

    @staticmethod
    def server_addresses() -> List[str]:
        code, out = run(["ip", "-o", "addr"], timeout=10) if which("ip") else (1, "")
        out_nets = []
        for m in re.finditer(r"\binet6?\s+(\S+)", out or ""):
            try:
                iface = ipaddress.ip_interface(m.group(1))
            except ValueError:
                continue
            if iface.ip.is_loopback or iface.ip.is_link_local:
                continue
            out_nets.append(str(iface.ip))
        return out_nets

    def home_nets(self) -> List[Any]:
        """Свои сети (HOME_NET и адреса сервера) — для определения атакующей стороны; кэш на минуту."""
        ts, nets = getattr(self, "_home_cache", (0.0, []))
        if time.time() - ts > 60:
            nets = []
            for n in self.home_net(self.settings()) + self.server_addresses():
                try:
                    nets.append(ipaddress.ip_network(n, strict=False))
                except ValueError:
                    pass
            self._home_cache = (time.time(), nets)
        return nets

    def home_net(self, cfg: IdsSettings) -> List[str]:
        if cfg.home_net:
            return cfg.home_net
        nets = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]
        for a in self.server_addresses():
            if not any(ipaddress.ip_address(a) in ipaddress.ip_network(n) for n in nets if ":" not in a):
                nets.append(a)
        return nets

    # ---------------------------------------------------------------- конфигурация Suricata
    def render_config(self, cfg: IdsSettings) -> str:
        home = ",".join(self.home_net(cfg))
        iface = cfg.interface or self.default_iface()
        blocks: List[Tuple[str, Dict[str, str]]] = [("alert", {"tagged-packets": "no", "metadata": "yes"})]
        if cfg.mode == "ips":
            blocks.append(("drop", {"alerts": "yes"}))
        blocks.append(("stats", {"totals": "yes", "threads": "no", "deltas": "yes"}))
        for t in cfg.eve_types:
            blocks.append((t, {"http": {"extended": "yes"}, "tls": {"extended": "yes"},
                               "anomaly": {"enabled": "yes"}}.get(t, {})))
        eve_types = []
        for name, opts in blocks:  # список под «types:» — с отступом глубже ключа (8 пробелов)
            if opts:
                eve_types.append(f"        - {name}:\n" + "\n".join(f"            {k}: {v}" for k, v in opts.items()))
            else:
                eve_types.append(f"        - {name}")
        L = ["%YAML 1.1", "---", "# Nginx Manager: настройки Suricata. Файл пишет панель (раздел «IDS/IPS»); остальные",
             "# параметры берутся из подключённого suricata.yaml.", f"include: {SYS_CONF}", "",
             "vars:", "  address-groups:", f'    HOME_NET: "[{home}]"', '    EXTERNAL_NET: "!$HOME_NET"']
        for k in ("HTTP_SERVERS", "SMTP_SERVERS", "SQL_SERVERS", "DNS_SERVERS", "TELNET_SERVERS", "DC_SERVERS",
                  "DNP3_SERVER", "DNP3_CLIENT", "MODBUS_CLIENT", "MODBUS_SERVER", "ENIP_CLIENT", "ENIP_SERVER"):
            L.append(f'    {k}: "$HOME_NET"')
        L += ['    AIM_SERVERS: "$EXTERNAL_NET"', "  port-groups:", '    HTTP_PORTS: "[80,443,8080,8443]"',
              '    SHELLCODE_PORTS: "!80"', "    ORACLE_PORTS: 1521", "    SSH_PORTS: 22", "    DNP3_PORTS: 20000",
              "    MODBUS_PORTS: 502", '    FILE_DATA_PORTS: "[$HTTP_PORTS,110,143]"', "    FTP_PORTS: 21",
              "    GENEVE_PORTS: 6081", "    VXLAN_PORTS: 4789", "    TEREDO_PORTS: 3544", "",
              f"default-rule-path: {rules_dir()}", "rule-files:", "  - nginx-manager.rules",
              f"classification-file: {rules_dir() / 'classification.config'}",
              f"reference-config-file: {rules_dir() / 'reference.config'}",
              f"threshold-file: {threshold_path()}", f"default-log-dir: {LOG_DIR}/", "",
              "stats:", "  enabled: yes", "  interval: 30", "",
              "outputs:", "  - fast:", "      enabled: no", "  - eve-log:", "      enabled: yes",
              "      filetype: regular", "      filename: nginx-manager/eve.json", "      community-id: yes",
              "      types:"]
        L += [t for t in eve_types if t]
        L += ["", "af-packet:", f"  - interface: {iface}", "    cluster-id: 99", "    cluster-type: cluster_flow",
              "    defrag: yes", "    use-mmap: yes", "  - interface: default", "",
              "nfq:", "  mode: accept", f"  fail-open: {'yes' if cfg.fail_open else 'no'}", "",
              "detect:", f"  profile: {cfg.detect_profile}", "  custom-values:", "    toclient-groups: 3",
              "    toserver-groups: 25", "  sgh-mpm-context: auto", "  inspection-recursion-limit: 3000", "",
              "unix-command:", "  enabled: yes", f"  filename: {SOCKET}", ""]
        if cfg.runmode != "auto":
            L.append(f"runmode: {cfg.runmode}")
        return "\n".join(L) + "\n"

    def run_args(self, cfg: IdsSettings) -> List[str]:
        args = ["-c", str(OUR_CONF), "--pidfile", str(PIDFILE)]
        if cfg.mode == "ips":
            for q in range(cfg.queues):
                args += ["-q", str(q)]
        else:
            args += [f"--af-packet={cfg.interface or self.default_iface()}"]
        if "tls" in cfg.eve_types:  # отпечатки JA3/JA3S для вкладки «Трафик» (по умолчанию — только если их ждут правила)
            args += ["--set", "app-layer.protocols.tls.ja3-fingerprints=yes"]
        return args

    def write_logrotate(self, cfg: IdsSettings) -> None:
        eve_dir().mkdir(parents=True, exist_ok=True)
        text = (f"# Nginx Manager: журнал событий Suricata для панели (раздел «IDS/IPS → Настройки → Журналы»)\n"
                f"{eve_dir()}/*.json {{\n    daily\n    maxsize {cfg.eve_max_mb}M\n    rotate {cfg.eve_rotate}\n"
                "    missingok\n    notifempty\n    compress\n    delaycompress\n    copytruncate\n}\n")
        if not LOGROTATE.parent.is_dir():
            return
        if not LOGROTATE.exists() or LOGROTATE.read_text() != text:
            atomic_write(LOGROTATE, text, 0o644)

    def rotate_if_big(self) -> bool:
        """eve.json больше предела — ротировать сейчас (logrotate -f или своими силами)."""
        cfg = self.settings()
        p = eve_path()
        try:
            size = p.stat().st_size
        except OSError:
            return False
        if size < cfg.eve_max_mb * 1024 * 1024:
            return False
        if which("logrotate") and LOGROTATE.exists():
            code, out = run(["logrotate", "-f", str(LOGROTATE)], timeout=600)
            if code == 0:
                return True
            log.warning("logrotate eve.json: %s", out[-300:])
        # без logrotate: старый файл — eve.json.1, Suricata открывает новый
        old = p.with_name(p.name + ".1")
        old.unlink(missing_ok=True)
        os.replace(p, old)
        if self.command("reopen-log-files") is None and self.pid():
            os.kill(self.pid(), signal.SIGHUP)
        return True

    def write_dropin(self, cfg: IdsSettings) -> bool:
        if not has_systemd() or not os.path.isdir("/etc/systemd/system"):
            return False
        binary = which("suricata") or "/usr/bin/suricata"
        text = ("# Nginx Manager: запуск Suricata с настройками панели\n[Service]\nType=simple\nPIDFile=\n"
                "ExecStartPre=\nExecStart=\n"
                f"ExecStartPre=/bin/rm -f {PIDFILE}\n"
                f"ExecStart={binary} {' '.join(self.run_args(cfg))}\n"
                "ExecReload=\nExecReload=/bin/kill -USR2 $MAINPID\nExecStop=\nRestart=on-failure\nRestartSec=5\n")
        DROPIN.parent.mkdir(parents=True, exist_ok=True)
        if DROPIN.exists() and DROPIN.read_text() == text:
            return False
        atomic_write(DROPIN, text, 0o644)
        run(["systemctl", "daemon-reload"], timeout=60)
        return True

    def test_config(self) -> Tuple[bool, str]:
        tmp_log = data_dir() / "test-log"
        tmp_log.mkdir(exist_ok=True)
        code, out = run(["suricata", "-T", "-c", str(OUR_CONF), "-l", str(tmp_log)], timeout=600)
        return code == 0, out

    def start(self, cfg: IdsSettings) -> Tuple[bool, str]:
        if has_systemd():
            self.write_dropin(cfg)
            code, out = run(["systemctl", "enable", "--now", "suricata"], timeout=120)
            if code == 0 and not self.running():
                code, out = run(["systemctl", "restart", "suricata"], timeout=120)
            return code == 0, out
        if self.running():  # без systemd второй запуск дал бы два экземпляра, и каждое событие записалось бы дважды
            return True, "Suricata уже запущена"
        PIDFILE.unlink(missing_ok=True)
        code, out = run(["suricata", "-D", *self.run_args(cfg)], timeout=120)
        return code == 0, out

    def stop(self) -> Tuple[bool, str]:
        if has_systemd():
            code, out = run(["systemctl", "stop", "suricata"], timeout=120)
            return code == 0, out
        pids = self.pids()
        for pid in pids:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError as e:
                return False, str(e)
        if pids:
            for _ in range(50):
                if not self.running():
                    break
                time.sleep(0.2)
        return True, ""

    def restart(self, cfg: IdsSettings) -> Tuple[bool, str]:
        if has_systemd():
            self.write_dropin(cfg)
            code, out = run(["systemctl", "restart", "suricata"], timeout=180)
            return code == 0, out
        self.stop()
        return self.start(cfg)

    def reload_rules(self) -> Tuple[bool, str]:
        if not self.running():
            return True, "Suricata не запущена — правила загрузятся при запуске"
        res = self.command("reload-rules", timeout=600)
        if res is not None:
            return res.get("return") == "OK", json.dumps(res.get("message"), ensure_ascii=False)
        pid = self.pid()
        if pid:
            os.kill(pid, signal.SIGUSR2)
            return True, "сигнал USR2 отправлен"
        return False, "процесс не найден"

    def command(self, cmd: str, args: Optional[Dict[str, Any]] = None, timeout: float = 30) -> Optional[Dict[str, Any]]:
        """Команда в сокет управления Suricata (как suricatasc)."""
        if not SOCKET.exists():
            return None
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(str(SOCKET))
            s.sendall(json.dumps({"version": "0.2"}).encode())
            _recv_json(s)
            body: Dict[str, Any] = {"command": cmd}
            if args:
                body["arguments"] = args
            s.sendall((json.dumps(body) + "\n").encode())  # команда завершается переводом строки (как в suricatasc)
            return _recv_json(s)
        except (OSError, ValueError):
            return None
        finally:
            s.close()

    # ---------------------------------------------------------------- применение настроек
    def apply_sync(self, cfg: IdsSettings, restart: bool = True) -> Dict[str, Any]:
        if not self.installed():
            raise ValueError("Suricata не установлена — нажмите «Установить» или выполните apt install suricata / "
                             "dnf install suricata")
        warnings = []
        if cfg.mode == "ips":
            if not self.build_info()["nfqueue"]:
                raise ValueError("Эта сборка Suricata без поддержки NFQueue — режим IPS недоступен")
            if not self.ips_supported():
                raise ValueError("В ядре нет очереди NFQUEUE для nftables (модули nfnetlink_queue, nft_queue) — "
                                 "режим IPS недоступен, используйте IDS")
            fw = getattr(self.app, "firewall", None)
            if fw is not None and not fw.settings().enabled:
                warnings.append("Брандмауэр панели выключен: очередь IPS направляется его таблицей защиты — включите "
                                "брандмауэр, иначе трафик не попадёт в Suricata")
        if not merged_path().exists():
            self.build_ruleset(cfg)
        backup = OUR_CONF.read_text() if OUR_CONF.exists() else None
        OUR_CONF.parent.mkdir(parents=True, exist_ok=True)
        self.write_logrotate(cfg)
        atomic_write(OUR_CONF, self.render_config(cfg), 0o644)
        self.write_threshold(cfg)
        ok, out = self.test_config()
        if not ok:
            if backup is not None:
                atomic_write(OUR_CONF, backup, 0o644)
            raise ValueError("Suricata не приняла настройки (suricata -T):\n" + _errors(out))
        if not cfg.enabled:
            self.stop()
            return {"warnings": warnings, "output": "Suricata остановлена"}
        if restart or not self.running():
            ok, out = self.restart(cfg) if self.running() else self.start(cfg)
            if not ok:
                raise ValueError("Suricata не запустилась:\n" + _errors(out))
        return {"warnings": warnings, "output": ""}

    async def apply(self, cfg: IdsSettings, username: str = "system") -> Dict[str, Any]:
        old = self.settings()
        mode_changed = old.mode != cfg.mode or old.queues != cfg.queues or old.enabled != cfg.enabled or \
            old.ips_scope != cfg.ips_scope or old.ips_ports != cfg.ips_ports or old.fail_open != cfg.fail_open
        rules_changed = any(getattr(old, k) != getattr(cfg, k) for k in (
            "disabled_categories", "enabled_sids", "disabled_sids", "drop_sids", "drop_categories", "drop_severity",
            "mode"))
        if rules_changed:
            await asyncio.to_thread(self.build_ruleset, cfg)
        try:
            res = await asyncio.to_thread(self.apply_sync, cfg)
        except ValueError:
            if rules_changed:  # правила — обратно к прежним настройкам (например, IPS недоступен)
                await asyncio.to_thread(self.build_ruleset, old)
            raise
        self.save(cfg)
        if mode_changed and getattr(self.app, "firewall", None):
            await self.app.firewall.resync()
        self.db.event("info", "ids", f"Настройки IDS/IPS применены (режим {cfg.mode.upper()}, "
                      f"{'включена' if cfg.enabled else 'выключена'})", {"user": username})
        return res

    def nft_queue(self) -> Optional[Dict[str, Any]]:
        """Параметры очереди IPS для таблицы защиты брандмауэра (None — IPS выключена)."""
        cfg = self.settings()
        if not (cfg.enabled and cfg.mode == "ips" and self.installed() and self.ips_supported()):
            return None
        return {"queue": 0, "queues": cfg.queues, "fail_open": cfg.fail_open,
                "ports": cfg.ips_ports if cfg.ips_scope == "ports" else ""}

    # ---------------------------------------------------------------- подавления
    def write_threshold(self, cfg: IdsSettings) -> None:
        lines = ["# Nginx Manager: подавления срабатываний (раздел «IDS/IPS → Подавления»)"]
        for s in cfg.suppress:
            if s.track == "none":
                lines.append(f"suppress gen_id 1, sig_id {s.sid}")
            else:
                lines.append(f"suppress gen_id {1 if s.sid else 0}, sig_id {s.sid}, track {s.track}, ip {s.ip}")
        atomic_write(threshold_path(), "\n".join(lines) + "\n", 0o644)

    # ---------------------------------------------------------------- обновление правил
    def source_dir(self, sid: str) -> Path:
        return data_dir() / "sources" / re.sub(r"[^a-z0-9_.\-]", "_", sid.replace("/", "__"))

    def builtin_events_source(self) -> Optional[Path]:
        for d in BUILTIN_RULE_DIRS:
            if os.path.isdir(d) and list(Path(d).glob("*.rules")):
                return Path(d)
        return None

    def update_sources(self, cfg: IdsSettings, only: Optional[str] = None, force: bool = False) -> Dict[str, Any]:
        version = suricata_version()
        st = self.db.kv_get("ids_sources_state", {}) or {}
        results = {}
        for src in cfg.sources:
            if not src.enabled or (only and src.id != only):
                continue
            prev = st.get(src.id, {})
            url = source_url(src, version)
            try:
                blob, etag = fetch(url, "" if force else prev.get("etag", ""))
                if blob is None:
                    prev.update(checked=time.time(), error="")
                    results[src.id] = {"ok": True, "changed": False}
                else:
                    sha = hashlib.sha256(blob).hexdigest()
                    changed = sha != prev.get("sha256")
                    files = extract(blob, url, self.source_dir(src.id))
                    count = sum(1 for p in self.source_dir(src.id).glob("*.rules")
                                for ln in iter_rules(p.read_text(errors="replace")) if RULE_RE.match(ln))
                    prev.update(checked=time.time(), updated=time.time() if changed else prev.get("updated"),
                                etag=etag, sha256=sha, files=files, rules=count, error="", size=len(blob))
                    results[src.id] = {"ok": True, "changed": changed, "rules": count}
            except Exception as e:  # noqa: BLE001
                prev.update(checked=time.time(), error=str(e)[:300])
                results[src.id] = {"ok": False, "error": str(e)[:300]}
            st[src.id] = prev
        self.db.kv_set("ids_sources_state", st)
        return results

    def build_ruleset(self, cfg: IdsSettings) -> Dict[str, Any]:
        """Объединить правила всех источников, применить выключения и «блокировать», записать файл и индекс."""
        broken = set(self.db.kv_get("ids_broken_sids", []) or [])
        files: List[Tuple[str, Path]] = []
        ev = self.builtin_events_source()
        if ev:
            files += [("suricata/events", p) for p in sorted(ev.glob("*.rules"))]
        for src in cfg.sources:
            if src.enabled:
                files += [(src.id, p) for p in sorted(self.source_dir(src.id).glob("*.rules"))]
        if local_rules_path().exists():
            files.append(("local", local_rules_path()))
        classes: Dict[str, Tuple[str, int]] = {}
        refs: List[str] = []
        cls_default = SYS_CONF.parent / "classification.config"
        for p in [cls_default] + [self.source_dir(s.id) / "classification.config" for s in cfg.sources if s.enabled]:
            if p.exists():
                classes.update(parse_classification(p.read_text(errors="replace")))
        for p in [SYS_CONF.parent / "reference.config"] + [self.source_dir(s.id) / "reference.config"
                                                              for s in cfg.sources if s.enabled]:
            if p.exists():
                refs += [ln for ln in p.read_text(errors="replace").splitlines() if ln.startswith("config reference")]
        self.class_map = classes
        rules: Dict[int, Dict[str, Any]] = {}
        dup = 0
        for src_id, path in files:
            for line in iter_rules(path.read_text(errors="replace")):
                r = parse_rule(line)
                if not r:
                    continue
                r["source"], r["file"] = src_id, path.name
                r["category"] = category_of(path.name, r["msg"]) if src_id != "suricata/events" else "DECODER_EVENTS"
                prev = rules.get(r["sid"])
                if prev:
                    dup += 1
                    if prev["rev"] >= r["rev"]:
                        continue
                rules[r["sid"]] = r
        dis_cat, en_sid, dis_sid = set(cfg.disabled_categories), set(cfg.enabled_sids), set(cfg.disabled_sids)
        drop_sid, drop_cat = set(cfg.drop_sids), set(cfg.drop_categories)
        out_lines = ["# Nginx Manager: объединённые правила IDS/IPS. Файл пишет панель."]
        rows = []
        enabled_n = drop_n = 0
        for sid in sorted(rules):
            r = rules[sid]
            sev = effective_severity(r["priority"] or classes.get(r["classtype"], ("", 3))[1] or 3,
                                     r["signature_severity"])
            on = r["enabled"]
            if r["category"] in dis_cat:
                on = False
            if sid in en_sid:
                on = True
            if sid in dis_sid or sid in broken:
                on = False
            action = r["action"]
            if cfg.mode == "ips" and action == "alert" and (sid in drop_sid or r["category"] in drop_cat or
                                                            (cfg.drop_severity and sev <= cfg.drop_severity)):
                action = "drop"
            elif cfg.mode != "ips" and action in ("drop", "reject") and r["source"] != "local":
                action = "alert"  # в режиме IDS нечем блокировать — пусть честно записывает
            raw = r["raw"]
            if action != r["action"]:
                raw = action + raw[len(r["action"]):]
            if on:
                out_lines.append(raw)
                enabled_n += 1
                drop_n += action == "drop"
            rows.append((sid, r["gid"], r["rev"], r["action"], r["proto"], r["msg"], r["classtype"], sev, r["category"],
                         r["source"], r["file"], int(on), int(r["enabled"]), action if on else "", r["cve"], r["mitre"],
                         r["created"], r["updated"], r["raw"], int(sid in broken)))
        atomic_write(merged_path(), "\n".join(out_lines) + "\n", 0o644)
        cls_text = "".join(f"config classification: {k},{v[0]},{v[1]}\n" for k, v in sorted(classes.items()))
        atomic_write(rules_dir() / "classification.config", cls_text or "\n", 0o644)
        atomic_write(rules_dir() / "reference.config", "\n".join(sorted(set(refs))) + "\n", 0o644)
        self.rules_db.replace_all(rows)
        stats = {"total": len(rules), "enabled": enabled_n, "drop": drop_n, "duplicates": dup,
                 "broken": len(broken), "built": time.time()}
        self.db.kv_set("ids_ruleset", stats)
        return stats

    def find_broken(self, test_output: str) -> List[int]:
        """Номера правил, которые не разобрала suricata -T (по номеру строки в объединённом файле)."""
        lines = None
        out: List[int] = []
        for m in re.finditer(r"(?:error parsing signature|Error parsing signature)[^\n]*?(?:at line|line)\s+(\d+)",
                             test_output):
            if lines is None:
                lines = merged_path().read_text(errors="replace").splitlines()
            n = int(m.group(1)) - 1
            if 0 <= n < len(lines):
                sm = re.search(r"\bsid\s*:\s*(\d+)", lines[n])
                if sm:
                    out.append(int(sm.group(1)))
        out += [int(x) for x in re.findall(r"\bsid\s*:\s*(\d+)\s*;[^\n]*\)\"\s*from file", test_output)]
        return sorted(set(out))

    def update_sync(self, force: bool = False, only: Optional[str] = None, user: str = "system",
                    download: bool = True) -> Dict[str, Any]:
        cfg = self.settings()
        t0 = time.time()
        results = self.update_sources(cfg, only=only, force=force) if download else {}
        stats = self.build_ruleset(cfg)
        test_ok, test_out, auto_off = True, "", []
        if self.installed():
            # конфигурация — всегда по текущим настройкам (файл от старой версии мог устареть)
            OUR_CONF.parent.mkdir(parents=True, exist_ok=True)
            self.write_logrotate(cfg)
            atomic_write(OUR_CONF, self.render_config(cfg), 0o644)
            self.write_threshold(cfg)
            test_ok, test_out = self.test_config()
            if not test_ok and cfg.auto_disable_broken:
                broken = self.find_broken(test_out)
                if broken:
                    known = set(self.db.kv_get("ids_broken_sids", []) or [])
                    self.db.kv_set("ids_broken_sids", sorted(known | set(broken)))
                    auto_off = broken
                    stats = self.build_ruleset(cfg)
                    test_ok, test_out = self.test_config()
        reload_ok, reload_out = (self.reload_rules() if test_ok and cfg.enabled else (test_ok, ""))
        state = {"ts": time.time(), "duration": round(time.time() - t0, 1), "sources": results, "stats": stats,
                 "test_ok": test_ok, "test_errors": _errors(test_out) if not test_ok else "",
                 "reloaded": reload_ok and test_ok and cfg.enabled, "auto_disabled": auto_off[:200], "user": user}
        self.update_state = state
        self.db.kv_set("ids_update_state", state)
        failed = [k for k, v in results.items() if not v.get("ok")]
        level = "error" if not test_ok else "warning" if failed else "info"
        msg = (f"Правила IDS/IPS {'обновлены' if download else 'пересобраны'}: включено {stats['enabled']} из "
               f"{stats['total']}"
               + (f", источники с ошибкой: {', '.join(failed)}" if failed else "")
               + (f", отключено неразбираемых: {len(auto_off)}" if auto_off else "")
               + ("" if test_ok else " — Suricata не приняла правила, работают прежние"))
        self.db.event(level, "ids", msg, {"sources": results})
        return state

    async def update(self, force: bool = False, only: Optional[str] = None, user: str = "system",
                     download: bool = True) -> Dict[str, Any]:
        if self.update_lock.locked():
            raise ValueError("Обновление правил уже идёт")
        async with self.update_lock:
            return await asyncio.to_thread(self.update_sync, force, only, user, download)

    def rebuild_later(self, user: str) -> None:
        """Пересобрать правила в фоне (после включения, выключения, «блокировать»): suricata -T может идти минуту."""
        from ..utils import spawn

        async def job() -> None:
            while self.update_lock.locked():
                await asyncio.sleep(1)
            try:
                await self.update(user=user, download=False)
            except Exception as e:  # noqa: BLE001
                self.db.event("error", "ids", f"Не удалось пересобрать правила IDS/IPS: {e}")
        spawn(job(), name="ids-rebuild")

    def update_due(self) -> bool:
        cfg = self.settings()
        if not cfg.enabled or not cfg.update_hours:
            return False
        last = (self.update_state or {}).get("ts", 0)
        return time.time() - last > cfg.update_hours * 3600

    def save_local_rules(self, text: str) -> int:
        n = 0
        for ln in iter_rules(text):
            if not ln.strip() or ln.lstrip().startswith("#"):
                continue
            r = parse_rule(ln)
            if not r:
                raise ValueError(f"Не похоже на правило Suricata: «{ln[:80]}»")
            if r["sid"] < 1000000 and not (1000000 <= r["sid"] < 2000000):
                pass
            n += 1
        atomic_write(local_rules_path(), text.strip() + "\n" if text.strip() else "", 0o644)
        return n

    def add_upload(self, name: str, blob: bytes) -> str:
        sid = "upload/" + re.sub(r"[^a-z0-9_.\-]", "-", name.lower())[:40].strip("-.") or "upload/rules"
        extract(blob, name, self.source_dir(sid))
        return sid

    # ---------------------------------------------------------------- каталог правил
    def rules(self, q: str = "", category: str = "", source: str = "", state: str = "", severity: int = 0,
              sort: str = "severity", limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        where, params = ["1"], []
        if q:
            if q.strip().isdigit():
                where.append("sid=?")
                params.append(int(q))
            else:
                like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
                where.append("(msg LIKE ? ESCAPE '\\' OR cve LIKE ? ESCAPE '\\' OR classtype LIKE ? ESCAPE '\\')")
                params += [like, like, like]
        if category:
            where.append("category=?")
            params.append(category)
        if source:
            where.append("source=?")
            params.append(source)
        if state == "on":
            where.append("enabled=1")
        elif state == "off":
            where.append("enabled=0")
        elif state == "drop":
            where.append("final_action='drop'")
        elif state == "broken":
            where.append("broken=1")
        elif state == "changed":
            where.append("enabled!=default_enabled")
        if severity:
            where.append("severity=?")
            params.append(severity)
        order = {"sid": "sid", "msg": "msg", "severity": "enabled DESC, severity, source='suricata/events', sid",
                 "updated": "updated DESC, sid"}.get(sort, "sid")
        w = " AND ".join(where)
        total = self.rules_db.query(f"SELECT COUNT(*) n FROM rules WHERE {w}", params)[0]["n"]
        rows = self.rules_db.query(f"SELECT sid, rev, action, proto, msg, classtype, severity, category, source, "
                                   f"enabled, default_enabled, final_action, cve, mitre, updated, broken FROM rules "
                                   f"WHERE {w} ORDER BY {order} LIMIT ? OFFSET ?",
                                   params + [max(1, min(500, limit)), max(0, offset)])
        hits = {}
        if rows:
            sids = [r["sid"] for r in rows]
            for h in self.db.query(f"SELECT sid, SUM(n) n FROM ids_minute WHERE ts>=? AND sid IN "
                                   f"({','.join('?' * len(sids))}) GROUP BY sid", [time.time() - 7 * 86400] + sids):
                hits[h["sid"]] = h["n"]
        names = self.source_names()
        for r in rows:
            r["hits7d"] = hits.get(r["sid"], 0)
            r["source_name"] = names.get(r["source"], r["source"])
        return {"total": total, "items": rows}

    def rule(self, sid: int) -> Optional[Dict[str, Any]]:
        rows = self.rules_db.query("SELECT * FROM rules WHERE sid=?", (sid,))
        if not rows:
            return None
        r = rows[0]
        start = int(time.time() - 7 * 86400) // 3600 * 3600
        got = {x["t"]: x["n"] for x in self.db.query("SELECT ts/3600*3600 t, SUM(n) n FROM ids_minute WHERE sid=? AND "
                                                      "ts>=? GROUP BY t", (sid, start))}
        ts = list(range(start, int(time.time()) + 1, 3600))
        r["hits"] = {"ts": ts, "n": [got.get(t, 0) for t in ts], "total": sum(got.values())}
        r["suppressed"] = [s.model_dump() for s in self.settings().suppress if s.sid == sid]
        r["source_name"] = self.source_names().get(r["source"], r["source"])
        return r

    def source_names(self) -> Dict[str, str]:
        return {**{s.id: s.name for s in self.settings().sources}, "local": "Свои правила",
                "suricata/events": "События Suricata (встроенные)"}

    def categories(self) -> List[Dict[str, Any]]:
        rows = self.rules_db.query("SELECT category, source, COUNT(*) total, SUM(enabled) enabled, "
                                   "SUM(final_action='drop') drop_n, MIN(severity) top_sev FROM rules "
                                   "GROUP BY category ORDER BY category")
        cfg = self.settings()
        hits = {h["category"]: h["n"] for h in self.db.query(
            "SELECT category, SUM(n) n FROM ids_minute WHERE ts>=? GROUP BY category", (time.time() - 7 * 86400,))}
        for r in rows:
            r["title"] = ET_CATEGORIES.get(r["category"], r["category"].replace("_", " ").capitalize())
            r["disabled"] = r["category"] in cfg.disabled_categories
            r["drop"] = r["category"] in cfg.drop_categories
            r["hits7d"] = hits.get(r["category"], 0)
        return rows

    def set_rule(self, sid: int, state: str) -> IdsSettings:
        """state: on / off / default / drop / alert."""
        cfg = self.settings()
        en, dis, drop = set(cfg.enabled_sids), set(cfg.disabled_sids), set(cfg.drop_sids)
        if state == "on":
            en.add(sid)
            dis.discard(sid)
        elif state == "off":
            dis.add(sid)
            en.discard(sid)
        elif state == "default":
            en.discard(sid)
            dis.discard(sid)
            drop.discard(sid)
        elif state == "drop":
            drop.add(sid)
            en.add(sid)
            dis.discard(sid)
        elif state == "alert":
            drop.discard(sid)
        else:
            raise ValueError("Неизвестное состояние правила")
        if state in ("on", "default"):
            broken = set(self.db.kv_get("ids_broken_sids", []) or [])
            if sid in broken:
                broken.discard(sid)
                self.db.kv_set("ids_broken_sids", sorted(broken))
        cfg.enabled_sids, cfg.disabled_sids, cfg.drop_sids = sorted(en), sorted(dis), sorted(drop)
        return cfg

    def set_category(self, category: str, state: str) -> IdsSettings:
        cfg = self.settings()
        dis, drop = set(cfg.disabled_categories), set(cfg.drop_categories)
        if state == "off":
            dis.add(category)
            drop.discard(category)
        elif state == "on":
            dis.discard(category)
        elif state == "drop":
            drop.add(category)
            dis.discard(category)
        elif state == "alert":
            drop.discard(category)
        else:
            raise ValueError("Неизвестное состояние категории")
        cfg.disabled_categories, cfg.drop_categories = sorted(dis), sorted(drop)
        return cfg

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

    def observe_traffic(self, et: str, ev: Dict[str, Any]) -> None:
        ts = _ts(ev.get("timestamp")) or time.time()
        src, dst = str(ev.get("src_ip") or ""), str(ev.get("dest_ip") or "")
        home = self.home_nets()
        src_home, dst_home = _in_nets(src, home), _in_nets(dst, home)
        if et == "tls":
            t = ev.get("tls") or {}
            sni = str(t.get("sni") or "")[:200]
            ja3 = (t.get("ja3") or {}) if isinstance(t.get("ja3"), dict) else {}
            if src_home and not dst_home:  # сервер сам ходит наружу по TLS
                self._traffic(ts, "tls_out", sni or dst, {"dst": dst, "port": ev.get("dest_port"),
                                                           "ja3": ja3.get("hash"), "version": t.get("version")})
                return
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
        home = self.home_nets()
        attacker = dst if _in_nets(src, home) and not _in_nets(dst, home) else src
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
        cfg = self.settings()
        if attacker and not _in_nets(attacker, home):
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
        traffic, self.traffic = self.traffic, {}
        if traffic:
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

    def cleanup(self) -> None:
        cut = time.time() - self.settings().keep_days * 86400
        for t in ("ids_alerts", "ids_minute", "ids_src_minute", "ids_perf", "ids_traffic"):
            self.db.execute(f"DELETE FROM {t} WHERE ts<?", (cut,))

    # ---------------------------------------------------------------- фоновый цикл
    async def run(self) -> None:
        from ..stats.collector import LogTailer
        last_flush = last_clean = last_rotate = 0.0
        tail_task = None
        while True:
            try:
                now = time.time()
                if tail_task is None and (self.settings().enabled or eve_path().exists()):
                    self.tailer = LogTailer(eve_path(), "ids-eve", self.db, self.ingest, interval=1.0)
                    tail_task = asyncio.get_running_loop().create_task(self.tailer.run(), name="ids-eve")
                if now - last_flush >= 5:
                    last_flush = now
                    self.flush()
                if self.update_due() and not self.update_lock.locked():
                    asyncio.get_running_loop().create_task(self.update(user="расписание"))
                if now - last_clean > 3600:
                    last_clean = now
                    self.cleanup()
                if now - last_rotate > 300:
                    last_rotate = now
                    await asyncio.to_thread(self.rotate_if_big)
            except asyncio.CancelledError:
                if tail_task:
                    tail_task.cancel()
                self.flush()
                raise
            except Exception:  # noqa: BLE001
                log.exception("IDS/IPS")
            await asyncio.sleep(2)

    def start_loop(self) -> None:
        self.task = asyncio.get_running_loop().create_task(self.run(), name="ids")

    # ---------------------------------------------------------------- отчёты для интерфейса
    def status(self) -> Dict[str, Any]:
        cfg = self.settings()
        inst = self.installed()
        bi = self.build_info() if inst else {"af_packet": False, "nfqueue": False}
        running = self.running() if inst else False
        st = self.db.kv_get("ids_sources_state", {}) or {}
        sources = []
        for s in cfg.sources:
            sources.append({**s.model_dump(exclude={"secret"}), "has_secret": bool(s.secret), **st.get(s.id, {})})
        uptime = None
        if running:
            r = self.command("uptime", timeout=5)
            uptime = r.get("message") if r else None
        return {"installed": inst, "version": suricata_version() if inst else "", "running": running,
                "instances": len(self.pids()) if running else 0,
                "build": bi, "ips_supported": self.ips_supported() if inst else False, "enabled": cfg.enabled,
                "mode": cfg.mode, "interface": cfg.interface or self.default_iface(), "home_net": self.home_net(cfg),
                "ruleset": self.db.kv_get("ids_ruleset", {}) or {}, "update": self.update_state, "sources": sources,
                "updating": bool(self._update_lock and self._update_lock.locked()), "perf": self.perf, "uptime": uptime,
                "config": str(OUR_CONF), "eve": str(eve_path()), "eve_exists": eve_path().exists(),
                "local_rules": local_rules_path().read_text() if local_rules_path().exists() else "",
                "broken": len(self.db.kv_get("ids_broken_sids", []) or [])}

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

    # ---------------------------------------------------------------- профили правил и шум
    def profile_plan(self, name: str) -> Tuple[IdsSettings, Dict[str, Any]]:
        """Настройки после применения профиля и что изменится (категории, правила, источники)."""
        prof = PROFILES.get(name)
        if not prof:
            raise ValueError("Неизвестный профиль")
        cur = self.settings()
        cfg = cur.model_copy(deep=True)
        have = {r["category"]: (r["total"], r["enabled"] or 0) for r in self.rules_db.query(
            "SELECT category, COUNT(*) total, SUM(enabled) enabled FROM rules GROUP BY category")}
        cats = set(have) | set(ET_CATEGORIES)
        cfg.disabled_categories = sorted(c for c in cats if c in prof["disable"])
        cfg.drop_categories = sorted(c for c in cats if c in prof.get("drop", ()))
        for k, v in prof.get("set", {}).items():
            setattr(cfg, k, v)
        for src in cfg.sources:
            if src.id in prof.get("sources_on", ()):
                src.enabled = True
        cfg = IdsSettings.model_validate(cfg.model_dump())
        now_off = set(cfg.disabled_categories) - set(cur.disabled_categories)
        now_on = set(cur.disabled_categories) - set(cfg.disabled_categories)

        def rules_in(cs) -> int:
            return sum(have.get(c, (0, 0))[0] for c in cs)
        hits = {h["category"]: h["n"] for h in self.db.query(
            "SELECT category, SUM(n) n FROM ids_minute WHERE ts>=? GROUP BY category", (time.time() - 7 * 86400,))}
        diff = {"profile": name, "title": prof["title"], "description": prof["description"],
                "disable": sorted(now_off), "enable": sorted(now_on),
                "rules_off": rules_in(now_off), "rules_on": rules_in(now_on),
                "alerts_7d_removed": sum(hits.get(c, 0) for c in now_off),
                "drop": sorted(set(cfg.drop_categories) - set(cur.drop_categories)),
                "sources_on": [x.name for x, y in zip(cfg.sources, cur.sources) if x.enabled and not y.enabled],
                "changes": {k: [getattr(cur, k), v] for k, v in prof.get("set", {}).items() if getattr(cur, k) != v}}
        return cfg, diff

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


def _recv_json(s: socket.socket) -> Dict[str, Any]:
    buf = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        buf += chunk
        try:
            return json.loads(buf.decode())
        except ValueError:
            if len(buf) > 50_000_000:
                raise
            continue
    return json.loads(buf.decode() or "{}")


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


def _errors(out: str) -> str:
    lines = [ln for ln in (out or "").splitlines() if re.search(r"\b(E|Error|ERROR)\b|<Error>|\[ERRCODE", ln)]
    text = "\n".join(lines[-40:]) or (out or "")[-3000:]
    return text[-5000:]


def install_hint() -> str:
    if which("apt-get"):
        return "apt-get install -y suricata"
    if which("dnf"):
        return "dnf install -y epel-release && dnf install -y suricata"
    return "установите пакет suricata"


def ports_hint(cfg: IdsSettings) -> List[str]:
    return ports_list(cfg.ips_ports)
