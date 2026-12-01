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
import ipaddress
import json
import logging
import os
import re
import shutil
import signal
import socket
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ..config import settings
from ..utils import atomic_write, has_systemd, run, which
from .models import IdsSettings, ports_list

# Части модуля вынесены в ids_rules (правила, источники) и ids_eve (события, отчёты);
# имена доступны и отсюда — как раньше (ids.parse_rule, ids.fetch, ids.PROFILES…).
from .ids_rules import (  # noqa: F401
    _ALWAYS_DROP, _NOT_WEB, ET_CATEGORIES, MAX_DOWNLOAD, NOISY_CATEGORIES, PROFILES, RULE_RE, SEVERITY,
    SIG_SEVERITY, RulesDB, _opt, _safe_members, category_of, effective_severity, extract, fetch, iter_rules,
    parse_classification, parse_rule, source_url,
)
from .ids_eve import (  # noqa: F401
    CDN_DOMAINS, EVENT_TYPE_RE, INGEST_TYPES, TRAFFIC_KEYS_PER_HOUR, TRAFFIC_KINDS, EveMixin, _in_nets, _int,
    _ts, dga_score,
)

log = logging.getLogger("nm.ids")

KV = "ids_settings"
SYS_CONF = Path("/etc/suricata/suricata.yaml")
OUR_CONF = Path("/etc/suricata/nginx-manager.yaml")
DROPIN = Path("/etc/systemd/system/suricata.service.d/nginx-manager.conf")
LOG_DIR = Path("/var/log/suricata")
PIDFILE = Path("/run/suricata.pid")
SOCKET = Path("/run/suricata-command.socket")
BUILTIN_RULE_DIRS = ["/etc/suricata/rules", "/usr/share/suricata/rules"]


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
#  Источники: загрузка и распаковка
# =============================================================================
def suricata_version() -> str:
    if not which("suricata"):
        return ""
    code, out = run(["suricata", "-V"], timeout=20)
    m = re.search(r"version\s+(\d+\.\d+(?:\.\d+)?)", out)
    return m.group(1) if m else ""



# =============================================================================
#  Сервис
# =============================================================================
class IdsService(EveMixin):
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
        from .reputation import Reputation
        self.reputation = Reputation()
        self.file_rows: List[Tuple[Any, ...]] = []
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
        self._cfg_cache = (0.0, None)
        self._home_cache = (0.0, [])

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
            self._home_ip = {}
        return nets

    def is_home(self, ip: str) -> bool:
        """Адрес из своих сетей — с кэшем по адресам (разбор eve.json проверяет каждое событие дважды)."""
        nets = self.home_nets()
        cache = getattr(self, "_home_ip", None)
        if cache is None:
            cache = self._home_ip = {}
        hit = cache.get(ip)
        if hit is None:
            if len(cache) > 50000:
                cache.clear()
            hit = cache[ip] = _in_nets(ip, nets)
        return hit

    def settings_cached(self) -> IdsSettings:
        """Настройки для разбора событий: перечитываются не чаще раза в 5 секунд (сохранение сбрасывает кэш)."""
        ts, cfg = getattr(self, "_cfg_cache", (0.0, None))
        if cfg is None or time.time() - ts > 5:
            cfg = self.settings()
            self._cfg_cache = (time.time(), cfg)
        return cfg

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
            if t == "fileinfo":  # журнал файлов в suricata.yaml называется files; хеши — для сверки со списками
                blocks.append(("files", {"force-magic": "no", "force-hash": "[sha256, md5]"}))
                continue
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
        if cfg.pcap_buffer_mb:  # кольцевой буфер трафика для проверки новых правил
            files = 10
            L += ["  - pcap-log:", "      enabled: yes", "      filename: nginx-manager/log.pcap",
                  f"      limit: {max(1, cfg.pcap_buffer_mb // files)}mb", f"      max-files: {files}",
                  "      compression: none", "      mode: normal", "      use-stream-depth: no",
                  "      honor-pass-rules: no", "      conditional: all"]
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
        try:  # журнал событий и записанный трафик (pcap) — данные посетителей: только root и группа
            os.chmod(eve_dir(), 0o750)
        except OSError:
            pass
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
        before = self.rules_snapshot() if download else None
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
        if download and (cfg.ja3_lists or cfg.hash_lists):
            try:
                results["списки JA3 и хешей"] = {"ok": True, **self.reputation.update(cfg, fetch)}
            except Exception as e:  # noqa: BLE001
                results["списки JA3 и хешей"] = {"ok": False, "error": str(e)[:300]}
        report = None
        if before is not None and test_ok:
            try:
                report = self.update_report(before, cfg, user)
            except Exception:  # noqa: BLE001
                log.exception("отчёт об обновлении правил")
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
        if report and (report["added_n"] or report["removed_n"] or report["changed_n"]):
            msg += (f"; новых правил {report['added_n']}, изменённых {report['changed_n']}, удалённых "
                    f"{report['removed_n']}")
            if report.get("replay", {}).get("fired"):
                msg += f"; на записанном трафике сработали бы {len(report['replay']['fired'])} новых"
        self.db.event(level, "ids", msg, {"sources": results, "report": report.get("id") if report else None})
        if report and report.get("id"):
            state["report"] = report["id"]
            self.db.kv_set("ids_update_state", state)
        return state

    # ---------------------------------------------------------------- что изменилось при обновлении правил
    def rules_snapshot(self) -> Dict[int, Tuple[int, int, str]]:
        """sid → (ревизия, включено, итоговое действие) до обновления."""
        try:
            return {r["sid"]: (r["rev"] or 0, r["enabled"] or 0, r["final_action"] or "") for r in
                    self.rules_db.query("SELECT sid, rev, enabled, final_action FROM rules")}
        except Exception:  # noqa: BLE001
            return {}

    def update_report(self, before: Dict[int, Tuple[int, int, str]], cfg: IdsSettings, user: str) -> Dict[str, Any]:
        after = {r["sid"]: r for r in self.rules_db.query(
            "SELECT sid, rev, enabled, final_action, msg, category, severity, cve FROM rules")}
        added = [s for s in after if s not in before]
        removed = [s for s in before if s not in after]
        changed = [s for s in after if s in before and (after[s]["rev"] or 0) > before[s][0]]
        enabled_now = [s for s in after if after[s]["enabled"] and (s not in before or not before[s][1])]
        drop_now = [s for s in after if after[s]["final_action"] == "drop" and (s not in before or before[s][2] != "drop")]

        def brief(sids: Sequence[int], limit: int = 200) -> List[Dict[str, Any]]:
            rows = sorted((after[s] for s in sids if s in after), key=lambda r: (r["severity"] or 3, -r["sid"]))
            return [{k: r[k] for k in ("sid", "msg", "category", "severity", "enabled", "final_action", "cve")}
                    for r in rows[:limit]]
        cats = Counter(after[s]["category"] for s in added)
        cves = sorted({c for s in added for c in str(after[s]["cve"] or "").split(",") if c.strip()})
        rep: Dict[str, Any] = {
            "ts": time.time(), "added_n": len(added), "removed_n": len(removed), "changed_n": len(changed),
            "enabled_n": len(enabled_now), "drop_n": len(drop_now),
            "added": brief(added), "changed": brief(changed, 100), "drop": brief(drop_now, 100),
            "removed": sorted(removed)[:200], "categories": cats.most_common(15), "cves": cves[:100],
            "high_enabled": sum(1 for s in enabled_now if (after[s]["severity"] or 3) == 1),
        }
        if not (added or removed or changed or enabled_now or drop_now):
            return {**rep, "id": None}  # ничего не изменилось — в истории не сохраняется
        new_sids = [s for s in set(added) | set(changed) if after[s]["enabled"]]
        if cfg.pcap_buffer_mb and new_sids and before:
            rep["replay"] = self.replay(new_sids, after)
        rep["id"] = self.db.execute("INSERT INTO ids_updates(ts, user, report) VALUES(?,?,?)",
                                    (rep["ts"], user[:120], json.dumps(rep, ensure_ascii=False)))
        self.db.execute("DELETE FROM ids_updates WHERE id NOT IN (SELECT id FROM ids_updates ORDER BY id DESC LIMIT 50)")
        return rep

    def pcap_files(self) -> List[Path]:
        d = eve_dir()
        return sorted((p for p in d.glob("log.pcap*") if p.is_file() and p.stat().st_size > 24), key=lambda p: p.stat().st_mtime) \
            if d.exists() else []

    def replay(self, sids: Sequence[int], rules: Dict[int, Any]) -> Dict[str, Any]:
        """Прогнать записанный трафик через Suricata с новыми правилами (офлайн, отдельный каталог журналов): какие из
        них сработали бы и сколько раз."""
        files = self.pcap_files()
        if not files:
            return {"ok": False, "error": "записанного трафика ещё нет"}
        work = data_dir() / "replay"
        shutil.rmtree(work, ignore_errors=True)
        (work / "pcap").mkdir(parents=True)
        for f in files[-10:]:
            try:
                os.link(f, work / "pcap" / f.name)
            except OSError:
                shutil.copy2(f, work / "pcap" / f.name)
        conf = work / "replay.yaml"
        atomic_write(conf, "\n".join([
            "%YAML 1.1", "---", f"include: {SYS_CONF}", "vars:", "  address-groups:",
            f'    HOME_NET: "[{",".join(self.home_net(self.settings()))}]"', '    EXTERNAL_NET: "!$HOME_NET"',
            f"default-rule-path: {rules_dir()}", "rule-files:", "  - nginx-manager.rules",
            f"classification-file: {rules_dir() / 'classification.config'}",
            f"reference-config-file: {rules_dir() / 'reference.config'}",
            f"default-log-dir: {work}/", "unix-command:", "  enabled: no", "outputs:", "  - fast:",
            "      enabled: no", "  - eve-log:", "      enabled: yes", "      filetype: regular",
            "      filename: replay-eve.json", "      types:", "        - alert", ""]), 0o600)
        size = sum(f.stat().st_size for f in files[-10:])
        t0 = time.time()
        code, out = run(["suricata", "-c", str(conf), "-r", str(work / "pcap"), "-l", str(work),
                         "--runmode", "autofp", "-k", "none"], timeout=1800)
        res: Dict[str, Any] = {"ok": code == 0, "pcap_mb": round(size / 1048576, 1),
                               "duration": round(time.time() - t0, 1)}
        if code != 0:
            res["error"] = _errors(out)[:1000]
            return res
        want = set(sids)
        hits: Counter = Counter()
        eve = work / "replay-eve.json"
        if eve.exists():
            with eve.open(errors="replace") as fh:
                for line in fh:
                    try:
                        ev = json.loads(line)
                    except ValueError:
                        continue
                    sid = int((ev.get("alert") or {}).get("signature_id") or 0)
                    if sid in want:
                        hits[sid] += 1
        res["fired"] = [{"sid": s, "n": n, "msg": rules[s]["msg"], "severity": rules[s]["severity"],
                         "final_action": rules[s]["final_action"]} for s, n in hits.most_common(100)]
        shutil.rmtree(work / "pcap", ignore_errors=True)
        return res

    def update_reports(self, limit: int = 20) -> List[Dict[str, Any]]:
        out = []
        for r in self.db.query("SELECT id, ts, user, report FROM ids_updates ORDER BY id DESC LIMIT ?", (limit,)):
            rep = json.loads(r["report"] or "{}")
            out.append({"id": r["id"], "ts": r["ts"], "user": r["user"],
                        **{k: rep.get(k) for k in ("added_n", "removed_n", "changed_n", "enabled_n", "drop_n",
                                                   "high_enabled")},
                        "replay_fired": len((rep.get("replay") or {}).get("fired") or [])})
        return out

    def update_report_get(self, rid: int) -> Dict[str, Any]:
        r = self.db.one("SELECT id, ts, user, report FROM ids_updates WHERE id=?", (rid,))
        if not r:
            raise ValueError("Отчёт не найден")
        return {"id": r["id"], "ts": r["ts"], "user": r["user"], **json.loads(r["report"] or "{}")}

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
