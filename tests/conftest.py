"""Общая подготовка тестов: все пути сервиса — во временном каталоге (до импорта app.config)."""
import os
import warnings
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
TMP = Path(tempfile.mkdtemp(prefix="nm-tests-"))
os.environ["NM_CONF_FILE"] = "/nonexistent"
os.environ.update(NM_DATA_DIR=str(TMP / "data"), NM_MANAGED_DIR=str(TMP / "managed"),
                  NM_NGINX_CONF=str(TMP / "nginx.conf"), NM_LOG_DIR=str(TMP / "logs"), NM_CACHE_DIR=str(TMP / "cache"),
                  NM_DISABLE_COLLECTOR="1", NM_TEST_TMP=str(TMP), NM_BIND_PORT="18088", NM_STUB_STATUS_PORT="18089")
for d in ("data", "managed", "logs", "cache"):
    (TMP / d).mkdir(parents=True, exist_ok=True)

# консольные команды открывают свои соединения с БД и не закрывают их — в отдельном процессе это нормально
warnings.filterwarnings("ignore", category=ResourceWarning)

# брандмауэр, fail2ban, IDS/IPS: системные пути — тоже во временном каталоге (тесты не пишут в /etc и не читают ядро)
from app.netsec import fail2ban as _f2b, firewall as _fw, ids as _ids  # noqa: E402

_SYS = TMP / "sys"
_f2b.CONF_DIR = _SYS / "fail2ban"
_fw.UNIT = str(_SYS / "systemd" / "nginx-manager-firewall.service")
_fw.KMSG = str(_SYS / "kmsg-absent")
_ids.SYS_CONF = _SYS / "suricata" / "suricata.yaml"
_ids.OUR_CONF = _SYS / "suricata" / "nginx-manager.yaml"
_ids.DROPIN = _SYS / "systemd" / "suricata.service.d" / "nginx-manager.conf"
_ids.LOG_DIR = _SYS / "suricata-log"
_ids.PIDFILE = _SYS / "suricata.pid"
_ids.SOCKET = _SYS / "suricata-command.socket"
_ids.BUILTIN_RULE_DIRS = [str(_SYS / "suricata-rules")]
_ids.LOGROTATE = _SYS / "logrotate.d" / "nginx-manager-suricata"

# действия с системой (ядро, службы, пакеты, сеть) в тестах не выполняются: на машине разработчика или стенде
# работают настоящие брандмауэр, fail2ban и Suricata; сценарии применения проверяются отдельными тестами с подменами
_fw.nft_apply = lambda text: (False, "в тестах правила в ядро не загружаются")


def _no_service(*a, **k):
    return False, "в тестах службы не запускаются и не останавливаются"


for _name in ("start", "stop", "restart", "reload_rules"):
    setattr(_ids.IdsService, _name, _no_service)
_ids.IdsService.command = lambda self, *a, **k: None
_f2b.Fail2banService.client = lambda self, *a, **k: (1, "в тестах fail2ban не вызывается")
_f2b.Fail2banService.start = _no_service
_fetch = _ids.fetch


def _local_fetch(url, etag="", timeout=120):
    if url.startswith("file://"):
        return _fetch(url, etag, timeout)
    raise ValueError("в тестах правила из сети не скачиваются")


_ids.fetch = _local_fetch
