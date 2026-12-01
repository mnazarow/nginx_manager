"""Модели разделов «Брандмауэр», «Fail2ban» и «IDS/IPS» (формы панели строятся по этим описаниям)."""
from __future__ import annotations

import ipaddress
import re
import secrets
import urllib.parse
from typing import List, Literal, Optional

from pydantic import field_validator, model_validator

from .. import validators as V
from ..models import F, Model

PORT_PRESETS = {
    "SSH": "22", "HTTP": "80", "HTTPS": "443", "HTTP/3 (QUIC)": "443", "Панель": "8088", "DNS": "53",
    "SMTP": "25, 465, 587", "IMAP": "143, 993", "POP3": "110, 995", "FTP": "20, 21", "PostgreSQL": "5432",
    "MySQL": "3306", "Redis": "6379", "MongoDB": "27017", "RDP": "3389", "WireGuard": "51820", "OpenVPN": "1194",
    "NTP": "123", "SNMP": "161", "Prometheus": "9090", "Grafana": "3000",
}


def ports_list(v: str) -> List[str]:
    """«22, 80,443 8000-8100» → ['22', '80', '443', '8000-8100']; проверка диапазонов."""
    out: List[str] = []
    for part in re.split(r"[\s,;]+", (v or "").strip()):
        if not part:
            continue
        m = re.fullmatch(r"(\d{1,5})(?:[-:](\d{1,5}))?", part)
        if not m:
            raise V.ValidationError(f"«{part}» — не порт и не диапазон портов (22, 8000-8100)")
        a, b = int(m.group(1)), int(m.group(2) or m.group(1))
        if not (1 <= a <= 65535 and 1 <= b <= 65535 and a <= b):
            raise V.ValidationError(f"«{part}»: порты — от 1 до 65535, начало диапазона не больше конца")
        item = f"{a}-{b}" if a != b else str(a)
        if item not in out:
            out.append(item)
    if len(out) > 64:
        raise V.ValidationError("Не больше 64 портов и диапазонов в одном правиле")
    return out


def _nets(v: List[str], what: str = "адрес") -> List[str]:
    out: List[str] = []
    for item in v or []:
        for part in re.split(r"[\s,;]+", str(item).strip()):
            if not part:
                continue
            try:
                n = ipaddress.ip_network(part, strict=False)
            except ValueError:
                raise V.ValidationError(f"«{part}» — не IP-{what} и не подсеть") from None
            s = str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)
            if s not in out:
                out.append(s)
    if len(out) > 5000:
        raise V.ValidationError("Слишком много адресов в одном правиле (больше 5000) — используйте список")
    return out


def _countries(v: List[str]) -> List[str]:
    out = []
    for c in v or []:
        c = str(c).strip().upper()
        if c and not re.fullmatch(r"[A-Z]{2}", c):
            raise V.ValidationError(f"«{c}» — не код страны (две латинские буквы, например RU)")
        if c and c not in out:
            out.append(c)
    return out


def _iface(v: str) -> str:
    v = (v or "").strip()
    if v and not re.fullmatch(r"[A-Za-z0-9_.:@+\-]{1,15}\*?", v):
        raise V.ValidationError("Имя сетевого интерфейса — латиница, цифры, «.-_:» (eth0, ens3, wg*)")
    return v


def new_id() -> str:
    return secrets.token_hex(4)


# =============================================================================
#  Брандмауэр
# =============================================================================
class FirewallRule(Model):
    id: str = F("", label="Идентификатор")
    enabled: bool = F(True, label="Включено")
    name: str = F("", label="Название", ph="SSH из офиса", max_length=80)
    action: Literal["allow", "deny", "reject", "limit"] = F(
        "allow", label="Действие", labels={"allow": "Разрешить", "deny": "Запретить (без ответа)",
                                           "reject": "Отклонить (с ответом)", "limit": "Разрешить с ограничением"},
        help="«Запретить» молча отбрасывает пакеты, «Отклонить» сразу сообщает отправителю, что порт закрыт. "
             "«С ограничением» пропускает не больше заданного числа новых соединений с адреса (защита SSH от "
             "перебора)")
    direction: Literal["in", "out"] = F("in", label="Направление", labels={"in": "Входящие", "out": "Исходящие"})
    proto: Literal["tcp", "udp", "tcp+udp", "icmp", "any"] = F(
        "tcp", label="Протокол", labels={"tcp": "TCP", "udp": "UDP", "tcp+udp": "TCP и UDP", "icmp": "ICMP (ping)",
                                         "any": "Любой"})
    ports: str = F("", label="Порты", ph="22 или 80, 443 или 8000-8100",
                   help="Пусто — все порты. Несколько — через запятую, диапазон — через дефис",
                   show={"proto": ["tcp", "udp", "tcp+udp"]})
    sources: List[str] = F(factory=list, label="Откуда (адреса и подсети)", ph="203.0.113.5, 10.0.0.0/8",
                           help="Пусто — с любых адресов")
    countries: List[str] = F(factory=list, label="Откуда (страны)", ui="countries",
                             help="По базе GeoIP панели; страны и адреса складываются")
    source_set: Literal["", "trusted", "bans", "feeds"] = F(
        "", label="Или из списка панели", labels={"": "—", "trusted": "Доверенные адреса", "bans": "Блокировки IP",
                                                  "feeds": "Списки угроз (раздел «Защита»)"},
        help="Правило для всех адресов из списка панели — список обновляется сам")
    dests: List[str] = F(factory=list, label="Куда (адреса сервера)", adv=True,
                         help="Пусто — любой адрес сервера. Нужен, если у сервера несколько IP")
    iface: str = F("", label="Интерфейс", ph="eth0 или wg*", adv=True,
                   help="Только пакеты с этого сетевого интерфейса (входящие) или на него (исходящие)")
    rate: int = F(6, label="Новых соединений с адреса", ge=1, le=100000, show={"action": ["limit"]})
    per: Literal["second", "minute", "hour"] = F("minute", label="За", labels={"second": "секунду",
                                                                             "minute": "минуту", "hour": "час"},
                                                 show={"action": ["limit"]})
    log: bool = F(False, label="Записывать в журнал",
                  help="Пакеты, попавшие под правило, — в журнал брандмауэра (не больше 10 в секунду)")
    expires: Optional[float] = F(None, label="Действует до", ui="expires",
                                 help="Временное правило удаляется само; пусто — постоянно")
    days: List[Literal["mon", "tue", "wed", "thu", "fri", "sat", "sun"]] = F(
        factory=list, label="Дни недели", adv=True,
        labels={"mon": "Пн", "tue": "Вт", "wed": "Ср", "thu": "Чт", "fri": "Пт", "sat": "Сб", "sun": "Вс"},
        help="Расписание: правило действует только в эти дни (по времени сервера). Пусто — каждый день")
    time_from: str = F("", label="Действует с", ph="09:00", adv=True,
                       help="Часы действия правила (время сервера). Пусто — круглые сутки. «22:00 — 06:00» — ночью")
    time_to: str = F("", label="Действует до (время)", ph="18:00", adv=True)
    comment: str = F("", label="Комментарий", max_length=200, adv=True)

    @field_validator("time_from", "time_to")
    @classmethod
    def _t(cls, v):
        v = (v or "").strip()
        if not v:
            return ""
        m = re.fullmatch(r"(\d{1,2})(?::(\d{2}))?", v)
        if not m or int(m.group(1)) > 24 or int(m.group(2) or 0) > 59 or (int(m.group(1)) == 24 and int(m.group(2) or 0)):
            raise V.ValidationError("Время — ЧЧ:ММ, например 09:00")
        return f"{int(m.group(1)):02d}:{int(m.group(2) or 0):02d}"

    @field_validator("days")
    @classmethod
    def _d(cls, v):
        order = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        return sorted(set(v or []), key=order.index)

    @property
    def scheduled(self) -> bool:
        return bool(self.days or self.time_from or self.time_to)

    def active_at(self, now: float) -> bool:
        """Действует ли правило в момент now: включено, не истекло, попадает в дни и часы расписания."""
        if not self.enabled or (self.expires and self.expires <= now):
            return False
        if not self.scheduled:
            return True
        import datetime as _dt
        t = _dt.datetime.fromtimestamp(now)
        cur = t.hour * 60 + t.minute
        a = _mins(self.time_from) if self.time_from else 0
        b = _mins(self.time_to) if self.time_to else 24 * 60
        day = t.weekday()
        if a <= b:
            in_time = a <= cur < b
        else:  # через полночь: «22:00 — 06:00»; после полуночи — это ещё вчерашнее окно
            in_time = cur >= a or cur < b
            if cur < b:
                day = (day - 1) % 7
        days = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
        return in_time and (not self.days or days[day] in self.days)

    @field_validator("ports")
    @classmethod
    def _p(cls, v): return ", ".join(ports_list(v))

    @field_validator("sources", "dests")
    @classmethod
    def _s(cls, v): return _nets(v)

    @field_validator("countries")
    @classmethod
    def _c(cls, v): return _countries(v)

    @field_validator("iface")
    @classmethod
    def _i(cls, v): return _iface(v)

    @field_validator("name", "comment")
    @classmethod
    def _n(cls, v): return V.no_ctrl((v or "").strip(), "название")

    @model_validator(mode="after")
    def _check(self):
        if not self.id:
            self.id = new_id()
        if not re.fullmatch(r"[0-9a-f]{4,16}", self.id):
            raise V.ValidationError("Идентификатор правила — шестнадцатеричная строка")
        if self.proto in ("icmp", "any") and self.ports:
            self.ports = ""
        if self.action == "limit" and self.direction != "in":
            raise V.ValidationError("Ограничение числа соединений — только для входящих")
        if (self.time_from or self.time_to) and self.time_from == self.time_to and self.time_from:
            raise V.ValidationError("Время начала и конца совпадают")
        return self


def _mins(hhmm: str) -> int:
    h, _, m = hhmm.partition(":")
    return int(h) * 60 + int(m or 0)


FIREWALL_TABS = [("main", "Основное"), ("guard", "Защита"), ("log", "Журнал и статистика")]


class FirewallSettings(Model):
    """Брандмауэр сервера: политика по умолчанию, правила, защита от сканирования и флуда, наборы адресов."""
    enabled: bool = F(False, label="Брандмауэр панели включён", tab="main",
                      help="Панель применяет правила и защиту к брандмауэру сервера. Выключено — панель только "
                           "показывает состояние и статистику, правила сервера не меняются")
    engine: Literal["auto", "nftables", "ufw", "firewalld"] = F(
        "auto", label="Чем управлять", tab="main",
        labels={"auto": "Автоматически", "nftables": "nftables (своя таблица панели)", "ufw": "ufw",
                "firewalld": "firewalld"},
        help="«Автоматически»: если включён ufw или firewalld — правила добавляются в него (не ломая ваши), иначе "
             "панель ведёт собственную таблицу nftables с политикой по умолчанию. Защита (блокировки, ловушки, "
             "страны, флуд) всегда работает отдельной таблицей nftables и действует при любом выборе")
    default_in: Literal["drop", "reject", "accept"] = F(
        "drop", label="Входящие по умолчанию", tab="main",
        labels={"drop": "Запрещены (без ответа)", "reject": "Отклонены", "accept": "Разрешены"},
        help="Всё, что не разрешено правилами. Рекомендуется «Запрещены» и явные разрешения для нужных портов")
    default_out: Literal["accept", "drop"] = F("accept", label="Исходящие по умолчанию", tab="main",
                                               labels={"accept": "Разрешены", "drop": "Запрещены"}, adv=True)
    default_fwd: Literal["accept", "drop"] = F(
        "accept", label="Транзитные (forward)", tab="main", labels={"accept": "Не трогать", "drop": "Запрещены"},
        adv=True, help="Транзит нужен Docker, Kubernetes, VPN-серверу. «Запрещены» — только для обычного сервера")
    docker_ports: Literal["open", "rules"] = F(
        "open", label="Опубликованные порты Docker", tab="main", adv=True,
        labels={"open": "Доступны всем — как их опубликовал Docker", "rules": "Только по правилам входящих"},
        help="Docker перенаправляет трафик к контейнерам мимо обычных правил входящих: порт, опубликованный "
             "через -p, открыт всему интернету, даже если политика «Запрещены». «Только по правилам» — порт "
             "контейнера доступен снаружи, только если его номер разрешает правило входящих. Работает с движком "
             "nftables")
    docker_protect: bool = F(True, label="Защита — и для контейнеров Docker", tab="guard",
                             help="Блокировки IP, списки угроз, запрет стран и ловушки действуют и на трафик к "
                                  "опубликованным портам контейнеров (иначе он идёт мимо них)")
    anti_lockout: bool = F(True, label="Защита от потери доступа", tab="main",
                           help="SSH и порт панели всегда открыты, что бы ни было в правилах. Выключайте, только "
                                "если доступ к серверу есть через консоль провайдера")
    ssh_ports: str = F("", label="Порты SSH", ph="определяются сами", tab="main", adv=True,
                       help="Пусто — порты из настроек sshd")
    confirm_seconds: int = F(90, label="Откат, если не подтверждено", unit="с", ge=0, le=900, tab="main",
                             help="После применения панель ждёт подтверждения из браузера; если связь с панелью "
                                  "пропала (правило закрыло доступ), прежние правила возвращаются сами. 0 — без "
                                  "отката")
    allow_ping: Literal["allow", "limit", "drop"] = F(
        "limit", label="Ping (ICMP echo)", tab="main",
        labels={"allow": "Отвечать", "limit": "Отвечать, не чаще 5 в секунду с адреса", "drop": "Не отвечать"})
    ipv6: bool = F(True, label="Правила и для IPv6", tab="main", adv=True)
    rules: List[FirewallRule] = F(factory=list, label="Правила", tab="rules")
    # ---- защита (таблица nm_guard, работает при любом движке)
    trusted_bypass: bool = F(True, label="Доверенные адреса — мимо защиты", tab="guard",
                             help="Адреса раздела «Доверенные адреса» не блокируются ловушками, флуд-фильтром, "
                                  "странами и списками")
    bans_to_firewall: bool = F(True, label="Блокировки IP панели — на уровне сети", tab="guard",
                               help="Заблокированный адрес не достучится ни до одного порта сервера (а не только до "
                                    "сайтов nginx)")
    feeds_to_firewall: bool = F(False, label="Списки угроз — на уровне сети", tab="guard",
                                help="Адреса из включённых списков угроз раздела «Защита» с действием «блокировать» "
                                     "отбрасываются брандмауэром до nginx: меньше нагрузки при атаке")
    block_countries: List[str] = F(factory=list, label="Запретить страны", ui="countries", tab="guard",
                                   help="Все соединения из этих стран (кроме доверенных адресов); для отдельных портов "
                                        "— правило со странами")
    honeyports: str = F("23, 135, 139, 445, 1433, 1521, 2375, 3389, 5900, 6379, 9200, 11211, 27017", tab="guard",
                        label="Порты-ловушки",
                        help="Обращение к этим портам (на сервере ими никто не пользуется) — сразу блокировка адреса "
                             "на всех портах: так ловятся сканеры. Используемые сервером порты в ловушки не попадают")
    honey_ban_minutes: int = F(1440, label="Блокировка за ловушку", unit="мин", ge=1, le=525600, tab="guard")
    syn_rate: int = F(60, label="Новых TCP-соединений с адреса в секунду", ge=0, le=100000, tab="guard",
                      help="Больше — лишние отбрасываются (SYN-флуд). 0 — без ограничения")
    conn_limit: int = F(0, label="Одновременных соединений с адреса", ge=0, le=1000000, tab="guard",
                        help="Больше — новые отклоняются. 0 — без ограничения")
    drop_invalid: bool = F(True, label="Отбрасывать некорректные пакеты", tab="guard",
                           help="Состояние INVALID и невозможные сочетания TCP-флагов (NULL, XMAS, SYN+FIN) — "
                                "типичные приёмы сканеров")
    rpfilter: bool = F(False, label="Защита от подмены адреса (reverse path)", tab="guard", adv=True,
                       help="Пакет с адресом, ответ на который ушёл бы через другой интерфейс, отбрасывается. На "
                            "серверах с несколькими каналами может мешать")
    portscan_ports: int = F(15, label="Сканирование: разных закрытых портов", ge=0, le=1000, tab="guard",
                            help="Адрес, постучавшийся в столько разных закрытых портов за минуту, блокируется "
                                 "(по журналу брандмауэра). 0 — не следить")
    portscan_ban_minutes: int = F(720, label="Блокировка за сканирование", unit="мин", ge=1, le=525600, tab="guard")
    # ---- журнал и статистика
    watch_outbound: bool = F(True, label="Собирать исходящие соединения сервера", tab="log",
                             help="Раз в минуту — куда подключается сервер (адрес, порт, программа): вкладка "
                                  "«Исходящие» и составление правил для запрета исходящих по умолчанию")
    notify_new_outbound: bool = F(True, label="Сообщать о новых адресатах веб-сервера", tab="log",
                                  show={"watch_outbound": [True]},
                                  help="Событие (и уведомление по правилам событий), когда веб-сервер, PHP или другое "
                                       "приложение из списка впервые подключается к незнакомому адресу — частый "
                                       "признак взлома сайта (веб-шелл, майнер, рассылка). Первые сутки сбора — "
                                       "обучение, без событий")
    outbound_watch: List[str] = F(factory=lambda: ["nginx", "php", "apache2", "httpd", "node", "uwsgi", "gunicorn",
                                                   "java", "ruby", "perl", "www-data"],
                                  label="Программы, за которыми следить", tab="log", adv=True,
                                  show={"watch_outbound": [True], "notify_new_outbound": [True]},
                                  help="Начало имени процесса (php — и php-fpm8.3, и php8.2)")
    notify_docker_ports: bool = F(True, label="Сообщать о портах контейнеров, открытых всем", tab="log",
                                  help="Событие, когда контейнер Docker публикует порт, открытый всему интернету "
                                       "мимо правил брандмауэра (режим «Опубликованные порты Docker — доступны всем»)")
    log_dropped: bool = F(True, label="Записывать отброшенные пакеты", tab="log",
                          help="Нужно для журнала, аналитики и обнаружения сканирования. Не больше заданного числа "
                               "записей в секунду")
    log_rate: int = F(20, label="Записей журнала в секунду", ge=1, le=1000, tab="log")
    log_days: int = F(14, label="Хранить журнал и статистику", unit="дней", ge=1, le=365, tab="log")

    @field_validator("honeyports")
    @classmethod
    def _hp(cls, v): return ", ".join(ports_list(v))

    @field_validator("ssh_ports")
    @classmethod
    def _sp(cls, v): return ", ".join(ports_list(v))

    @field_validator("block_countries")
    @classmethod
    def _bc(cls, v): return _countries(v)

    @model_validator(mode="after")
    def _uniq(self):
        seen = set()
        for r in self.rules:
            if r.id in seen:
                r.id = new_id()
            seen.add(r.id)
        if len(self.rules) > 500:
            raise V.ValidationError("Не больше 500 правил")
        return self


# =============================================================================
#  Fail2ban
# =============================================================================
class Fail2banJail(Model):
    name: str = F("", label="Имя jail", ph="sshd", help="Латиница, цифры, «-_»")
    enabled: bool = F(True, label="Включён")
    filter: str = F("", label="Фильтр", ph="sshd", help="Имя файла из /etc/fail2ban/filter.d без .conf")
    logpath: str = F("", label="Журнал", ph="/var/log/auth.log",
                     help="Путь к журналу (можно несколько через пробел, шаблоны *). Пусто для backend systemd")
    backend: Literal["auto", "systemd", "polling", "pyinotify"] = F("auto", label="Чтение журнала", adv=True,
                                                                    help="systemd — читать журнал systemd")
    journalmatch: str = F("", label="Отбор в журнале systemd", ph="_SYSTEMD_UNIT=ssh.service", adv=True,
                          show={"backend": ["systemd"]})
    port: str = F("", label="Порты", ph="ssh или 80,443",
                  help="Какие порты закрывать адресу при бане. Пусто — все порты")
    protocol: Literal["tcp", "udp", "all"] = F("tcp", label="Протокол", adv=True)
    maxretry: int = F(5, label="Попыток до бана", ge=1, le=10000)
    findtime: int = F(600, label="За время", unit="с", ge=1, le=31536000)
    bantime: int = F(3600, label="Бан на", unit="с", ge=-1, le=315360000, help="-1 — навсегда")
    increment: bool = F(True, label="Увеличивать бан повторным нарушителям",
                        help="Каждый следующий бан того же адреса вдвое дольше (bantime.increment), до недели")
    ignoreip: List[str] = F(factory=list, label="Не банить (дополнительно)", adv=True,
                            help="Доверенные адреса панели и localhost добавляются всегда")
    action: Literal["default", "ban", "ban+notify", "notify"] = F(
        "default", label="Действие", labels={"default": "Бан (как в общих настройках)", "ban": "Только бан",
                                             "ban+notify": "Бан и уведомление панели", "notify": "Только уведомление"},
        adv=True, help="Уведомление — в каналы оповещений панели (события «Fail2ban»)")
    comment: str = F("", label="Комментарий", max_length=200, adv=True)

    @field_validator("name")
    @classmethod
    def _nm(cls, v):
        v = (v or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}", v):
            raise V.ValidationError("Имя jail — латиница, цифры, «-_.» (до 64 символов)")
        return v

    @field_validator("filter")
    @classmethod
    def _f(cls, v):
        v = (v or "").strip()
        if v and not re.fullmatch(r"[A-Za-z0-9_.\-]{1,64}(\[[^\]\n]{0,200}\])?", v):
            raise V.ValidationError("Фильтр — имя файла из filter.d (например sshd или nginx-http-auth[mode=normal])")
        return v

    @field_validator("logpath")
    @classmethod
    def _lp(cls, v):
        v = " ".join((v or "").split())
        for p in v.split():
            if not p.startswith("/") or any(c in p for c in "\"'`$;\\"):
                raise V.ValidationError(f"«{p}» — путь к журналу должен начинаться с /")
        return v

    @field_validator("port")
    @classmethod
    def _port(cls, v):
        v = (v or "").replace(" ", "")
        if v and not re.fullmatch(r"[a-z0-9:,\-]{1,200}", v):
            raise V.ValidationError("Порты — числа, имена (ssh, http) через запятую, диапазоны через «:»")
        return v

    @field_validator("journalmatch")
    @classmethod
    def _jm(cls, v): return V.no_ctrl((v or "").strip(), "отбор журнала")

    @field_validator("ignoreip")
    @classmethod
    def _ig(cls, v): return _nets(v)


F2B_TABS = [("main", "Основное"), ("history", "История и уведомления")]


class Fail2banSettings(Model):
    """Fail2ban: общие параметры, jail'ы, связь с панелью."""
    managed: bool = F(False, label="Управлять fail2ban из панели", tab="main",
                      help="Панель пишет свои jail'ы и общие параметры в /etc/fail2ban/jail.d/nginx-manager.local и "
                           "/etc/fail2ban/fail2ban.d/nginx-manager.local, ваши файлы не меняются. Выключено — "
                           "только просмотр, статистика, бан и разбан вручную")
    bantime: int = F(3600, label="Бан по умолчанию", unit="с", ge=60, le=315360000, tab="main")
    findtime: int = F(600, label="Окно подсчёта попыток", unit="с", ge=10, le=31536000, tab="main")
    maxretry: int = F(5, label="Попыток до бана", ge=1, le=1000, tab="main")
    increment: bool = F(True, label="Увеличивать бан повторным нарушителям", tab="main",
                        help="bantime.increment: следующий бан того же адреса дольше (множитель 2, предел — неделя)")
    increment_max: int = F(604800, label="Самый долгий бан", unit="с", ge=600, le=315360000, tab="main", adv=True,
                           show={"increment": [True]})
    banaction: Literal["auto", "nftables-multiport", "nftables-allports", "iptables-multiport", "ufw",
                       "firewallcmd-rich-rules"] = F(
        "auto", label="Как банить", tab="main",
        labels={"auto": "Автоматически (по брандмауэру)", "nftables-multiport": "nftables (порты jail)",
                "nftables-allports": "nftables (все порты)", "iptables-multiport": "iptables",
                "ufw": "ufw", "firewallcmd-rich-rules": "firewalld"},
        help="Автоматически: ufw — через ufw, firewalld — через firewalld, иначе nftables")
    ignore_trusted: bool = F(True, label="Не банить доверенные адреса панели", tab="main",
                             help="Список «Доверенные адреса» и адреса других серверов кластера — в ignoreip")
    ignoreip: List[str] = F(factory=list, label="Не банить (дополнительно)", tab="main")
    to_panel_bans: bool = F(False, label="Баны — в «Блокировки IP» панели", tab="main",
                            help="Каждый бан fail2ban на тот же срок становится блокировкой панели: адрес закрывается и "
                                 "для сайтов, и брандмауэром на всех портах, и на других серверах (если включена "
                                 "отправка блокировок). Разбан в панели снимает и её")
    jails: List[Fail2banJail] = F(factory=list, label="Jail'ы панели", tab="jails")
    dbpurgeage_days: int = F(30, label="Хранить историю банов fail2ban", unit="дней", ge=1, le=3650, tab="history",
                             help="dbpurgeage: по умолчанию fail2ban хранит только сутки — для аналитики больше")
    keep_days: int = F(180, label="Хранить историю в панели", unit="дней", ge=7, le=3650, tab="history")
    notify_bans: bool = F(False, label="Уведомлять о каждом бане", tab="history",
                          help="Событие «Fail2ban» в каналы оповещений (в Telegram — с кнопкой «Разблокировать»). "
                               "Для jail с действием «Бан и уведомление» — всегда")
    loglevel: Literal["CRITICAL", "ERROR", "WARNING", "NOTICE", "INFO", "DEBUG"] = F(
        "INFO", label="Подробность журнала fail2ban", tab="history", adv=True)

    @field_validator("ignoreip")
    @classmethod
    def _ig(cls, v): return _nets(v)

    @model_validator(mode="after")
    def _uniq(self):
        names = [j.name for j in self.jails]
        dup = {n for n in names if names.count(n) > 1}
        if dup:
            raise V.ValidationError(f"Jail с именем {', '.join(sorted(dup))} указан дважды")
        return self


# =============================================================================
#  IDS/IPS (Suricata)
# =============================================================================
class IdsSource(Model):
    id: str = F("", label="Идентификатор")
    name: str = F("", label="Название", max_length=80)
    url: str = F("", label="Адрес", ph="https://…/rules.tar.gz или .rules",
                 help="Архив .tar.gz с файлами .rules или один файл .rules. %(version)s — версия Suricata")
    enabled: bool = F(True, label="Включён")
    builtin: bool = F(False, label="Встроенный")
    secret: str = F("", label="Ключ доступа", ph="для платных или требующих регистрации наборов",
                    help="Подставляется вместо %(secret)s в адресе", adv=True)
    license: str = F("", label="Лицензия", adv=True)
    description: str = F("", label="Описание", adv=True)

    @field_validator("url")
    @classmethod
    def _u(cls, v):
        v = (v or "").strip()
        u = urllib.parse.urlparse(v.replace("%(version)s", "7.0").replace("%(secret)s", "x"))
        if u.scheme not in ("https", "http", "file") or (u.scheme != "file" and not u.netloc) or \
                any(c in v for c in " \"'\n`"):
            raise V.ValidationError("Адрес набора правил — https://…")
        return v

    @model_validator(mode="after")
    def _id(self):
        if not self.id:
            self.id = "custom-" + new_id()
        if not re.fullmatch(r"[a-z0-9][a-z0-9_./\-]{0,63}", self.id):
            raise V.ValidationError("Идентификатор источника — латиница в нижнем регистре, цифры, «-_./»")
        return self


class IdsSuppress(Model):
    sid: int = F(0, label="Номер правила (sid)", ge=0, le=2 ** 32 - 1, help="0 — все правила (только с адресом)")
    track: Literal["by_src", "by_dst", "by_either", "none"] = F(
        "by_src", label="Для адреса", labels={"by_src": "Источник", "by_dst": "Получатель", "by_either": "Любой",
                                              "none": "Всегда (правило молчит)"})
    ip: str = F("", label="Адрес или подсеть", ph="203.0.113.5 или 10.0.0.0/8",
                show={"track": ["by_src", "by_dst", "by_either"]})
    comment: str = F("", label="Комментарий", max_length=200)

    @field_validator("ip")
    @classmethod
    def _ip(cls, v):
        v = (v or "").strip()
        return _nets([v])[0] if v else ""

    @model_validator(mode="after")
    def _chk(self):
        if self.track != "none" and not self.ip:
            raise V.ValidationError("Укажите адрес, для которого подавлять срабатывания")
        if self.sid == 0 and self.track == "none":
            raise V.ValidationError("Нельзя заглушить все правила: укажите номер правила или адрес")
        return self


IDS_TABS = [("main", "Режим и сеть"), ("rules", "Правила и обновление"), ("auto", "Автоматика"),
            ("log", "Журналы и хранение")]

DEFAULT_SOURCES = [
    IdsSource(id="et/open", name="Emerging Threats Open", builtin=True, license="MIT/BSD",
              url="https://rules.emergingthreats.net/open/suricata-%(version)s/emerging.rules.tar.gz",
              description="Главный бесплатный набор: ~45 000 правил — эксплойты, вредоносы, сканеры, ботнеты, "
                          "C&C, веб-атаки; обновляется ежедневно"),
    IdsSource(id="ptresearch/attackdetection", name="Positive Technologies Attack Detection", builtin=True,
              license="Custom", url="https://raw.githubusercontent.com/ptresearch/AttackDetection/master/"
                                    "pt.rules.tar.gz",
              description="Правила обнаружения эксплуатации свежих уязвимостей от исследователей PT"),
    IdsSource(id="abuse.ch/sslbl-blacklist", name="abuse.ch SSL Blacklist", builtin=True, enabled=False,
              license="CC0", url="https://sslbl.abuse.ch/blacklist/sslblacklist_tls_cert.rules",
              description="TLS-сертификаты серверов управления ботнетами"),
    IdsSource(id="abuse.ch/urlhaus", name="abuse.ch URLhaus", builtin=True, enabled=False, license="CC0",
              url="https://urlhaus.abuse.ch/downloads/urlhaus_suricata.tar.gz",
              description="Адреса, с которых раздаётся вредоносное ПО"),
    IdsSource(id="etnetera/aggressive", name="Etnetera aggressive", builtin=True, enabled=False, license="MIT",
              url="https://security.etnetera.cz/feeds/etn_aggressive.rules",
              description="Адреса, замеченные в атаках (агрессивный список, возможны ложные срабатывания)"),
    IdsSource(id="tgreen/hunting", name="Travis Green hunting", builtin=True, enabled=False, license="GPLv3",
              url="https://raw.githubusercontent.com/travisbgreen/hunting-rules/master/hunting.rules",
              description="Правила «охоты за угрозами»: подозрительное, но не обязательно вредное"),
    IdsSource(id="oisf/trafficid", name="OISF Traffic ID", builtin=True, enabled=False, license="MIT",
              url="https://openinfosecfoundation.org/rules/trafficid/trafficid.rules",
              description="Определение приложений в трафике (информационные события)"),
    IdsSource(id="stamus/lateral", name="Stamus lateral movement", builtin=True, enabled=False, license="GPL-3.0",
              url="https://ti.stamus-networks.io/open/stamus-lateral-rules.tar.gz",
              description="Перемещение атакующего внутри сети (SMB, DCERPC, Kerberos)"),
]


class IdsSettings(Model):
    """IDS/IPS на Suricata: режим, сеть, источники правил, автообновление, автоблокировка, хранение событий."""
    enabled: bool = F(False, label="IDS/IPS включена", tab="main",
                      help="Панель настраивает и запускает Suricata, загружает правила и собирает события")
    mode: Literal["ids", "ips"] = F(
        "ids", label="Режим", tab="main",
        labels={"ids": "IDS — обнаружение (копия трафика, ничего не блокирует)",
                "ips": "IPS — предотвращение (трафик проходит через Suricata, правила drop блокируют)"},
        help="IPS пропускает трафик через Suricata (NFQUEUE); если Suricata остановлена, трафик идёт мимо — "
             "сервер не теряет связь")
    interface: str = F("", label="Сетевой интерфейс", ph="определяется сам", tab="main",
                       help="Для IDS — интерфейс, трафик которого анализировать. Пусто — интерфейс маршрута по "
                            "умолчанию")
    home_net: List[str] = F(factory=list, label="Свои сети (HOME_NET)", tab="main",
                            help="Пусто — адреса сервера и частные сети (10/8, 172.16/12, 192.168/16)")
    ips_scope: Literal["all", "ports"] = F("all", label="Что проверять в IPS", tab="main",
                                           labels={"all": "Весь входящий трафик", "ports": "Только выбранные порты"},
                                           show={"mode": ["ips"]})
    ips_ports: str = F("80, 443", label="Порты для IPS", tab="main", show={"mode": ["ips"], "ips_scope": ["ports"]})
    queues: int = F(1, label="Очередей NFQUEUE", ge=1, le=16, tab="main", adv=True, show={"mode": ["ips"]},
                    help="Больше очередей — больше ядер процессора на проверку")
    fail_open: bool = F(True, label="Пропускать трафик, если Suricata не успевает", tab="main", adv=True,
                        show={"mode": ["ips"]},
                        help="Очередь переполнена или Suricata остановлена — пакеты идут мимо проверки, а не "
                             "теряются")
    runmode: Literal["auto", "workers", "autofp"] = F("auto", label="Режим потоков", tab="main", adv=True,
                                                      labels={"auto": "Автоматически", "workers": "workers — поток на ядро",
                                                              "autofp": "autofp — общий захват"})
    detect_profile: Literal["low", "medium", "high"] = F("medium", label="Профиль детектора (память/скорость)",
                                                         tab="main", adv=True,
                                                         labels={"low": "Мало памяти", "medium": "Сбалансированный",
                                                                 "high": "Быстрый (больше памяти)"})
    sources: List[IdsSource] = F(factory=lambda: [s.model_copy() for s in DEFAULT_SOURCES], label="Источники правил",
                                 tab="sources")
    update_hours: int = F(24, label="Обновлять правила раз в", unit="ч", ge=0, le=720, tab="rules",
                          help="0 — только вручную")
    disabled_categories: List[str] = F(factory=list, label="Выключенные категории", tab="rules", ui="hidden")
    enabled_sids: List[int] = F(factory=list, label="Включённые вручную правила", tab="rules", ui="hidden")
    disabled_sids: List[int] = F(factory=list, label="Выключенные вручную правила", tab="rules", ui="hidden")
    drop_sids: List[int] = F(factory=list, label="Блокирующие правила (drop)", tab="rules", ui="hidden")
    drop_categories: List[str] = F(factory=list, label="Блокирующие категории", tab="rules", ui="hidden")
    drop_severity: Literal[0, 1, 2, 3] = F(0, label="В IPS блокировать срабатывания важности", tab="rules",
                           labels={"0": "только отмеченные правила", "1": "высокой", "2": "высокой и средней",
                                   "3": "любой"},
                           help="Правила с этой и большей важностью (1 — высокая) в режиме IPS блокируют, а не только "
                                "записывают. 0 — блокируют только правила и категории, отмеченные «Блокировать»")
    auto_disable_broken: bool = F(True, label="Отключать правила, которые не разбирает эта версия Suricata",
                                  tab="rules")
    suppress: List[IdsSuppress] = F(factory=list, label="Подавления", tab="suppress")
    autoban: bool = F(True, label="Автоблокировка атакующих", tab="auto",
                      help="Адрес, вызвавший несколько серьёзных срабатываний, блокируется панелью (сайты и, если "
                           "включено в брандмауэре, все порты)")
    autoban_severity: Literal[1, 2, 3] = F(1, label="Важность срабатываний", tab="auto",
                              labels={"1": "высокая", "2": "высокая и средняя", "3": "любая"})
    autoban_count: int = F(3, label="Срабатываний", ge=1, le=1000, tab="auto")
    autoban_minutes_window: int = F(10, label="За", unit="мин", ge=1, le=1440, tab="auto")
    autoban_ban_minutes: int = F(1440, label="Блокировать на", unit="мин", ge=1, le=525600, tab="auto")
    notify_severity: Literal[0, 1, 2, 3] = F(1, label="Уведомлять о срабатываниях важности", tab="auto",
                             labels={"0": "не уведомлять", "1": "высокой", "2": "высокой и средней",
                                     "3": "любой"},
                             help="Событие «IDS/IPS» в каналы оповещений (не чаще раза в 5 минут на правило)")
    eve_types: List[Literal["http", "dns", "tls", "flow", "anomaly", "fileinfo", "ssh", "smtp"]] = F(
        factory=lambda: ["tls", "dns", "anomaly"], label="Дополнительные журналы EVE", tab="log",
        help="Кроме срабатываний и статистики. TLS, DNS и аномалии — для вкладки «Трафик»; HTTP и потоки (flow) "
             "на нагруженном сервере дают очень большой eve.json")
    notify_dga: bool = F(True, label="Сообщать о доменах, похожих на сгенерированные", tab="log",
                         help="Событие, когда сервер впервые запрашивает домен, похожий на сгенерированный алгоритмом "
                              "(DGA, оценка 75 и выше): так вредоносы ищут свои серверы управления. Нужен журнал DNS")
    keep_days: int = F(30, label="Хранить события", unit="дней", ge=1, le=365, tab="log")
    eve_max_mb: int = F(256, label="Размер eve.json до ротации", unit="МБ", ge=16, le=20480, tab="log",
                        help="Панель следит за размером и ротирует файл сама, не дожидаясь суточного logrotate")
    eve_rotate: int = F(7, label="Хранить файлов eve.json", ge=1, le=90, tab="log", adv=True)
    ja3_lists: List[str] = F(factory=lambda: ["https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv"],
                             label="Списки отпечатков TLS вредоносов (JA3)", tab="rules", adv=True, ui="lines",
                             help="CSV abuse.ch SSLBL или список хешей по одному на строку; обновляются вместе с "
                                  "правилами. Совпадение — событие (без блокировки: в списках бывают ложные "
                                  "совпадения). Пусто — не проверять")
    hash_lists: List[str] = F(factory=lambda: ["https://threatfox.abuse.ch/export/csv/sha256/recent/"],
                              label="Списки хешей файлов вредоносов (SHA-256)", tab="rules", adv=True, ui="lines",
                              help="ThreatFox, MalwareBazaar (https://mb-api.abuse.ch/v2/files/exports/%(key)s/"
                                   "recent.csv — с ключом abuse.ch) или список хешей. Файлы видны Suricata только без "
                                   "шифрования: HTTP, SMTP, FTP, SMB. Нужен журнал «fileinfo»")
    abusech_key: str = F("", label="Ключ abuse.ch (Auth-Key)", tab="rules", adv=True, ui="password",
                         help="Для списков с %(key)s в адресе; бесплатно на auth.abuse.ch")
    pcap_buffer_mb: int = F(0, label="Записывать трафик для проверки новых правил", unit="МБ", ge=0, le=20480,
                            tab="rules", adv=True,
                            help="Кольцевой буфер последнего трафика (pcap). После каждого обновления правил панель "
                                 "прогоняет его через Suricata с новыми и изменёнными правилами и показывает, какие "
                                 "из них сработали бы — до того, как они начнут блокировать. 0 — не записывать. "
                                 "Проверка на время запускает второй экземпляр Suricata (память как у основного)")

    @field_validator("ja3_lists", "hash_lists")
    @classmethod
    def _urls(cls, v):
        out = []
        for u in v or []:
            u = str(u).strip()
            if not u:
                continue
            if not re.match(r"^(https?|file)://\S+$", u):
                raise V.ValidationError(f"Адрес списка: {u[:60]} — нужен http(s)://…")
            if u not in out:
                out.append(u)
        return out[:20]

    @field_validator("interface")
    @classmethod
    def _i(cls, v): return _iface(v).rstrip("*")

    @field_validator("home_net")
    @classmethod
    def _hn(cls, v): return _nets(v)

    @field_validator("ips_ports")
    @classmethod
    def _pp(cls, v): return ", ".join(ports_list(v))

    @field_validator("disabled_categories", "drop_categories")
    @classmethod
    def _cats(cls, v):
        out = []
        for c in v or []:
            c = str(c).strip()
            if c and re.fullmatch(r"[A-Za-z0-9_.:/\- ]{1,120}", c) and c not in out:
                out.append(c)
        return out

    @field_validator("enabled_sids", "disabled_sids", "drop_sids")
    @classmethod
    def _sids(cls, v):
        out = sorted({int(x) for x in v or [] if 0 < int(x) < 2 ** 32})
        if len(out) > 200000:
            raise V.ValidationError("Слишком много правил в списке")
        return out

    @model_validator(mode="after")
    def _src(self):
        ids = [s.id for s in self.sources]
        dup = {i for i in ids if ids.count(i) > 1}
        if dup:
            raise V.ValidationError(f"Источник {', '.join(sorted(dup))} указан дважды")
        return self
