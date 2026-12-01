"""Действия из Telegram: кнопки под уведомлениями об атакующих адресах и команды боту.

Под уведомлением об автоблокировке, активном атакующем и т. п. бот показывает кнопки: «Заблокировать на сутки»,
«Разблокировать», «Пожаловаться в AbuseIPDB» и ссылку на профиль адреса в панели. Нажатие приходит панели через
getUpdates (длинный опрос, без входящих подключений к серверу). Панель выполняет действие, только если:
  * данные кнопки подписаны секретом этой панели (подделать нельзя — HMAC);
  * нажали в том же чате, куда ушло уведомление;
  * нажавший — в списке разрешённых пользователей Telegram канала (если список задан).
Каждое действие пишется в журнал событий и аудит с именем пользователя Telegram.

Команды в том же чате (те же права): /status, /top, /ip, /ban, /unban, /fw, /ids, /f2b, /open, /help.
"""
from __future__ import annotations

import asyncio
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

from ..config import VERSION

log = logging.getLogger("nm.tgbot")

ACTIONS = {"b": "Заблокировать на сутки", "u": "Разблокировать", "r": "Пожаловаться в AbuseIPDB",
           "g": "Закрыть доступ",  # g — доступ к сайту, открытый по ссылке (параметр — номер выдачи)
           "s": "Подавить для адреса",  # s — подавление правила IDS для источника (параметр «sid/адрес»)
           "d": "Выключить правило",  # d — выключить правило IDS (параметр — sid)
           "f": "Разбанить в fail2ban"}  # f — снять бан fail2ban во всех jail'ах
AUDIT = {"b": "ip_banned", "u": "ip_unbanned", "r": "abuseipdb_report", "g": "access_grant_revoked",
         "s": "ids_suppress_add", "d": "ids_rule", "f": "fail2ban_unban"}
MAX_CALLBACK = 64  # байт — ограничение Telegram
COMMANDS = ("help", "start", "status", "top", "ip", "ban", "unban", "fw", "ids", "f2b", "open")
HELP = ("Команды Nginx Manager:\n"
        "/status — состояние: nginx, атаки за час, блокировки, «Под атакой», проблемы\n"
        "/top — самые активные атакующие за час (с кнопками блокировки)\n"
        "/ip 203.0.113.5 — адрес: оценка угрозы, атаки, брандмауэр, fail2ban, IDS/IPS, блокировка\n"
        "/ban 203.0.113.5 [часов] — заблокировать (по умолчанию на сутки)\n"
        "/unban 203.0.113.5 — разблокировать\n"
        "/fw — брандмауэр: правила, отброшено за час\n"
        "/ids — IDS/IPS: Suricata, срабатывания за час\n"
        "/f2b — fail2ban: забанено сейчас, баны за час\n"
        "/open ssh [часов] [адрес] — открыть порт (ssh, имя готового правила или номер): без адреса — "
        "одноразовая ссылка, открывшему её порт откроется с его адреса")
OPEN_ALIASES = {"ssh": "22", "rdp": "3389", "vnc": "5900", "postgres": "5432", "postgresql": "5432", "mysql": "3306",
                "redis": "6379", "mongo": "27017", "mongodb": "27017"}


def secret(db) -> bytes:
    s = db.kv_get("tg_actions_secret")
    if not s:
        s = secrets.token_hex(24)
        db.kv_set("tg_actions_secret", s)
    return s.encode()


def sign(key: bytes, act: str, ip: str) -> str:
    return hmac.new(key, f"{act}:{ip}".encode(), hashlib.sha256).hexdigest()[:12]


def callback_data(key: bytes, act: str, ip: str) -> str:
    """«nm1:действие:адрес:подпись» — до 64 байт (ограничение Telegram)."""
    return f"nm1:{act}:{ip}:{sign(key, act, ip)}"


def parse_callback(key: bytes, data: str) -> Optional[Tuple[str, str]]:
    parts = (data or "").split(":")
    if len(parts) < 4 or parts[0] != "nm1" or parts[1] not in ACTIONS:
        return None
    act, sig = parts[1], parts[-1]
    ip = ":".join(parts[2:-1])  # в IPv6 есть двоеточия
    if not hmac.compare_digest(sig, sign(key, act, ip)):
        return None
    if act in ("g", "d"):
        return (act, ip) if ip.isdigit() else None
    addr = ip
    if act == "s":
        sid, _, addr = ip.partition("/")
        if not sid.isdigit():
            return None
    try:
        ipaddress.ip_network(addr, strict=False)
    except ValueError:
        return None
    return act, ip


Act = Union[str, Tuple[str, str]]


def keyboard(key: bytes, ip: str, acts: Sequence[Act], profile_url: str = "") -> Dict[str, Any]:
    """Кнопки под уведомлением. Действие — буква (параметр — адрес) или пара (буква, свой параметр); кнопки, чьи
    данные не помещаются в 64 байта Telegram (длинный IPv6 с номером правила), не показываются."""
    row = []
    for a in acts:
        act, param = (a, ip) if isinstance(a, str) else a
        data = callback_data(key, act, param) if act in ACTIONS else ""
        if data and len(data.encode()) <= MAX_CALLBACK:
            row.append({"text": ACTIONS[act], "callback_data": data})
    rows = [row[:2], row[2:]] if len(row) > 2 else [row]
    if profile_url:
        rows.append([{"text": "Профиль адреса в панели", "url": profile_url}])
    return {"inline_keyboard": [r for r in rows if r]}


def actions_for(source: str, message: str, details: Any) -> Tuple[str, List[Act]]:
    """Адрес и кнопки для уведомления о событии (адрес берётся из подробностей события)."""
    if not isinstance(details, dict):
        return "", []
    if source == "access" and str(details.get("grant") or "").isdigit():
        return str(details["grant"]), ["g"]  # доступ по ссылке: кнопка «Закрыть доступ»
    ip = str(details.get("ip") or details.get("net") or "")
    if not ip:
        return "", []
    try:
        ipaddress.ip_network(ip, strict=False)
    except ValueError:
        return "", []
    if source == "bans" and message.startswith("Автоблокировка"):
        return ip, ["u", "r"]
    if source == "fail2ban" and details.get("jail"):
        return ip, ["f", "b"]
    if source == "ids" and str(details.get("sid") or "").isdigit() and int(details["sid"]):
        sid = str(int(details["sid"]))
        return ip, ["b", ("s", f"{sid}/{ip}"), ("d", sid)]
    if source == "ids" and message.startswith("IDS/IPS:") and "заблокирован" in message:
        return ip, ["u", "r"]
    if details.get("attacker"):
        return ip, ["b", "r"]
    return "", []


def api(base: str, token: str, method: str, payload: Dict[str, Any], timeout: float = 35) -> Dict[str, Any]:
    req = urllib.request.Request(f"{base.rstrip('/')}/bot{token}/{method}",
                                 data=json.dumps(payload, ensure_ascii=False).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "User-Agent": "NginxManager"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:  # noqa: S310 — адрес API задаёт администратор
            return json.loads(r.read(4 * 1048576))
    except urllib.error.HTTPError as e:
        try:
            return json.loads(e.read(65536))
        except ValueError:
            return {"ok": False, "description": f"HTTP {e.code}"}


class TelegramActions:
    def __init__(self, app) -> None:
        self.app = app
        self.db = app.db
        self.offsets: Dict[str, int] = {}
        self.status: Dict[str, Dict[str, Any]] = {}
        self.task: Optional[asyncio.Task] = None

    def channels(self) -> List[Tuple[int, Any]]:
        from ..models import AlertChannel
        out = []
        for r in self.db.query("SELECT id, data FROM alert_channels ORDER BY id"):
            try:
                ch = AlertChannel.model_validate(json.loads(r["data"]))
            except Exception:  # noqa: BLE001
                continue
            if ch.enabled and ch.type == "telegram" and ch.telegram_actions:
                out.append((r["id"], ch))
        return out

    def profile_url(self, ip: str) -> str:
        p = self.app.panel()
        if not p.panel_domain:
            return ""
        return f"https://{p.panel_domain}/#/protection?tab=attackers&hours=168&q={ip}"

    # ---------------------------------------------------------------- права
    @staticmethod
    def check(ch, chat: str, user: Dict[str, Any]) -> Tuple[str, str]:
        """(кто, ошибка): действие — только из чата канала и, если задан список, только разрешённым."""
        if chat != str(ch.telegram_chat_id):
            return "", "Действие доступно только в чате уведомлений"
        uid = str(user.get("id", ""))
        if ch.telegram_admins and uid not in ch.telegram_admins and f"@{user.get('username', '')}" not in \
                ch.telegram_admins:
            return "", "Нет прав: вас нет в списке разрешённых пользователей канала"
        return (f"telegram:@{user['username']}" if user.get("username") else f"telegram:{uid}"), ""

    # ---------------------------------------------------------------- обработка нажатия
    def handle(self, ch, cq: Dict[str, Any]) -> str:
        """Нажатие кнопки → текст ответа (показывается во всплывающем окне Telegram)."""
        parsed = parse_callback(secret(self.db), cq.get("data") or "")
        if not parsed:
            return "Кнопка устарела или подделана"
        chat = str(((cq.get("message") or {}).get("chat") or {}).get("id", ""))
        who, err = self.check(ch, chat, cq.get("from") or {})
        if err:
            return err
        act, ip = parsed
        return self.act(act, ip, who, chat)

    def act(self, act: str, ip: str, who: str, chat: str, minutes: int = 1440) -> str:
        try:
            if act == "b":
                self.app.bans.add(ip, minutes, "Из Telegram", "manual", who, "manual")
                spawn_sync(self.app)
                span = "на сутки" if minutes == 1440 else f"на {minutes // 60} ч" if minutes % 60 == 0 else \
                    f"на {minutes} мин"
                self.db.event("info", "bans", f"{ip} заблокирован {span} из Telegram ({who})")
                msg = f"{ip} заблокирован {span}"
            elif act == "u":
                row = self.db.one("SELECT id FROM bans WHERE net=?", (ip,))
                if not row:
                    return f"{ip} уже не заблокирован"
                self.app.bans.remove(row["id"])
                spawn_sync(self.app)
                self.db.event("info", "bans", f"Разблокирован {ip} из Telegram ({who})")
                msg = f"{ip} разблокирован"
            elif act in ("s", "d"):
                sid, _, addr = ip.partition("/")
                msg, done = self.ids_suppress(int(sid), addr, who) if act == "s" else self.ids_disable(int(ip), who)
                if not done:
                    return msg
            elif act == "f":
                self.app.fail2ban.unban(ip)
                self.db.event("info", "fail2ban", f"Fail2ban: {ip} разбанен из Telegram ({who})")
                msg = f"{ip} разбанен в fail2ban"
            elif act == "g":
                g = self.db.one("SELECT * FROM ipaccess_grants WHERE id=?", (int(ip),))
                if not g or g["expires_at"] <= time.time():
                    return "Этот доступ уже закрыт"
                self.db.execute("UPDATE ipaccess_grants SET expires_at=? WHERE id=?", (time.time() - 1, g["id"]))
                loop = getattr(self.app.events, "loop", None)
                if loop and not loop.is_closed():
                    loop.call_soon_threadsafe(lambda: loop.create_task(self.app.grants.sync()))
                self.db.event("info", "access", f"Доступ для {g['ip']} (сайт #{g['site']}) закрыт из Telegram ({who})")
                msg = f"Доступ для {g['ip']} закрыт"
            else:
                r = self.app.protection.intel.report(ip, who)
                msg = f"Жалоба на {ip} отправлена (категории {', '.join(map(str, r['categories']))})"
        except Exception as e:  # noqa: BLE001
            return f"Не выполнено: {e}"[:190]
        self.db.execute("INSERT INTO audit_log(ts, username, ip, action, target, details) VALUES(?,?,?,?,?,?)",
                        (time.time(), who, "", AUDIT[act],
                         ip, json.dumps({"via": "telegram", "chat": chat}, ensure_ascii=False)))
        return msg

    def _soon(self, make) -> None:
        """Запустить корутину в цикле событий панели (кнопки обрабатываются в отдельном потоке)."""
        loop = getattr(self.app.events, "loop", None)
        if loop and not loop.is_closed():
            loop.call_soon_threadsafe(make)

    def ids_suppress(self, sid: int, ip: str, who: str) -> Tuple[str, bool]:
        from ..netsec.models import IdsSuppress
        ids = self.app.ids
        cfg = ids.settings()
        sup = IdsSuppress(sid=sid, track="by_src", ip=ip, comment=f"из Telegram ({who})"[:200])
        if any(x.sid == sup.sid and x.track == sup.track and x.ip == sup.ip for x in cfg.suppress):
            return f"Правило {sid} для {ip} уже подавлено", False
        cfg.suppress.append(sup)
        ids.save(cfg)
        ids.write_threshold(cfg)
        ok, out = ids.reload_rules()
        self.db.event("info", "ids", f"IDS/IPS: правило {sid} подавлено для {ip} из Telegram ({who})")
        return f"Правило {sid} подавлено для {ip}" + ("" if ok else " (Suricata перечитает правила при запуске)"), True

    def ids_disable(self, sid: int, who: str) -> Tuple[str, bool]:
        ids = self.app.ids
        if sid in ids.settings().disabled_sids:
            return f"Правило {sid} уже выключено", False
        ids.save(ids.set_rule(sid, "off"))
        self._soon(lambda: ids.rebuild_later(who))
        self.db.event("info", "ids", f"IDS/IPS: правило {sid} выключено из Telegram ({who})")
        return f"Правило {sid} выключено, правила пересобираются", True

    # ---------------------------------------------------------------- команды
    def command(self, ch, msg: Dict[str, Any]) -> Optional[Tuple[str, Optional[Dict[str, Any]]]]:
        """Команда в чате канала → (текст ответа, клавиатура) или None, если это не команда панели."""
        text = (msg.get("text") or "").strip()
        if not text.startswith("/"):
            return None
        parts = text.split()
        cmd = parts[0][1:].split("@", 1)[0].lower()
        args = parts[1:]
        if cmd not in COMMANDS:
            return None
        chat = str((msg.get("chat") or {}).get("id", ""))
        if chat != str(ch.telegram_chat_id):
            return None  # чужой чат — молчим
        who, err = self.check(ch, chat, msg.get("from") or {})
        if err:
            return err, None
        if cmd in ("help", "start"):
            return HELP, None
        if cmd == "status":
            return self.status_text(), None
        if cmd == "top":
            return self.top_text()
        if cmd == "fw":
            return self.fw_text(), None
        if cmd == "ids":
            return self.ids_text(), None
        if cmd == "f2b":
            return self.f2b_text(), None
        if cmd == "open":
            return self.open_cmd(args, who, chat), None
        ip = args[0] if args else ""
        try:
            ipaddress.ip_network(ip, strict=False)
        except ValueError:
            return f"Укажите адрес: /{cmd} 203.0.113.5" + (" [часов]" if cmd == "ban" else ""), None
        if cmd == "ip":
            return self.ip_text(ip)
        if cmd == "ban":
            hours = 24
            if len(args) > 1:
                try:
                    hours = max(1, min(int(args[1]), 24 * 365))
                except ValueError:
                    return "Срок — число часов: /ban 203.0.113.5 6", None
            return self.act("b", ip, who, chat, hours * 60), None
        if cmd == "unban":
            return self.act("u", ip, who, chat), None
        return None

    def status_text(self) -> str:
        app = self.app
        now = time.time()
        ov = self.db.one("SELECT SUM(CASE WHEN action='blocked' THEN n ELSE 0 END) AS blocked, "
                         "SUM(CASE WHEN action='challenged' THEN n ELSE 0 END) AS challenged, SUM(n) AS n "
                         "FROM attack_minute WHERE ts>=?", (now - 3600,)) or {}
        bans = (self.db.one("SELECT COUNT(*) AS n FROM bans WHERE expires_at IS NULL OR expires_at>?", (now,))
                or {}).get("n", 0)
        st = app.protection.attack_state()
        under = ["все сайты"] if st.get("global") else []
        under += [f"сайт {k}" for k, v in (st.get("sites") or {}).items() if v]
        counts = (getattr(app.insights, "last", None) or {}).get("counts") or {}
        try:
            running = app.nginx.is_running()
        except Exception:  # noqa: BLE001
            running = False
        lines = [f"{socket.gethostname()} · Nginx Manager {VERSION}",
                 f"nginx: {'работает' if running else 'НЕ РАБОТАЕТ'}",
                 f"Атак за час: {int(ov.get('n') or 0)} (заблокировано {int(ov.get('blocked') or 0)}, "
                 f"проверка браузера {int(ov.get('challenged') or 0)})",
                 f"Заблокированных адресов: {bans}",
                 f"«Под атакой»: {', '.join(under) if under else 'выключен'}",
                 f"Проблемы по анализу: критичных {counts.get('crit', 0)}, внимание {counts.get('warn', 0)}"]
        return "\n".join(lines)

    def top_text(self) -> Tuple[str, Optional[Dict[str, Any]]]:
        rows = self.app.protection.analytics.attackers(1, limit=5)
        if not rows:
            return "За последний час атак не было", None
        key = secret(self.db)
        lines, kb = ["Атакующие за час:"], []
        for r in rows:
            lines.append(f"{r['ip']}{' (' + r['country'] + ')' if r.get('country') else ''}: оценка {r['score']}, "
                         f"атак {r['n']}, {r['tool_title']}" + (" — заблокирован" if r["banned"] else ""))
            if not r["banned"]:
                kb.append([{"text": f"Заблокировать {r['ip']}", "callback_data": callback_data(key, "b", r["ip"])}])
        return "\n".join(lines), ({"inline_keyboard": kb[:5]} if kb else None)

    def ip_text(self, ip: str) -> Tuple[str, Optional[Dict[str, Any]]]:
        rows = [r for r in self.app.protection.analytics.attackers(168, limit=2000) if r["ip"] == ip]
        ban = self.db.one("SELECT expires_at, reason FROM bans WHERE net=?", (ip,))
        if rows:
            r = rows[0]
            text = (f"{ip}{' (' + r['country'] + ')' if r.get('country') else ''}"
                    f"{', AS' + str(r['asn']) + ' ' + r.get('org', '') if r.get('asn') else ''}\n"
                    f"За неделю: атак на сайты {r['n']}, правил {r['rules']}, сайтов {r['sites']}, "
                    f"инструмент — {r['tool_title']}")
        else:
            text = f"{ip}: атак на сайты за неделю нет"
        try:  # сетевая защита и общая оценка угрозы
            from ..netsec import timeline
            if "/" not in ip:
                d = timeline.build(self.app, ip, 7, limit=0)
                th = d["threat"]
                lv = {"high": "высокая", "medium": "средняя", "low": "низкая", "none": "нет признаков",
                      "trusted": "доверенный"}.get(th["level"], th["level"])
                text += f"\nОценка угрозы: {th['score']} ({lv})"
                for x in th["parts"][:4]:
                    text += f"\n • +{x['points']} {x['text']}"
        except Exception:  # noqa: BLE001
            log.exception("карточка адреса для Telegram")
        text += "\n" + (f"Заблокирован: {ban['reason']}" if ban else "Не заблокирован")
        acts = ["u"] if ban else ["b"]
        if self.app.protection.settings().abuseipdb_key:
            acts.append("r")
        return text, keyboard(secret(self.db), ip, acts, self.profile_url(ip))

    # ---------------------------------------------------------------- сетевая защита
    def fw_text(self) -> str:
        fw = self.app.firewall
        cfg = fw.settings()
        now = time.time()
        if not cfg.enabled:
            return "Брандмауэр панели выключен"
        drops = self.db.scalar("SELECT SUM(n) FROM fw_drop_minute WHERE ts>=?", (now - 3600,)) or 0
        srcs = self.db.scalar("SELECT COUNT(DISTINCT src) FROM fw_drop_minute WHERE ts>=?", (now - 3600,)) or 0
        ports = self.db.query("SELECT dport, proto, SUM(n) n FROM fw_drop_minute WHERE ts>=? AND dport>0 GROUP BY dport, "
                              "proto ORDER BY n DESC LIMIT 3", (now - 3600,))
        lines = [f"Брандмауэр: {sum(1 for r in cfg.rules if r.active_at(now))} правил действует из {len(cfg.rules)}, "
                 f"входящие по умолчанию — {'запрещены' if cfg.default_in != 'accept' else 'разрешены'}"]
        if fw.pending:
            lines.append("⚠ Новые правила ждут подтверждения в панели — иначе откатятся")
        lines.append(f"Отброшено за час: {drops} пакетов с {srcs} адресов"
                     + (" (порты " + ", ".join(f"{r['dport']}/{r['proto']}" for r in ports) + ")" if ports else ""))
        temp = [r for r in cfg.rules if r.expires and r.expires > now]
        if temp:
            lines.append("Временные: " + "; ".join(f"{r.name or r.ports} до "
                                                    f"{time.strftime('%d.%m %H:%M', time.localtime(r.expires))}"
                                                    for r in temp[:5]))
        return "\n".join(lines)

    def ids_text(self) -> str:
        ids = self.app.ids
        cfg = ids.settings()
        if not cfg.enabled:
            return "IDS/IPS выключена"
        now = time.time()
        running = ids.running() if ids.installed() else False
        t = self.db.one("SELECT SUM(n) n, SUM(CASE WHEN severity=1 THEN n ELSE 0 END) high, SUM(CASE WHEN "
                        "action='blocked' THEN n ELSE 0 END) blocked FROM ids_minute WHERE ts>=?", (now - 3600,)) or {}
        top = self.db.query("SELECT sid, SUM(n) n FROM ids_minute WHERE ts>=? GROUP BY sid ORDER BY n DESC LIMIT 3",
                            (now - 3600,))
        names = {r["sid"]: r["msg"] for r in self.db.query(
            "SELECT sid, MAX(msg) msg FROM ids_alerts WHERE sid IN (%s) GROUP BY sid" % ",".join("?" * len(top)),
            [r["sid"] for r in top])} if top else {}
        rs = self.db.kv_get("ids_ruleset", {}) or {}
        lines = [f"IDS/IPS ({cfg.mode.upper()}): Suricata {'работает' if running else 'НЕ РАБОТАЕТ'}"
                 + (f", правил {rs.get('enabled')}" if rs.get("enabled") else ""),
                 f"Срабатываний за час: {int(t.get('n') or 0)} (серьёзных {int(t.get('high') or 0)}, "
                 f"заблокировано {int(t.get('blocked') or 0)})"]
        for r in top:
            lines.append(f" • {(names.get(r['sid']) or 'sid ' + str(r['sid']))[:70]} — {r['n']}")
        return "\n".join(lines)

    def f2b_text(self) -> str:
        now = time.time()
        last = self.db.scalar("SELECT MAX(ts) FROM f2b_status") or 0
        rows = self.db.query("SELECT jail, banned FROM f2b_status WHERE ts=? ORDER BY banned DESC", (last,)) \
            if last and now - last < 900 else []
        bans = self.db.scalar("SELECT COUNT(*) FROM f2b_bans WHERE ts>=?", (now - 3600,)) or 0
        if not rows:
            return f"fail2ban не отвечает (или не установлен); банов за час по истории: {bans}"
        return "\n".join([f"fail2ban: забанено сейчас {sum(r['banned'] for r in rows)}, банов за час {bans}"]
                         + [f" • {r['jail']}: {r['banned']}" for r in rows[:8]])

    def open_cmd(self, args: List[str], who: str, chat: str) -> str:
        """/open ssh [часов] [адрес]: с адресом — правило сразу; без — одноразовая ссылка (порт откроется адресу,
        с которого её откроют)."""
        if not args:
            return "Укажите порт: /open ssh 2 — ссылка на 2 часа, /open 22 2 203.0.113.5 — сразу для адреса"
        fw = self.app.firewall
        name = args[0].lower()
        from ..netsec.models import PORT_PRESETS
        presets = {k.lower(): v for k, v in PORT_PRESETS.items()}
        ports = OPEN_ALIASES.get(name) or presets.get(name) or (name if re.fullmatch(r"[\d,\-]+", name) else "")
        if not ports:
            return f"Не знаю порт «{args[0]}»: укажите номер, например /open 2222"
        hours = 2.0
        ip = ""
        for a in args[1:]:
            try:
                ipaddress.ip_address(a)
                ip = a
                continue
            except ValueError:
                pass
            try:
                hours = max(0.25, min(float(a.replace(",", ".")), 24 * 7))
            except ValueError:
                return "Срок — число часов: /open ssh 2"
        if not fw.settings().enabled:
            return "Брандмауэр панели выключен — порты открывает системный брандмауэр, не панель"
        proto = "udp" if name in ("wireguard", "openvpn", "ntp", "snmp") else "tcp+udp" if name == "dns" else "tcp"
        if ip:
            return self._open_now(ports, proto, hours, ip, who, chat)
        p = self.app.panel()
        if not p.panel_domain:
            return ("Ссылку сделать не из чего: не задан домен панели (Настройки панели → Сеть). Укажите адрес: "
                    f"/open {args[0]} {hours:g} 203.0.113.5")
        try:
            token = fw.knock_create(ports, proto, hours, who)
        except ValueError as e:
            return f"Не выполнено: {e}"
        self.db.event("info", "firewall", f"Ссылка для открытия порта {ports} на {hours:g} ч выдана в Telegram ({who})")
        return (f"Ссылка действует 15 минут и один раз. Откройте её с устройства, которому нужен доступ — порт "
                f"{ports} откроется для его адреса на {hours:g} ч:\nhttps://{p.panel_domain}/knock/{token}")

    def _open_now(self, ports: str, proto: str, hours: float, ip: str, who: str, chat: str) -> str:
        from ..netsec.models import FirewallRule, FirewallSettings
        fw = self.app.firewall
        loop = getattr(getattr(self.app, "events", None), "loop", None)
        if not loop or loop.is_closed():
            return "Не выполнено: панель занята, повторите"
        cfg = fw.settings()
        rule = FirewallRule(name=f"Из Telegram: {who}"[:80], ports=ports, proto=proto, sources=[ip],
                            expires=time.time() + hours * 3600,
                            comment=f"/open из Telegram ({who})")
        cfg.rules.insert(0, rule)
        cfg = FirewallSettings.model_validate(cfg.model_dump())
        if fw.pending:
            return "Сейчас другие правила ждут подтверждения — повторите через пару минут"
        fut = asyncio.run_coroutine_threadsafe(fw.apply(cfg, who, confirm=False), loop)
        try:
            fut.result(timeout=60)
        except Exception as e:  # noqa: BLE001
            return f"Не выполнено: {e}"[:190]
        self.db.event("info", "firewall", f"Порт {ports} открыт для {ip} на {hours:g} ч из Telegram ({who})", {"ip": ip})
        self.db.execute("INSERT INTO audit_log(ts, username, ip, action, target, details) VALUES(?,?,?,?,?,?)",
                        (time.time(), who, "", "firewall_open", f"{ports} {ip}",
                         json.dumps({"via": "telegram", "chat": chat, "hours": hours}, ensure_ascii=False)))
        return f"Порт {ports} открыт для {ip} на {hours:g} ч (правило удалится само)"

    def poll_once(self, token_key: str, ch, timeout: int = 25) -> int:
        """Один длинный опрос getUpdates для бота канала; возвращает число обработанных нажатий и команд."""
        off = self.offsets.get(token_key)
        payload: Dict[str, Any] = {"timeout": timeout, "allowed_updates": ["callback_query", "message"]}
        if off is not None:
            payload["offset"] = off
        d = api(ch.telegram_api, ch.telegram_token, "getUpdates", payload, timeout=timeout + 10)
        if not d.get("ok"):
            raise ValueError(d.get("description") or "ошибка getUpdates")
        n = 0
        for u in d.get("result") or []:
            self.offsets[token_key] = u["update_id"] + 1
            msg_in = u.get("message")
            if msg_in:
                res = self.command(ch, msg_in)
                if res:
                    text, markup = res
                    body: Dict[str, Any] = {"chat_id": ch.telegram_chat_id, "text": text[:4000],
                                            "reply_to_message_id": msg_in.get("message_id"),
                                            "disable_web_page_preview": True}
                    if markup:
                        body["reply_markup"] = markup
                    api(ch.telegram_api, ch.telegram_token, "sendMessage", body, timeout=15)
                    n += 1
                continue
            cq = u.get("callback_query")
            if not cq:
                continue
            text = self.handle(ch, cq)
            api(ch.telegram_api, ch.telegram_token, "answerCallbackQuery",
                {"callback_query_id": cq["id"], "text": text, "show_alert": False}, timeout=15)
            msg = cq.get("message") or {}
            if msg.get("message_id"):
                who = (cq.get("from") or {}).get("username") or (cq.get("from") or {}).get("first_name") or ""
                api(ch.telegram_api, ch.telegram_token, "sendMessage",
                    {"chat_id": ch.telegram_chat_id, "text": f"{text}" + (f" — @{who}" if who else ""),
                     "reply_to_message_id": msg["message_id"]}, timeout=15)
            n += 1
        return n

    async def run(self) -> None:
        await asyncio.sleep(10)
        while True:
            chans = self.channels()
            if not chans:
                await asyncio.sleep(30)
                continue
            seen = set()
            for cid, ch in chans:
                key = hashlib.sha256(ch.telegram_token.encode()).hexdigest()[:16]
                if key in seen:
                    continue
                seen.add(key)
                try:
                    n = await asyncio.to_thread(self.poll_once, key, ch, 20 if len(chans) == 1 else 2)
                    self.status[str(cid)] = {"ok": True, "at": time.time(), "handled": n, "error": ""}
                except Exception as e:  # noqa: BLE001
                    prev = (self.status.get(str(cid)) or {}).get("error")
                    self.status[str(cid)] = {"ok": False, "at": time.time(), "error": str(e)[:300]}
                    if not prev:
                        self.db.event("warning", "alerts", f"Telegram «{ch.name}»: кнопки действий не работают — {e}"
                                      [:400])
                    await asyncio.sleep(30)
            await asyncio.sleep(1)

    def start(self) -> None:
        self.task = asyncio.get_running_loop().create_task(self.run(), name="tg-actions")


def spawn_sync(app) -> None:
    """Применить список блокировок в nginx из потока опроса Telegram."""
    loop = getattr(app.events, "loop", None)
    if loop and not loop.is_closed():
        loop.call_soon_threadsafe(lambda: loop.create_task(app.bans.sync(force=True)))
