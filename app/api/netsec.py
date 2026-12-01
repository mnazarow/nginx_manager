"""API разделов «Брандмауэр», «Fail2ban» и «IDS/IPS»."""
from __future__ import annotations

import asyncio
import time
from typing import Any, Dict, Optional

from fastapi import Body, Depends, HTTPException, Query, Request

from ..auth import admin, operator, viewer
from ..netsec.models import (Fail2banSettings, FirewallRule, FirewallSettings, IdsSettings, IdsSource, IdsSuppress)
from ..utils import which
from .routes import audit, clamp, rng, router


def _nm(request: Request):
    return request.app.state.nm


def _period(frm: Optional[float], to: Optional[float], default: int = 86400):
    return rng(frm, to, default)


# =============================================================================
#  Брандмауэр
# =============================================================================
@router.get("/firewall")
async def fw_get(request: Request, user=Depends(viewer)):
    """Брандмауэр: состояние (движок, таблицы в ядре, ожидание подтверждения, пойманные ловушками) и настройки."""
    nm = _nm(request)
    st = await asyncio.to_thread(nm.firewall.status)
    from ..netsec.models import PORT_PRESETS
    return {"status": st, "settings": nm.firewall.settings().model_dump(), "presets": PORT_PRESETS}


@router.put("/firewall")
async def fw_save(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Сохранить настройки брандмауэра без применения (FirewallSettings)."""
    nm = _nm(request)
    cfg = FirewallSettings.model_validate(body)
    nm.firewall.save(cfg)
    audit(request, user, "firewall_save", "", {"rules": len(cfg.rules), "enabled": cfg.enabled})
    return {"ok": True}


@router.get("/firewall/preview")
async def fw_preview(request: Request, user=Depends(viewer)):
    """Что получит ядро при применении: правила nftables (ufw / firewalld), предупреждения, закрываемые слушающие порты."""
    return await asyncio.to_thread(_nm(request).firewall.preview)


@router.post("/firewall/apply")
async def fw_apply(request: Request, body: Dict[str, Any] = Body(default={}), user=Depends(admin)):
    """Применить: {settings?, confirm=true}. С подтверждением — ответ confirm_by; без него правила вернутся сами."""
    nm = _nm(request)
    cfg = FirewallSettings.model_validate(body["settings"]) if body.get("settings") else nm.firewall.settings()
    try:
        res = await nm.firewall.apply(cfg, user["username"], confirm=bool(body.get("confirm", True)))
    except ValueError as e:
        raise HTTPException(409, str(e))
    audit(request, user, "firewall_apply", res.get("engine", ""), {"warnings": res.get("warnings")})
    if not res.get("confirm_by"):
        push_netsec_later(nm)
    return res


@router.post("/firewall/confirm")
async def fw_confirm(request: Request, user=Depends(admin)):
    """Подтвердить применённые правила (иначе — откат по истечении срока)."""
    nm = _nm(request)
    ok = nm.firewall.confirm(user["username"])
    if ok:
        push_netsec_later(nm)
    return {"ok": ok}


@router.post("/firewall/rollback")
async def fw_rollback(request: Request, user=Depends(admin)):
    """Вернуть прежние правила, пока применение не подтверждено (409 — нечего откатывать)."""
    nm = _nm(request)
    if not (nm.firewall.pending or nm.db.kv_get("firewall_pending")):
        raise HTTPException(409, "Нечего откатывать: применение уже подтверждено")
    res = await nm.firewall.rollback(f"отменено пользователем {user['username']}")
    audit(request, user, "firewall_rollback", "", {})
    return res


def _rules_op(nm, fn):
    cfg = nm.firewall.settings()
    fn(cfg)
    cfg = FirewallSettings.model_validate(cfg.model_dump())
    nm.firewall.save(cfg)
    return cfg


@router.post("/firewall/rules")
async def fw_rule_add(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Добавить правило {FirewallRule, position?} (без применения)."""
    nm = _nm(request)
    rule = FirewallRule.model_validate({**body, "id": ""})
    pos = body.get("position")
    cfg = _rules_op(nm, lambda c: c.rules.insert(pos if isinstance(pos, int) and 0 <= pos <= len(c.rules)
                                                 else len(c.rules), rule))
    audit(request, user, "firewall_rule_add", rule.name, rule.model_dump())
    return {"rule": rule.model_dump(), "rules": [r.model_dump() for r in cfg.rules]}


@router.post("/firewall/rules/validate")
async def fw_rule_validate(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Проверить правило из формы (ничего не сохраняет): ошибки — 422 по полям, иначе правило с номером."""
    return FirewallRule.model_validate(body).model_dump()


@router.put("/firewall/rules/{rid}")
async def fw_rule_put(rid: str, request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Изменить правило по номеру (без применения)."""
    nm = _nm(request)
    cfg = nm.firewall.settings()
    idx = next((i for i, r in enumerate(cfg.rules) if r.id == rid), None)
    if idx is None:
        raise HTTPException(404, "Правило не найдено")
    cfg.rules[idx] = FirewallRule.model_validate({**body, "id": rid})
    nm.firewall.save(FirewallSettings.model_validate(cfg.model_dump()))
    audit(request, user, "firewall_rule_edit", cfg.rules[idx].name, body)
    return {"rule": cfg.rules[idx].model_dump()}


@router.delete("/firewall/rules/{rid}")
async def fw_rule_del(rid: str, request: Request, user=Depends(admin)):
    """Удалить правило (без применения)."""
    nm = _nm(request)
    cfg = nm.firewall.settings()
    left = [r for r in cfg.rules if r.id != rid]
    if len(left) == len(cfg.rules):
        raise HTTPException(404, "Правило не найдено")
    cfg.rules = left
    nm.firewall.save(cfg)
    audit(request, user, "firewall_rule_delete", rid, {})
    return {"ok": True}


@router.post("/firewall/rules/order")
async def fw_rule_order(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Порядок правил: {ids: [номера в новом порядке]} — список должен совпадать с текущим."""
    nm = _nm(request)
    order = [str(x) for x in body.get("ids") or []]
    cfg = nm.firewall.settings()
    by = {r.id: r for r in cfg.rules}
    if sorted(order) != sorted(by):
        raise HTTPException(400, "Список правил изменился — обновите страницу")
    cfg.rules = [by[i] for i in order]
    nm.firewall.save(cfg)
    return {"ok": True}


@router.get("/firewall/suggest")
async def fw_suggest(request: Request, user=Depends(viewer)):
    """Правила «разрешить» для слушающих портов (форма показывает их и добавляет выбранные)."""
    rules = await asyncio.to_thread(_nm(request).firewall.suggest_rules)
    return [r.model_dump() for r in rules]


@router.get("/firewall/ports")
async def fw_ports(request: Request, user=Depends(viewer)):
    """Карта портов: что слушает сервер и что брандмауэр сделает с соединением из интернета."""
    return await asyncio.to_thread(_nm(request).firewall.exposure)


@router.get("/firewall/connections")
async def fw_conns(request: Request, user=Depends(viewer)):
    """Установленные соединения сервера: по адресам (с программами и портами) и списком."""
    from ..netsec.firewall import connections
    rows = await asyncio.to_thread(connections)
    nm = _nm(request)
    geo = nm.stats.geoip
    by: Dict[str, Dict[str, Any]] = {}
    for c in rows:
        e = by.setdefault(c["remote"], {"ip": c["remote"], "n": 0, "ports": set(), "processes": set(),
                                        "country": geo.country(c["remote"]) if c["remote"] else ""})
        e["n"] += 1
        e["ports"].add(c["lport"])
        if c["process"]:
            e["processes"].add(c["process"])
    groups = sorted(({**v, "ports": sorted(v["ports"])[:20], "processes": sorted(v["processes"])}
                     for v in by.values()), key=lambda x: -x["n"])
    return {"total": len(rows), "groups": groups[:500], "items": rows[:500]}


@router.post("/firewall/simulate")
async def fw_simulate(request: Request, body: Dict[str, Any] = Body(...), user=Depends(viewer)):
    """Что будет с соединением: {ip, port, proto} → вердикт и сработавшее правило."""
    try:
        port = int(body.get("port") or 0)
    except (TypeError, ValueError):
        raise HTTPException(400, "Порт — число")
    if not 0 <= port <= 65535:
        raise HTTPException(400, "Порт — от 0 до 65535")
    proto = body.get("proto") or "tcp"
    if proto not in ("tcp", "udp", "icmp"):
        raise HTTPException(400, "Протокол — tcp, udp или icmp")
    return await asyncio.to_thread(_nm(request).firewall.simulate, str(body.get("ip") or ""), port, proto)


@router.get("/firewall/stats")
async def fw_stats(request: Request, frm: Optional[float] = Query(None, alias="from"),
                   to: Optional[float] = Query(None), user=Depends(viewer)):
    """Статистика за период (from, to): ряды счётчиков и отброшенных пакетов, топы, счётчики сейчас."""
    s, e = _period(frm, to)
    nm = _nm(request)
    series = await asyncio.to_thread(nm.firewall.series, s, e)
    tops = await asyncio.to_thread(nm.firewall.tops, s, e)
    counters = await asyncio.to_thread(nm.firewall.counters_now)
    return {"series": series, "tops": tops, "counters": counters, "from": s, "to": e}


@router.get("/firewall/drops")
async def fw_drops(request: Request, frm: Optional[float] = Query(None, alias="from"), to: Optional[float] = Query(None),
                   src: str = "", port: int = 0, tag: str = "", limit: int = 500, user=Depends(viewer)):
    """Журнал отброшенных пакетов по минутам: from, to, src, port, tag, limit."""
    s, e = _period(frm, to)
    return _nm(request).firewall.drops_log(s, e, src, port, tag, clamp(limit, 5000))


@router.get("/firewall/external")
async def fw_external(request: Request, user=Depends(viewer)):
    """Правила сервера вне панели (другие таблицы nftables, ufw, firewalld); администратору — правила панели в ядре."""
    nm = _nm(request)
    ext = await asyncio.to_thread(nm.firewall.external_rules)
    ext["ruleset"] = await asyncio.to_thread(nm.firewall.ruleset_text) if user["role"] == "admin" else ""
    return ext


@router.get("/firewall/versions")
async def fw_versions(request: Request, user=Depends(viewer)):
    """История применённых (и подтверждённых) правил брандмауэра: кто, когда, сколько правил; current — действует."""
    return await asyncio.to_thread(_nm(request).firewall.versions)


@router.get("/firewall/versions/{vid}")
async def fw_version(vid: int, request: Request, user=Depends(viewer)):
    """Версия правил и чем она отличается от сохранённых сейчас настроек."""
    nm = _nm(request)
    try:
        cfg = nm.firewall.version(vid)
        d = await asyncio.to_thread(nm.firewall.version_diff, vid)
    except ValueError as e:
        raise HTTPException(404, str(e))
    return {"settings": cfg.model_dump(), "diff": d}


@router.post("/firewall/versions/{vid}/restore")
async def fw_version_restore(vid: int, request: Request, user=Depends(admin)):
    """Вернуть версию правил: применяется с подтверждением, как обычное применение."""
    nm = _nm(request)
    try:
        cfg = nm.firewall.version(vid)
    except ValueError as e:
        raise HTTPException(404, str(e))
    if nm.firewall.pending:
        raise HTTPException(409, "Предыдущее применение ещё ждёт подтверждения")
    try:
        res = await nm.firewall.apply(cfg, user["username"], confirm=True)
    except ValueError as e:
        raise HTTPException(409, str(e))
    nm.db.event("info", "firewall", f"Возвращена версия правил брандмауэра №{vid} ({user['username']})")
    audit(request, user, "firewall_version_restore", str(vid))
    return res


@router.get("/firewall/outbound")
async def fw_outbound(request: Request, frm: Optional[float] = Query(None, alias="from"),
                      to: Optional[float] = Query(None), user=Depends(viewer)):
    """Исходящие соединения сервера за период (по часам): порты, программы, адреса, страны, новые адреса."""
    s, e = _period(frm, to)
    return {**await asyncio.to_thread(_nm(request).firewall.outbound, s, e), "from": s, "to": e}


@router.post("/firewall/outbound/rules")
async def fw_outbound_rules(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Добавить разрешающие правила исходящих для портов {ports: [[порт, "tcp"|"udp"], ...]} (без применения;
    затем можно запретить исходящие по умолчанию)."""
    nm = _nm(request)
    raw = body.get("ports") or []
    try:
        pairs = [(int(x[0]), str(x[1])) for x in raw if isinstance(x, (list, tuple)) and len(x) == 2]
    except (TypeError, ValueError):
        raise HTTPException(400, "ports: [[порт, протокол], ...]")
    if not pairs or any(not 0 < pt < 65536 or pr not in ("tcp", "udp") for pt, pr in pairs):
        raise HTTPException(400, "Выберите порты (1–65535, tcp или udp)")
    rules = nm.firewall.outbound_rules(pairs)
    cfg = _rules_op(nm, lambda c: c.rules.extend(rules))
    audit(request, user, "firewall_outbound_rules", "", {"ports": pairs})
    return {"added": [r.model_dump() for r in rules], "rules": [r.model_dump() for r in cfg.rules]}


@router.get("/firewall/docker")
async def fw_docker(request: Request, user=Depends(viewer)):
    """Опубликованные порты контейнеров Docker и что с ними сделает брандмауэр (по правилам входящих)."""
    nm = _nm(request)
    env = await asyncio.to_thread(nm.firewall.env)
    pubs = await asyncio.to_thread(nm.firewall.docker_published)
    cfg = nm.firewall.settings()
    if pubs and cfg.docker_ports == "rules":
        ctx = await asyncio.to_thread(nm.firewall.context, cfg)
        for x in pubs:
            r = nm.firewall.simulate("198.51.100.7", x["port"], x["proto"], cfg, ctx)
            x["verdict"] = "accept" if r["verdict"] == "accept" and r.get("rule") not in ("antilock", "policy") else "drop"
            x["reason"] = r["reason"] if x["verdict"] == "accept" else "нет разрешающего правила для этого порта"
    elif pubs:
        for x in pubs:
            x["verdict"], x["reason"] = ("local", "только на localhost") if x["local_only"] else \
                ("accept", "открыт всем — так опубликовал Docker")
    return {"docker": bool(env.get("docker")), "ports": pubs, "mode": cfg.docker_ports,
            "protect": cfg.docker_protect}


@router.post("/firewall/quick")
async def fw_quick(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Быстрые действия: открыть порт, закрыть порт, разрешить адрес — правило добавляется в начало и применяется."""
    nm = _nm(request)
    kind = body.get("kind")
    if kind == "open":
        rule = FirewallRule(name=body.get("name") or f"Порт {body.get('ports')}", ports=str(body.get("ports") or ""),
                            proto=body.get("proto") or "tcp", sources=body.get("sources") or [])
    elif kind == "close":
        rule = FirewallRule(name=body.get("name") or f"Закрыть {body.get('ports')}", action="deny",
                            ports=str(body.get("ports") or ""), proto=body.get("proto") or "tcp")
    elif kind == "allow_ip":
        rule = FirewallRule(name=body.get("name") or f"Доступ {body.get('ip')}", proto="any",
                            sources=[str(body.get("ip") or "")],
                            expires=time.time() + int(body["hours"]) * 3600 if body.get("hours") else None)
    else:
        raise HTTPException(400, "Неизвестное действие")
    if kind != "allow_ip" and not rule.ports:
        raise HTTPException(400, "Укажите порт")
    cfg = nm.firewall.settings()
    cfg.rules.insert(0, rule)
    cfg = FirewallSettings.model_validate(cfg.model_dump())
    try:
        res = await nm.firewall.apply(cfg, user["username"], confirm=True)
    except ValueError as e:
        raise HTTPException(409, str(e))
    audit(request, user, "firewall_quick", kind, rule.model_dump())
    return {"rule": rule.model_dump(), **res}


# =============================================================================
#  Fail2ban
# =============================================================================
@router.get("/fail2ban")
async def f2b_get(request: Request, fresh: bool = False, user=Depends(viewer)):
    """Fail2ban: состояние, jail'ы с числами банов и попыток, настройки и каталог готовых jail'ов."""
    nm = _nm(request)
    from ..netsec.fail2ban import catalog
    ov = await asyncio.to_thread(nm.fail2ban.overview, fresh)
    return {"overview": ov, "settings": nm.fail2ban.settings().model_dump(),
            "catalog": catalog([j["name"] for j in ov.get("jails", [])])}


@router.put("/fail2ban")
async def f2b_save(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Применить настройки fail2ban (Fail2banSettings): файлы панели, проверка fail2ban-client -t, перезагрузка."""
    nm = _nm(request)
    cfg = Fail2banSettings.model_validate(body)
    try:
        res = await nm.fail2ban.apply(cfg, user["username"])
    except ValueError as e:
        raise HTTPException(409, str(e))
    audit(request, user, "fail2ban_apply", "", {"jails": [j.name for j in cfg.jails], "managed": cfg.managed})
    push_netsec_later(nm)
    return res


@router.post("/fail2ban/jail-from-template")
async def f2b_template(request: Request, body: Dict[str, Any] = Body(...), user=Depends(viewer)):
    """Заготовка jail по шаблону каталога (не сохраняется — для формы)."""
    from ..netsec.fail2ban import TEMPLATES, template_jail
    from ..netsec.firewall import ssh_ports
    t = next((x for x in TEMPLATES if x["name"] == body.get("name")), None)
    if not t:
        raise HTTPException(404, "Шаблон не найден")
    return template_jail(t, await asyncio.to_thread(ssh_ports)).model_dump()


@router.post("/fail2ban/jails/validate")
async def f2b_jail_validate(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Проверить jail из формы (ничего не сохраняет)."""
    from ..netsec.models import Fail2banJail
    return Fail2banJail.model_validate(body).model_dump()


@router.post("/fail2ban/control")
async def f2b_control(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Управление: {action: start|stop|restart|reload, jail?} — весь fail2ban или один jail."""
    nm = _nm(request)
    action, jail = str(body.get("action") or ""), str(body.get("jail") or "")
    if action in ("stop", "restart") and not jail and user["role"] != "admin":
        raise HTTPException(403, "Останавливать fail2ban целиком может только администратор")
    try:
        ok, out = await asyncio.to_thread(nm.fail2ban.control, action, jail)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(request, user, "fail2ban_control", f"{action} {jail}".strip(), {"ok": ok})
    return {"ok": ok, "output": out}


@router.post("/fail2ban/ban")
async def f2b_ban(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Забанить адрес в jail: {jail, ip} (доверенные адреса панели не банятся)."""
    nm = _nm(request)
    try:
        out = await asyncio.to_thread(nm.fail2ban.ban, str(body.get("jail") or ""), str(body.get("ip") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(request, user, "fail2ban_ban", str(body.get("ip")), {"jail": body.get("jail")})
    return {"ok": True, "output": out}


@router.post("/fail2ban/unban")
async def f2b_unban(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Разбанить: {ip, jail?} или {all: true} (снять все — только администратор)."""
    nm = _nm(request)
    try:
        if body.get("all"):
            if user["role"] != "admin":
                raise HTTPException(403, "Снять все баны может только администратор")
            out = await asyncio.to_thread(nm.fail2ban.unban_all)
        else:
            out = await asyncio.to_thread(nm.fail2ban.unban, str(body.get("ip") or ""), str(body.get("jail") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(request, user, "fail2ban_unban", str(body.get("ip") or "все"), {"jail": body.get("jail")})
    return {"ok": True, "output": out}


@router.get("/fail2ban/bans")
async def f2b_bans(request: Request, user=Depends(viewer)):
    """Заблокированные сейчас: адрес, jail, с какого времени, сколько осталось, строки журнала."""
    return await asyncio.to_thread(_nm(request).fail2ban.current_bans)


@router.get("/fail2ban/stats")
async def f2b_stats(request: Request, frm: Optional[float] = Query(None, alias="from"),
                    to: Optional[float] = Query(None), user=Depends(viewer)):
    """Статистика за период (по умолчанию неделя): ряды банов и попыток по jail'ам, топы, тепловая карта."""
    s, e = _period(frm, to, 7 * 86400)
    nm = _nm(request)
    return {"series": nm.fail2ban.series(s, e), "tops": nm.fail2ban.tops(s, e), "from": s, "to": e}


@router.get("/fail2ban/history")
async def f2b_history(request: Request, frm: Optional[float] = Query(None, alias="from"),
                      to: Optional[float] = Query(None), jail: str = "", ip: str = "", limit: int = 500,
                      user=Depends(viewer)):
    """История банов за период: from, to, jail, ip, limit."""
    s, e = _period(frm, to, 7 * 86400)
    return _nm(request).fail2ban.history(s, e, jail, ip, clamp(limit, 5000))


@router.get("/fail2ban/filters")
async def f2b_filters(request: Request, user=Depends(viewer)):
    """Фильтры /etc/fail2ban/filter.d: имя, фильтр панели ли, есть ли .local."""
    return await asyncio.to_thread(_nm(request).fail2ban.filters)


@router.get("/fail2ban/filters/{name}")
async def f2b_filter(name: str, request: Request, user=Depends(viewer)):
    """Текст фильтра (с .local, если есть)."""
    try:
        return {"name": name, "text": _nm(request).fail2ban.filter_text(name)}
    except ValueError as e:
        raise HTTPException(404, str(e))


@router.put("/fail2ban/filters/{name}")
async def f2b_filter_save(name: str, request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Свой фильтр nginx-manager-…: {failregex, ignoreregex?, datepattern?} — выражения проверяются."""
    try:
        text = _nm(request).fail2ban.save_filter(name, str(body.get("failregex") or ""),
                                                 str(body.get("ignoreregex") or ""), str(body.get("datepattern") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(request, user, "fail2ban_filter_save", name, {})
    return {"name": name, "text": text}


@router.delete("/fail2ban/filters/{name}")
async def f2b_filter_delete(name: str, request: Request, user=Depends(admin)):
    """Удалить свой фильтр (не используемый jail'ами панели)."""
    try:
        _nm(request).fail2ban.delete_filter(name)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(request, user, "fail2ban_filter_delete", name, {})
    return {"ok": True}


@router.post("/fail2ban/test")
async def f2b_test(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Проверка фильтра fail2ban-regex: {filter | regex, logpath | text, datepattern?} → совпадения и адреса."""
    try:
        return await asyncio.to_thread(_nm(request).fail2ban.test_regex, str(body.get("filter") or ""),
                                       str(body.get("regex") or ""), str(body.get("logpath") or ""),
                                       str(body.get("text") or ""), str(body.get("datepattern") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))


@router.get("/fail2ban/log")
async def f2b_log(request: Request, lines: int = 300, jail: str = "", ip: str = "", user=Depends(viewer)):
    """Последние записи журнала fail2ban: lines, jail, ip."""
    return await asyncio.to_thread(_nm(request).fail2ban.log_tail, clamp(lines, 5000), jail, ip)


@router.post("/fail2ban/install")
async def f2b_install(request: Request, user=Depends(admin)):
    """Установить fail2ban (apt/dnf) и запустить."""
    nm = _nm(request)
    res = await nm.diag._pkg_install(["fail2ban"])
    audit(request, user, "fail2ban_install", "", {"ok": res["ok"]})
    if res["ok"]:
        await asyncio.to_thread(nm.fail2ban.start)
    return res


# =============================================================================
#  IDS/IPS
# =============================================================================
@router.get("/ids")
async def ids_get(request: Request, user=Depends(viewer)):
    """IDS/IPS: состояние Suricata, сборка, правила, последнее обновление, источники (ключи скрыты), производительность, настройки."""
    nm = _nm(request)
    st = await asyncio.to_thread(nm.ids.status)
    cfg = nm.ids.settings().model_dump()
    for s in cfg["sources"]:
        s["secret"] = "" if not s.get("secret") else "••••••"
    cfg["abusech_key"] = "••••••" if cfg.get("abusech_key") else ""
    return {"status": st, "settings": cfg, "reputation": await asyncio.to_thread(nm.ids.reputation.counts)}


def _keep_secrets(nm, body: Dict[str, Any]) -> Dict[str, Any]:
    old = {s.id: s.secret for s in nm.ids.settings().sources}
    for s in body.get("sources") or []:
        if s.get("secret") == "••••••":
            s["secret"] = old.get(s.get("id"), "")
    if body.get("abusech_key") == "••••••":
        body["abusech_key"] = nm.ids.settings().abusech_key
    return body


@router.put("/ids")
async def ids_save(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Применить настройки IDS/IPS (IdsSettings): конфигурация Suricata, проверка suricata -T, запуск или перезапуск."""
    nm = _nm(request)
    cfg = IdsSettings.model_validate(_keep_secrets(nm, body))
    try:
        res = await nm.ids.apply(cfg, user["username"])
    except ValueError as e:  # настройки не сохраняются: в панели осталось бы то, чего на сервере нет (например, IPS)
        raise HTTPException(409, str(e))
    audit(request, user, "ids_apply", cfg.mode, {"enabled": cfg.enabled})
    push_netsec_later(nm)
    return res


@router.post("/ids/control")
async def ids_control(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Управление Suricata: {action: start|stop|restart|reload} (остановка — только администратор)."""
    nm = _nm(request)
    action = body.get("action")
    cfg = nm.ids.settings()
    if action == "start":
        ok, out = await asyncio.to_thread(nm.ids.start, cfg)
    elif action == "stop":
        if user["role"] != "admin":
            raise HTTPException(403, "Останавливать IDS/IPS может только администратор")
        ok, out = await asyncio.to_thread(nm.ids.stop)
    elif action == "restart":
        ok, out = await asyncio.to_thread(nm.ids.restart, cfg)
    elif action == "reload":
        ok, out = await asyncio.to_thread(nm.ids.reload_rules)
    else:
        raise HTTPException(400, "Неизвестное действие")
    audit(request, user, "ids_control", str(action), {"ok": ok})
    return {"ok": ok, "output": (out or "")[-3000:]}


@router.post("/ids/update")
async def ids_update(request: Request, body: Dict[str, Any] = Body(default={}), user=Depends(operator)):
    """Обновить правила: {force?, only?: источник, download?: false — только пересобрать}."""
    nm = _nm(request)
    try:
        res = await nm.ids.update(force=bool(body.get("force")), only=body.get("only") or None,
                                  user=user["username"], download=body.get("download", True) is not False)
    except ValueError as e:
        raise HTTPException(409, str(e))
    audit(request, user, "ids_update", str(body.get("only") or "все"), {"test_ok": res.get("test_ok")})
    return res


@router.get("/ids/rules")
async def ids_rules(request: Request, q: str = "", category: str = "", source: str = "", state: str = "",
                    severity: int = 0, sort: str = "severity", limit: int = 100, offset: int = 0, user=Depends(viewer)):
    """Каталог правил: q, category, source, state (on|off|drop|changed|broken), severity, sort, limit, offset."""
    return await asyncio.to_thread(_nm(request).ids.rules, q[:200], category, source, state, severity, sort,
                                   clamp(limit, 500), max(0, offset))


@router.get("/ids/rules/{sid}")
async def ids_rule(sid: int, request: Request, user=Depends(viewer)):
    """Карточка правила: текст, метаданные, срабатывания за неделю по часам, подавления."""
    r = await asyncio.to_thread(_nm(request).ids.rule, sid)
    if not r:
        raise HTTPException(404, "Правило не найдено")
    return r


@router.post("/ids/rules/{sid}")
async def ids_rule_set(sid: int, request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Состояние правила: {state: on|off|drop|alert|default}; правила пересобираются в фоне."""
    nm = _nm(request)
    try:
        cfg = nm.ids.set_rule(sid, str(body.get("state") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    nm.ids.save(cfg)
    nm.ids.rebuild_later(user["username"])
    audit(request, user, "ids_rule", str(sid), {"state": body.get("state")})
    return {"ok": True, "queued": True}


@router.get("/ids/categories")
async def ids_categories(request: Request, user=Depends(viewer)):
    """Категории правил: всего, включено, блокируют, срабатывания за 7 дней, состояние."""
    return await asyncio.to_thread(_nm(request).ids.categories)


@router.post("/ids/categories")
async def ids_category_set(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Состояние категории: {category, state: on|off|drop|alert}; правила пересобираются в фоне."""
    nm = _nm(request)
    try:
        cfg = nm.ids.set_category(str(body.get("category") or ""), str(body.get("state") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    nm.ids.save(IdsSettings.model_validate(cfg.model_dump()))
    nm.ids.rebuild_later(user["username"])
    audit(request, user, "ids_category", str(body.get("category")), {"state": body.get("state")})
    return {"ok": True, "queued": True}


@router.post("/ids/sources")
async def ids_source_add(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Свой источник правил: {name, url, secret?, description?} (%(version)s, %(secret)s в адресе)."""
    nm = _nm(request)
    src = IdsSource.model_validate({**body, "id": "", "builtin": False})
    cfg = nm.ids.settings()
    cfg.sources.append(src)
    nm.ids.save(IdsSettings.model_validate(cfg.model_dump()))
    audit(request, user, "ids_source_add", src.name, {"url": src.url})
    return src.model_dump()


@router.put("/ids/sources/{sid:path}")
async def ids_source_set(sid: str, request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Источник: {enabled?, secret?, name?, url?} (у встроенных — только включение и ключ)."""
    nm = _nm(request)
    cfg = nm.ids.settings()
    src = next((s for s in cfg.sources if s.id == sid), None)
    if not src:
        raise HTTPException(404, "Источник не найден")
    if "enabled" in body:
        src.enabled = bool(body["enabled"])
    if "secret" in body and body["secret"] != "••••••":
        src.secret = str(body["secret"] or "")
    if not src.builtin:
        for k in ("name", "url"):
            if k in body:
                setattr(src, k, body[k])
    nm.ids.save(IdsSettings.model_validate(cfg.model_dump()))
    audit(request, user, "ids_source", sid, {"enabled": src.enabled})
    return {"ok": True}


@router.delete("/ids/sources/{sid:path}")
async def ids_source_del(sid: str, request: Request, user=Depends(admin)):
    """Удалить свой источник и его правила (встроенный — только выключить)."""
    nm = _nm(request)
    cfg = nm.ids.settings()
    src = next((s for s in cfg.sources if s.id == sid), None)
    if not src:
        raise HTTPException(404, "Источник не найден")
    if src.builtin:
        raise HTTPException(400, "Встроенный источник можно только выключить")
    cfg.sources = [s for s in cfg.sources if s.id != sid]
    nm.ids.save(cfg)
    import shutil
    shutil.rmtree(nm.ids.source_dir(sid), ignore_errors=True)
    nm.ids.rebuild_later(user["username"])
    audit(request, user, "ids_source_delete", sid, {})
    return {"ok": True}


@router.post("/ids/upload")
async def ids_upload(request: Request, filename: str = Query(...), user=Depends(admin)):
    """Свой набор правил: тело запроса — файл .rules или архив .tar.gz (как у загрузки резервных копий)."""
    nm = _nm(request)
    buf = bytearray()
    async for chunk in request.stream():
        buf += chunk
        if len(buf) > 300 * 1024 * 1024:
            raise HTTPException(413, "Файл больше 300 МБ")
    blob = bytes(buf)
    if not blob:
        raise HTTPException(400, "Пустой файл")
    name = filename or "rules.rules"
    from ..netsec import ids as I
    up = I.data_dir() / "uploads"
    up.mkdir(exist_ok=True)
    import re as _re
    safe = _re.sub(r"[^A-Za-z0-9_.\-]", "_", name)[:80] or "rules.rules"
    path = up / safe
    path.write_bytes(blob)
    try:
        I.extract(blob, safe, I.data_dir() / "uploads-check")
    except ValueError as e:
        path.unlink(missing_ok=True)
        raise HTTPException(400, f"Не похоже на правила Suricata: {e}")
    cfg = nm.ids.settings()
    sid = "upload/" + _re.sub(r"[^a-z0-9_.\-]", "-", safe.lower())[:40]
    cfg.sources = [s for s in cfg.sources if s.id != sid] + [IdsSource(id=sid, name=f"Загружен: {name}",
                                                                       url=f"file://{path}")]
    nm.ids.save(IdsSettings.model_validate(cfg.model_dump()))
    audit(request, user, "ids_upload", name, {"size": len(blob)})
    try:
        return await nm.ids.update(only=sid, force=True, user=user["username"])
    except ValueError as e:
        raise HTTPException(409, str(e))


@router.put("/ids/local-rules")
async def ids_local(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Свои правила (local.rules): {text} — проверка формата, пересборка и проверка Suricata."""
    nm = _nm(request)
    try:
        n = await asyncio.to_thread(nm.ids.save_local_rules, str(body.get("text") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit(request, user, "ids_local_rules", "", {"rules": n})
    try:
        res = await nm.ids.update(download=False, user=user["username"])
    except ValueError as e:
        raise HTTPException(409, str(e))
    return {"rules": n, **res}


@router.post("/ids/suppress")
async def ids_suppress_add(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Подавление: {sid, track: by_src|by_dst|by_either|none, ip?, comment?}; Suricata перечитывает правила."""
    nm = _nm(request)
    sup = IdsSuppress.model_validate(body)
    cfg = nm.ids.settings()
    if not any(s.sid == sup.sid and s.track == sup.track and s.ip == sup.ip for s in cfg.suppress):
        cfg.suppress.append(sup)
    nm.ids.save(cfg)
    await asyncio.to_thread(nm.ids.write_threshold, cfg)
    ok, out = await asyncio.to_thread(nm.ids.reload_rules)
    audit(request, user, "ids_suppress_add", str(sup.sid), sup.model_dump())
    return {"ok": ok, "output": out}


@router.delete("/ids/suppress/{idx}")
async def ids_suppress_del(idx: int, request: Request, user=Depends(operator)):
    """Удалить подавление по номеру в списке."""
    nm = _nm(request)
    cfg = nm.ids.settings()
    if not 0 <= idx < len(cfg.suppress):
        raise HTTPException(404, "Подавление не найдено")
    gone = cfg.suppress.pop(idx)
    nm.ids.save(cfg)
    await asyncio.to_thread(nm.ids.write_threshold, cfg)
    await asyncio.to_thread(nm.ids.reload_rules)
    audit(request, user, "ids_suppress_delete", str(gone.sid), gone.model_dump())
    return {"ok": True}


@router.get("/ids/alerts")
async def ids_alerts(request: Request, frm: Optional[float] = Query(None, alias="from"), to: Optional[float] = Query(None),
                     q: str = "", sid: int = 0, ip: str = "", severity: int = 0, action: str = "", limit: int = 200,
                     offset: int = 0, user=Depends(viewer)):
    """Срабатывания за период: from, to, q, sid, ip, severity, action (blocked|allowed), limit, offset."""
    s, e = _period(frm, to)
    nm = _nm(request)
    nm.ids.flush()
    return await asyncio.to_thread(nm.ids.alerts, s, e, q[:200], sid, ip[:64], severity, action, clamp(limit, 1000),
                                   max(0, offset))


@router.get("/ids/stats")
async def ids_stats(request: Request, frm: Optional[float] = Query(None, alias="from"),
                    to: Optional[float] = Query(None), user=Depends(viewer)):
    """Статистика за период: ряды по важности, заблокированные, производительность; топы для аналитики."""
    s, e = _period(frm, to)
    nm = _nm(request)
    nm.ids.flush()
    series = await asyncio.to_thread(nm.ids.series, s, e)
    tops = await asyncio.to_thread(nm.ids.tops, s, e)
    return {"series": series, "tops": tops, "from": s, "to": e}


@router.get("/ids/updates")
async def ids_updates(request: Request, user=Depends(viewer)):
    """Отчёты об обновлениях правил: сколько добавлено, изменено, удалено, стало блокировать, сработало бы на трафике."""
    return await asyncio.to_thread(_nm(request).ids.update_reports)


@router.get("/ids/updates/{rid}")
async def ids_update_report(rid: int, request: Request, user=Depends(viewer)):
    """Отчёт об обновлении правил: новые и изменённые правила, категории, CVE, проверка на записанном трафике."""
    try:
        return await asyncio.to_thread(_nm(request).ids.update_report_get, rid)
    except ValueError as e:
        raise HTTPException(404, str(e))


@router.get("/ids/traffic")
async def ids_traffic(request: Request, frm: Optional[float] = Query(None, alias="from"),
                      to: Optional[float] = Query(None), user=Depends(viewer)):
    """Трафик за период (по часам): TLS-клиенты по JA3, SNI, исходящий TLS и DNS-запросы сервера, NXDOMAIN, похожие
    на DGA домены, аномалии протоколов. Нужны журналы EVE tls/dns/anomaly (IDS/IPS → Настройки → Журналы)."""
    s, e = _period(frm, to)
    nm = _nm(request)
    nm.ids.flush()
    return {**await asyncio.to_thread(nm.ids.traffic_report, s, e), "from": s, "to": e}


@router.get("/ids/files")
async def ids_files(request: Request, frm: Optional[float] = Query(None, alias="from"),
                    to: Optional[float] = Query(None), user=Depends(viewer)):
    """Файлы, которые Suricata увидела в трафике (журнал fileinfo с хешами), и совпадения со списками вредоносов."""
    s, e = _period(frm, to)
    nm = _nm(request)
    nm.ids.flush()
    return {**await asyncio.to_thread(nm.ids.files_report, s, e), "from": s, "to": e}


@router.get("/ids/noise")
async def ids_noise(request: Request, days: int = Query(7, ge=1, le=90), user=Depends(viewer)):
    """Самые «шумные» правила за N дней: доля срабатываний, источники и советы (подавить, выключить, блокировать)."""
    nm = _nm(request)
    nm.ids.flush()
    return await asyncio.to_thread(nm.ids.noise, days)


@router.get("/ids/profiles")
async def ids_profiles(request: Request, user=Depends(viewer)):
    """Профили правил: что каждый изменит относительно текущих настроек."""
    from ..netsec.ids import PROFILES
    nm = _nm(request)

    def plans():
        return [nm.ids.profile_plan(k)[1] for k in PROFILES]
    return await asyncio.to_thread(plans)


@router.post("/ids/profile")
async def ids_profile_apply(request: Request, body: Dict[str, Any] = Body(...), user=Depends(operator)):
    """Применить профиль правил: {profile: web|quiet|max}. Категории и пороги меняются, правила, включённые и
    выключенные вручную, и подавления остаются; правила пересобираются в фоне."""
    nm = _nm(request)
    try:
        cfg, diff = await asyncio.to_thread(nm.ids.profile_plan, str(body.get("profile") or ""))
    except ValueError as e:
        raise HTTPException(400, str(e))
    nm.ids.save(cfg)
    if diff["sources_on"]:
        asyncio.get_running_loop().create_task(nm.ids.update(user=user["username"]))
    else:
        nm.ids.rebuild_later(user["username"])
    nm.db.event("info", "ids", f"IDS/IPS: применён профиль правил «{diff['title']}» ({user['username']})",
                {k: diff[k] for k in ("disable", "enable", "drop", "sources_on")})
    audit(request, user, "ids_profile", diff["profile"], {k: diff[k] for k in ("disable", "enable", "drop")})
    return {"ok": True, "queued": True, **diff}


@router.post("/ids/install")
async def ids_install(request: Request, user=Depends(admin)):
    """Установить Suricata (apt; в RHEL-семействе — из EPEL)."""
    nm = _nm(request)
    pkgs = ["suricata"] if which("apt-get") else ["epel-release", "suricata"]
    res = await nm.diag._pkg_install(pkgs)
    nm.ids._ips_supported = None
    audit(request, user, "ids_install", "", {"ok": res["ok"]})
    return res


@router.get("/netsec/summary")
async def netsec_summary(request: Request, user=Depends(viewer)):
    """Сводка для дашборда и навигации: брандмауэр, fail2ban, IDS/IPS одним запросом."""
    nm = _nm(request)
    now = time.time()
    fw = nm.firewall.settings()
    drops = nm.db.scalar("SELECT SUM(n) FROM fw_drop_minute WHERE ts>=?", (now - 86400,)) or 0
    f2b = nm.db.scalar("SELECT COUNT(*) FROM f2b_bans WHERE ts>=?", (now - 86400,)) or 0
    nm.ids.flush()
    ids_n = nm.db.scalar("SELECT SUM(n) FROM ids_minute WHERE ts>=?", (now - 86400,)) or 0
    ids_high = nm.db.scalar("SELECT SUM(n) FROM ids_minute WHERE ts>=? AND severity=1", (now - 86400,)) or 0
    return {"firewall": {"enabled": fw.enabled, "drops24h": drops, "pending": bool(nm.firewall.pending)},
            "fail2ban": {"installed": nm.fail2ban.installed(), "bans24h": f2b},
            "ids": {"enabled": nm.ids.settings().enabled, "alerts24h": ids_n, "high24h": ids_high,
                    "mode": nm.ids.settings().mode}}


@router.get("/netsec/ip/{ip}")
async def netsec_ip(ip: str, request: Request, days: int = 7, user=Depends(viewer)):
    """Всё об адресе по всем уровням защиты: брандмауэр (отброшенные пакеты), fail2ban (баны), IDS/IPS
    (срабатывания), атаки на сайты, блокировка и доверие в панели; единая хронология и оценка угрозы 0–100."""
    import ipaddress as _ip
    try:
        addr = str(_ip.ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(400, "Укажите IP-адрес")
    nm = _nm(request)
    since = time.time() - clamp(days, 365) * 86400
    nm.ids.flush()
    nm.firewall.flush_drops()
    fw = nm.db.query("SELECT tag, dport, proto, SUM(n) n, MIN(ts) first, MAX(ts) last FROM fw_drop_minute WHERE src=? "
                     "AND ts>=? GROUP BY tag, dport, proto ORDER BY n DESC LIMIT 100", (addr, since))
    f2b = nm.db.query("SELECT jail, ts, bantime, bancount, failures FROM f2b_bans WHERE ip=? AND ts>=? ORDER BY ts DESC "
                      "LIMIT 100", (addr, since))
    ids = nm.db.query("SELECT sid, MAX(msg) msg, MIN(severity) severity, COUNT(*) n, MAX(ts) last, SUM(action='blocked') "
                      "blocked FROM ids_alerts WHERE (src_ip=? OR dst_ip=?) AND ts>=? GROUP BY sid ORDER BY n DESC LIMIT 50",
                      (addr, addr, since))
    ban = next((b for b in nm.bans.active() if _in(addr, b["net"])), None)
    f2b_now = []
    if nm.fail2ban.installed():
        try:
            f2b_now = [b for b in await asyncio.to_thread(nm.fail2ban.current_bans) if b["ip"] == addr]
        except Exception:  # noqa: BLE001
            f2b_now = []
    country = nm.stats.geoip.country(addr) or nm.db.scalar(
        "SELECT country FROM (SELECT country FROM ids_alerts WHERE src_ip=? AND country!='' UNION ALL SELECT country "
        "FROM f2b_bans WHERE ip=? AND country!='' UNION ALL SELECT country FROM fw_drop_minute WHERE src=? AND "
        "country!='') LIMIT 1", (addr, addr, addr)) or ""
    from ..netsec import timeline
    tl = await asyncio.to_thread(timeline.build, nm, addr, clamp(days, 365))
    return {"ip": addr, "country": country, "trusted": nm.bans.trusted_entry(addr),
            "ban": ban, "f2b_now": f2b_now, "firewall": fw, "fail2ban": f2b, "ids": ids, "days": days, **tl}


def _in(ip: str, net: str) -> bool:
    import ipaddress as _ip
    try:
        return _ip.ip_address(ip) in _ip.ip_network(net, strict=False)
    except ValueError:
        return False


# =============================================================================
#  Несколько серверов: приём сетевой защиты
# =============================================================================
@router.post("/sync/netsec")
async def sync_netsec(request: Request, body: Dict[str, Any] = Body(...), user=Depends(admin)):
    """Принять сетевую защиту другого сервера: {origin, firewall, fail2ban, f2b_filters, ids, local_rules}. Настройки,
    зависящие от сервера, остаются свои; брандмауэр применяется с подтверждением (POST /sync/netsec/confirm)."""
    from ..netsec import portable
    nm = _nm(request)
    origin = body.get("origin") or {}
    if str(origin.get("id")) == nm.peers.origin()["id"]:
        raise HTTPException(400, "Это этот же сервер")
    who = f"сервер «{str(origin.get('name') or '')[:80]}»"
    res = await portable.receive(nm, who, body)
    audit(request, user, "netsec_receive", str(origin.get("name") or ""), res)
    return res


@router.post("/sync/netsec/export")
async def sync_netsec_export(request: Request, user=Depends(admin)):
    """Отдать свою сетевую защиту другому серверу («Забрать сюда» в окне сравнения)."""
    from ..netsec import portable
    nm = _nm(request)
    audit(request, user, "netsec_export", "")
    return {"origin": nm.peers.origin(), **await asyncio.to_thread(portable.bundle, nm)}


@router.post("/peers/{pid}/netsec/pull")
async def peers_netsec_pull(pid: str, request: Request, user=Depends(admin)):
    """Забрать сетевую защиту с другого сервера сюда. Брандмауэр (если включён здесь) применяется с подтверждением —
    подтвердите в разделе «Брандмауэр», иначе правила вернутся сами."""
    from ..netsec import portable
    from ..services.peers import _err, call
    nm = _nm(request)
    peer = next((x for x in nm.panel().peers if x.id == pid), None)
    if not peer:
        raise HTTPException(404, "Сервер не найден")
    try:
        code, d = await asyncio.to_thread(call, peer, "POST", "/sync/netsec/export", {}, nm.panel().peers_verify_tls, 60)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(502, f"нет связи: {e}"[:300])
    if code == 404 and not isinstance(d, dict):
        raise HTTPException(400, "на сервере старая версия Nginx Manager — забрать сетевую защиту можно с версии 2.15")
    if code != 200 or not isinstance(d, dict):
        raise HTTPException(400, _err(code, d))
    res = await portable.receive(nm, f"забрано с «{peer.name}» ({user['username']})", d)
    audit(request, user, "netsec_pulled", peer.name, res)
    return res


@router.post("/sync/netsec/confirm")
async def sync_netsec_confirm(request: Request, body: Dict[str, Any] = Body(default={}), user=Depends(admin)):
    """Подтвердить правила брандмауэра, применённые по запросу другого сервера (сам запрос — доказательство связи)."""
    nm = _nm(request)
    return {"ok": nm.firewall.confirm(f"сервер «{str((body.get('origin') or {}).get('name') or '')[:80]}»")}


def push_netsec_later(nm) -> None:
    """После применения здесь — отправить серверам, у которых включена «Брандмауэр, fail2ban, IDS/IPS»."""
    if any(p.enabled and getattr(p, "netsec", False) for p in nm.panel().peers):
        asyncio.get_running_loop().create_task(asyncio.to_thread(nm.peers.push_netsec))
