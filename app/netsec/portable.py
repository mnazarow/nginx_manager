"""Сетевая защита между серверами: что переносится, приём, сводка для сравнения и расхождения.

Переносятся правила и защита брандмауэра, jail'ы и фильтры fail2ban, выбор правил IDS/IPS, источники, подавления и
свои правила. Настройки, зависящие от сервера (движок брандмауэра, порты SSH, интерфейс и режим IDS/IPS, свои сети…),
у каждого сервера свои: получатель их не меняет, а сравнение их не учитывает.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any, Dict, List, Tuple

from .models import Fail2banSettings, FirewallSettings, IdsSettings

FW_LOCAL = ("enabled", "engine", "ssh_ports", "anti_lockout", "confirm_seconds", "ipv6", "log_dropped", "log_rate",
            "docker_ports", "log_days")
F2B_LOCAL = ("managed", "banaction")
IDS_LOCAL = ("enabled", "mode", "interface", "home_net", "ips_scope", "ips_ports", "queues", "fail_open", "runmode",
             "detect_profile", "eve_max_mb", "eve_rotate", "pcap_buffer_mb")
# списки, которые сравниваются поштучно, а не одним полем
FW_ITEMS, F2B_ITEMS = ("rules",), ("jails",)


def _h(v: Any) -> str:
    return hashlib.sha256(json.dumps(v, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:16]


def merge(model, incoming: Any, current, keep) -> Any:
    if not isinstance(incoming, dict):
        raise ValueError("нет настроек")
    return model.model_validate({**incoming, **{k: getattr(current, k) for k in keep}})


def bundle(app) -> Dict[str, Any]:
    """Переносимые настройки этого сервера (то, что отправляется и что можно забрать)."""
    from . import ids as I
    local = I.local_rules_path()
    return {"firewall": app.firewall.settings().model_dump(), "fail2ban": app.fail2ban.settings().model_dump(),
            "f2b_filters": app.fail2ban.custom_filters(),
            "ids": app.ids.settings().model_dump(), "local_rules": local.read_text() if local.exists() else ""}


async def receive(app, who: str, body: Dict[str, Any]) -> Dict[str, Any]:
    """Применить полученную сетевую защиту. Брандмауэр (если включён здесь) — с подтверждением: правила вернутся
    сами, если его не подтвердить; fail2ban — если им управляет панель; IDS/IPS — сохранить и пересобрать правила."""
    res: Dict[str, Any] = {}
    try:
        cur = app.firewall.settings()
        cfg = merge(FirewallSettings, body.get("firewall"), cur, FW_LOCAL)
        if cfg.enabled and not app.firewall.pending:
            r = await app.firewall.apply(cfg, who, confirm=True)
            res["firewall"] = {"applied": True, "pending": bool(r.get("confirm_by")), "rules": len(cfg.rules)}
        else:
            app.firewall.save(cfg)
            res["firewall"] = {"applied": False, "rules": len(cfg.rules),
                               **({"error": "ждёт подтверждения прежнее применение"} if app.firewall.pending else {})}
    except Exception as e:  # noqa: BLE001
        res["firewall"] = {"error": str(e)[:300]}
    try:
        if isinstance(body.get("f2b_filters"), dict):  # свои фильтры — до jail'ов, которые на них ссылаются
            await asyncio.to_thread(app.fail2ban.restore_filters, body["f2b_filters"])
        cur = app.fail2ban.settings()
        cfg = merge(Fail2banSettings, body.get("fail2ban"), cur, F2B_LOCAL)
        if cfg.managed and app.fail2ban.installed():
            await app.fail2ban.apply(cfg, who)
            res["fail2ban"] = {"applied": True, "jails": len(cfg.jails)}
        else:
            app.fail2ban.save(cfg)
            res["fail2ban"] = {"applied": False, "jails": len(cfg.jails)}
    except Exception as e:  # noqa: BLE001
        res["fail2ban"] = {"error": str(e)[:300]}
    try:
        cur = app.ids.settings()
        cfg = merge(IdsSettings, body.get("ids"), cur, IDS_LOCAL)
        sources_changed = [s.model_dump() for s in cfg.sources] != [s.model_dump() for s in cur.sources]
        app.ids.save(cfg)
        text = body.get("local_rules")
        if isinstance(text, str):
            await asyncio.to_thread(app.ids.save_local_rules, text)
        await asyncio.to_thread(app.ids.write_threshold, cfg)
        if cfg.enabled and app.ids.installed():
            if sources_changed:
                asyncio.get_running_loop().create_task(app.ids.update(user=who))
            else:
                app.ids.rebuild_later(who)
        res["ids"] = {"saved": True, "rules_rebuild": bool(cfg.enabled), "sources_updated": sources_changed}
    except Exception as e:  # noqa: BLE001
        res["ids"] = {"error": str(e)[:300]}
    app.db.event("info", "firewall", f"Сетевая защита получена: {who}", {k: v for k, v in res.items() if isinstance(v, dict)})
    return res


# ---------------------------------------------------------------- сравнение
def _keyed(items: List[Dict[str, Any]], key: str) -> Dict[str, Tuple[str, str]]:
    """Список → {ключ: (подпись, хеш)}. Правила брандмауэра — по названию (повторы нумеруются), без идентификатора:
    у серверов, настроенных отдельно, идентификаторы разные."""
    out: Dict[str, Tuple[str, str]] = {}
    for it in items:
        body = {k: v for k, v in it.items() if k != "id"}
        name = str(it.get(key) or it.get("id") or "")
        k, n = name, 2
        while k in out:
            k, n = f"{name} ({n})", n + 1
        out[k] = (name, _h(body))
    return out


def summary(app) -> Dict[str, Any]:
    """Хеши переносимых настроек (без содержимого): поля и поштучно правила брандмауэра, jail'ы и фильтры."""
    from . import ids as I
    fw = app.firewall.settings().model_dump(mode="json")
    f2b = app.fail2ban.settings().model_dump(mode="json")
    ids = app.ids.settings().model_dump(mode="json")
    local = I.local_rules_path()
    return {
        "firewall": {"fields": {k: _h(v) for k, v in fw.items() if k not in FW_LOCAL and k not in FW_ITEMS},
                     "rules": {k: list(v) for k, v in _keyed(fw.get("rules") or [], "name").items()},
                     "order": [r.get("name") or r.get("id") for r in fw.get("rules") or []]},
        "fail2ban": {"fields": {k: _h(v) for k, v in f2b.items() if k not in F2B_LOCAL and k not in F2B_ITEMS},
                     "jails": {k: list(v) for k, v in _keyed(f2b.get("jails") or [], "name").items()},
                     "filters": {k: [k, _h(v)] for k, v in app.fail2ban.custom_filters().items()}},
        "ids": {"fields": {k: _h(v) for k, v in ids.items() if k not in IDS_LOCAL},
                "local_rules": _h(local.read_text() if local.exists() else "")},
    }


def _label(model, key: str) -> str:
    f = model.model_fields.get(key)
    extra = (f.json_schema_extra if f else None) or {}
    return (extra.get("label") or key) if isinstance(extra, dict) else key


def diff(mine: Dict[str, Any], theirs: Any) -> Dict[str, Any]:
    """Расхождения сетевой защиты: поля и поштучно (только здесь, только там, различаются). Нет сводки у сервера
    (версия до 2.15) — {"unsupported": True}."""
    if not isinstance(theirs, dict):
        return {"unsupported": True, "total": 0}

    def fields(part: str, model) -> List[str]:
        a, b = (mine.get(part) or {}).get("fields") or {}, (theirs.get(part) or {}).get("fields") or {}
        return [_label(model, k) for k in sorted(set(a) & set(b)) if a[k] != b[k]]

    def items(part: str, kind: str) -> Dict[str, List[str]]:
        a, b = (mine.get(part) or {}).get(kind) or {}, (theirs.get(part) or {}).get(kind) or {}
        return {"only_here": sorted(set(a) - set(b)), "only_there": sorted(set(b) - set(a)),
                "changed": sorted(k for k in set(a) & set(b) if a[k][1] != b[k][1])}

    out: Dict[str, Any] = {
        "firewall": {"fields": fields("firewall", FirewallSettings), "rules": items("firewall", "rules")},
        "fail2ban": {"fields": fields("fail2ban", Fail2banSettings), "jails": items("fail2ban", "jails"),
                     "filters": items("fail2ban", "filters")},
        "ids": {"fields": fields("ids", IdsSettings),
                "local_rules": (mine.get("ids") or {}).get("local_rules") != (theirs.get("ids") or {}).get("local_rules")},
    }
    ra, rb = ((mine.get("firewall") or {}).get("order") or []), ((theirs.get("firewall") or {}).get("order") or [])
    common = [x for x in ra if x in rb]
    out["firewall"]["order"] = common != [x for x in rb if x in ra]
    n = len(out["firewall"]["fields"]) + sum(len(v) for v in out["firewall"]["rules"].values()) \
        + int(out["firewall"]["order"]) + len(out["fail2ban"]["fields"]) \
        + sum(len(v) for v in out["fail2ban"]["jails"].values()) + sum(len(v) for v in out["fail2ban"]["filters"].values()) \
        + len(out["ids"]["fields"]) + int(out["ids"]["local_rules"])
    out["total"] = n
    return out
