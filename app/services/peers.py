"""Несколько серверов: блокировки IP и настройки защиты от атак — общие для всех серверов с Nginx Manager.

Каждый сервер раз в минуту (и сразу после изменения) отправляет другим свой полный список блокировок, кроме
полученных от других серверов, — POST /api/sync/bans с API-токеном сервера-получателя. Получатель сверяет
блокировки этого источника: добавляет новые, обновляет сроки, снимает исчезнувшие. Так блокировка или разблокировка
на любом сервере за минуту действует на всех, а потерянное сообщение исправляется следующей сверкой. Настройки
защиты (фильтр запросов, свои правила, списки угроз, база уязвимостей…) можно отправить кнопкой или автоматически
при сохранении — получатель применяет конфигурацию с проверкой nginx -t.
"""
from __future__ import annotations

import asyncio
import json
import logging
import secrets
import socket
import ssl
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

log = logging.getLogger("nm.peers")

SYNC_SOURCE = "sync"
INTERVAL = 60


def instance_id(db) -> str:
    v = db.kv_get("instance_id")
    if not v:
        v = secrets.token_hex(8)
        db.kv_set("instance_id", v)
    return v


def call(peer, method: str, path: str, body: Optional[Dict[str, Any]] = None, verify: bool = True,
         timeout: int = 20) -> Tuple[int, Any]:
    url = peer.url.rstrip("/") + "/api" + path
    data = json.dumps(body, ensure_ascii=False).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method, headers={
        "Authorization": f"Bearer {peer.token}", "Content-Type": "application/json", "Accept": "application/json",
        "User-Agent": "NginxManager-Sync/1.0"})
    ctx = None
    if url.startswith("https://") and not verify:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:  # noqa: S310 — адрес задаёт администратор
            raw = r.read(16 * 1048576)
            return r.status, json.loads(raw) if raw.strip() else None
    except urllib.error.HTTPError as e:
        try:
            payload = json.loads(e.read(65536) or b"null")
        except ValueError:
            payload = None
        return e.code, payload


def _err(code: int, payload: Any) -> str:
    detail = payload.get("detail") if isinstance(payload, dict) else ""
    return {401: "401: неверный API-токен", 403: f"403: {detail or 'недостаточно прав у токена'}",
            404: "404: на сервере старая версия Nginx Manager (нужна 2.3 или новее)"}.get(code, f"{code}: {detail}")


class PeerSync:
    def __init__(self, app) -> None:
        self.app = app
        self.db = app.db
        self.dirty = True
        self.last_push = 0.0
        self.last_sites = 0.0
        self.last_compare = time.time()
        self.task: Optional[asyncio.Task] = None

    # ---------------------------------------------------------------- состояние
    def peers(self) -> List[Any]:
        return [p for p in self.app.panel().peers if p.enabled]

    def status(self) -> Dict[str, Any]:
        return self.db.kv_get("peers_status", {}) or {}

    def _set(self, pid: str, **kw) -> None:
        st = self.status()
        st[pid] = {**(st.get(pid) or {}), **kw}
        self.db.kv_set("peers_status", st)

    def own_bans(self) -> List[Dict[str, Any]]:
        now = time.time()
        return [{"net": r["net"], "expires_at": r["expires_at"], "reason": (r["reason"] or "")[:200],
                 "country": r.get("country") or "", "rule": r.get("rule") or ""}
                for r in self.db.query("SELECT * FROM bans WHERE (expires_at IS NULL OR expires_at > ?) AND "
                                       "source NOT LIKE 'sync%'", (now,))]

    def origin(self) -> Dict[str, str]:
        return {"id": instance_id(self.db), "name": self.app.panel().peer_name or socket.gethostname()}

    # ---------------------------------------------------------------- отправка
    def own_trusted(self) -> List[Dict[str, Any]]:
        """Свои действующие доверенные адреса (полученные с других серверов дальше не передаются)."""
        from .trusted import active
        return [{"address": e.address, "comment": e.comment, "expires": e.expires}
                for e in active([e for e in self.app.panel().trusted_ips if not e.origin])]

    def push_bans_to(self, peer) -> Dict[str, Any]:
        verify = self.app.panel().peers_verify_tls
        bans = self.own_bans()
        body: Dict[str, Any] = {"origin": self.origin(), "bans": bans}
        # пустой список — получатель уберёт ранее полученные адреса (отправку выключили)
        body["trusted"] = self.own_trusted() if getattr(peer, "trusted", True) else []
        code, d = call(peer, "POST", "/sync/bans", body, verify)
        if code != 200:
            raise ValueError(_err(code, d))
        return {"sent": len(bans), "trusted_sent": len(body["trusted"]), **(d or {})}

    def push_bans(self) -> Dict[str, Any]:
        res: Dict[str, Any] = {}
        for peer in self.peers():
            if not peer.bans:
                continue
            try:
                r = self.push_bans_to(peer)
                tr = r.get("trusted") if isinstance(r.get("trusted"), dict) else {}
                self._set(peer.id, bans_ok=True, bans_at=time.time(), bans_error="", bans_sent=r["sent"],
                          bans_added=r.get("added", 0), bans_removed=r.get("removed", 0), peer_name=r.get("name", ""),
                          trusted_sent=r.get("trusted_sent", 0), trusted_skipped=str(tr.get("skipped") or ""),
                          # старая версия на получателе не возвращает trusted — адреса там не применяются
                          trusted_old="trusted" not in r)
                res[peer.id] = {"ok": True, **r}
            except Exception as e:  # noqa: BLE001
                msg = str(e)[:300] if isinstance(e, ValueError) else f"нет связи: {e}"[:300]
                prev = (self.status().get(peer.id) or {}).get("bans_error")
                self._set(peer.id, bans_ok=False, bans_error=msg, bans_tried=time.time())
                if not prev:
                    self.db.event("warning", "bans", f"Сервер «{peer.name}»: блокировки не отправлены — {msg}")
                res[peer.id] = {"ok": False, "error": msg}
        self.last_push = time.time()
        return res

    def push_protection(self, only: Optional[str] = None) -> Dict[str, Any]:
        """Отправить настройки защиты (с применением конфигурации на сервере-получателе)."""
        data = self.app.protection.settings().model_dump()
        # домены сайтов: получатель сопоставит по ним правила, привязанные к сайтам (номера сайтов там другие)
        sites = {str(sid): list(site.domains) for sid, site in self.app.nginx.load_state().sites}
        verify = self.app.panel().peers_verify_tls
        res: Dict[str, Any] = {}
        for peer in self.peers():
            if only and peer.id != only:
                continue
            try:
                code, d = call(peer, "POST", "/sync/protection", {"origin": self.origin(), "settings": data,
                                                                  "sites": sites}, verify, timeout=90)
                if code != 200:
                    raise ValueError(_err(code, d))
                ok = bool((d or {}).get("ok"))
                self._set(peer.id, prot_ok=ok, prot_at=time.time(),
                          prot_error="" if ok else str((d or {}).get("error") or "")[:300],
                          prot_mapped=int((d or {}).get("mapped") or 0), prot_dropped=int((d or {}).get("dropped") or 0))
                res[peer.id] = {"ok": ok, **(d or {})}
            except Exception as e:  # noqa: BLE001
                msg = str(e)[:300]
                self._set(peer.id, prot_ok=False, prot_error=msg, prot_tried=time.time())
                res[peer.id] = {"ok": False, "error": msg}
        return res

    def netsec_bundle(self) -> Dict[str, Any]:
        """Переносимые настройки брандмауэра, fail2ban и IDS/IPS (зависящие от сервера получатель оставит свои)."""
        from ..netsec import portable
        return portable.bundle(self.app)

    def push_netsec(self, only: Optional[str] = None) -> Dict[str, Any]:
        """Отправить сетевую защиту. Брандмауэр получатель применяет с подтверждением; подтверждаем вторым запросом —
        он сам доказывает, что после новых правил панель получателя доступна. Нет ответа — правила там откатятся."""
        data = self.netsec_bundle()
        verify = self.app.panel().peers_verify_tls
        res: Dict[str, Any] = {}
        for peer in self.peers():
            if only and peer.id != only or not only and not getattr(peer, "netsec", False):
                continue
            try:
                code, d = call(peer, "POST", "/sync/netsec", {"origin": self.origin(), **data}, verify, timeout=180)
                if code != 200:
                    raise ValueError(_err(code, d))
                d = d or {}
                fw = d.get("firewall") or {}
                if fw.get("pending"):
                    time.sleep(2)
                    c2, d2 = call(peer, "POST", "/sync/netsec/confirm", {"origin": self.origin()}, verify, timeout=30)
                    if c2 != 200:
                        raise ValueError("правила брандмауэра применены, но сервер не ответил на подтверждение — они "
                                         f"откатятся сами: {_err(c2, d2)}")
                    fw["confirmed"] = True
                errs = [f"{k}: {v['error']}" for k, v in d.items() if isinstance(v, dict) and v.get("error")]
                self._set(peer.id, netsec_ok=not errs, netsec_at=time.time(), netsec_error="; ".join(errs)[:300],
                          netsec_result={k: {x: y for x, y in v.items() if x != "error"} for k, v in d.items()
                                         if isinstance(v, dict)})
                res[peer.id] = {"ok": not errs, **d}
            except Exception as e:  # noqa: BLE001
                msg = str(e)[:300]
                self._set(peer.id, netsec_ok=False, netsec_error=msg, netsec_tried=time.time())
                res[peer.id] = {"ok": False, "error": msg}
        return res

    def transfer(self, peer, site_ids: List[int], with_certs: bool, overwrite: bool, apply: bool) -> Dict[str, Any]:
        """Отправить сайты (и их сертификаты) на сервер peer. Сертификаты запоминаются: после продления здесь они
        будут отправлены туда же автоматически."""
        from . import transfer as TF
        payload = TF.build(self.db, site_ids, with_certs)
        body = {"origin": self.origin(), **payload, "overwrite": overwrite, "apply": apply}
        try:
            code, d = call(peer, "POST", "/sync/sites", body, self.app.panel().peers_verify_tls, timeout=180)
        except Exception as e:  # noqa: BLE001
            raise ValueError(f"нет связи: {e}"[:300])
        if code == 404:
            raise ValueError("на сервере старая версия Nginx Manager (перенос сайтов — с версии 2.6)")
        if code != 200:
            raise ValueError(_err(code, d))
        if payload["certs"]:
            TF.remember(self.db, peer.id, payload["certs"])
        self.db.event("info", "peers", f"Сайты отправлены на сервер «{peer.name}»: {len(payload['sites'])}, "
                      f"сертификатов {len(payload['certs'])}")
        return {"ok": True, "sent": len(payload["sites"]), "certs_sent": len(payload["certs"]), **(d or {})}

    # ---------------------------------------------------------------- синхронизация сайтов
    def push_sites_to(self, peer, last: Dict[str, Any]) -> Dict[str, Any]:
        """Отправить сайты последней применённой версии (mirror): получатель создаёт, обновляет и удаляет их и
        применяет конфигурацию. Сертификаты — только новые и продлённые."""
        from ..nginx.generator import State
        from . import transfer as TF
        state = State.from_json(json.loads(last["state"]))
        known = (self.db.kv_get(TF.OUT_KV, {}) or {}).get(peer.id, {})
        payload = TF.build_mirror(self.db, state, (peer.sites_tag or "").strip(), known)
        body = {"origin": self.origin(), **payload, "mirror": True, "apply": True, "version": last["id"]}
        code, d = call(peer, "POST", "/sync/sites", body, self.app.panel().peers_verify_tls, timeout=180)
        if code == 404:
            raise ValueError("на сервере старая версия Nginx Manager (синхронизация сайтов — с версии 2.7)")
        if code != 200:
            raise ValueError(_err(code, d))
        TF.remember(self.db, peer.id, [c for c in payload["certs"] if not c.get("known")])
        missing = ((d or {}).get("certs") or {}).get("missing") or []
        if missing:  # на получателе сертификат удалили — в следующий раз отправим целиком
            st = self.db.kv_get(TF.OUT_KV, {}) or {}
            for m in missing:
                (st.get(peer.id) or {}).pop(str(m), None)
            self.db.kv_set(TF.OUT_KV, st)
        return {"sent": len(payload["sites"]), "certs_sent": sum(1 for c in payload["certs"] if not c.get("known")),
                "missing": missing, **(d or {})}

    def sites_tick(self) -> Dict[str, Any]:
        """Новая применённая версия → сайты на серверы с включённой синхронизацией (неудача — повтор через минуту)."""
        peers = [p for p in self.peers() if getattr(p, "sites", False)]
        if not peers:
            return {}
        last = self.app.nginx.last_applied()
        if not last:
            return {}
        res: Dict[str, Any] = {}
        now = time.time()
        for peer in peers:
            ps = self.status().get(peer.id) or {}
            if ps.get("sites_version") == last["id"] and ps.get("sites_tag") == peer.sites_tag:
                continue
            if not ps.get("sites_ok", True) and ps.get("sites_tried_version") == last["id"] and \
                    now - (ps.get("sites_tried") or 0) < 60:
                continue
            try:
                r = self.push_sites_to(peer, last)
                s = r.get("sites") or {}
                # доставлено; если получатель не применил (у него свои неприменённые правки) — пометка, без повтора:
                # сайты уже в его базе и применятся вместе с его изменениями
                self._set(peer.id, sites_ok=True, sites_version=None if r.get("missing") else last["id"],
                          sites_tag=peer.sites_tag, sites_at=now, sites_error="",
                          sites_note=str(r.get("apply_error") or "")[:300], sites_sent=r["sent"],
                          sites_result={k: s.get(k, 0) for k in ("created", "updated", "deleted", "unchanged",
                                                                 "skipped")},
                          sites_applied=r.get("applied"), sites_tried_version=last["id"], sites_tried=now)
                res[peer.id] = {"ok": True, **r}
            except Exception as e:  # noqa: BLE001
                msg = str(e)[:300] if isinstance(e, ValueError) else f"нет связи: {e}"[:300]
                if ps.get("sites_ok", True) or ps.get("sites_error") != msg:
                    self.db.event("warning", "peers", f"Сервер «{peer.name}»: сайты не синхронизированы — {msg}")
                self._set(peer.id, sites_ok=False, sites_error=msg, sites_tried=now, sites_tried_version=last["id"])
                res[peer.id] = {"ok": False, "error": msg}
        return res

    def compare_tick(self, force: bool = False) -> Dict[str, Any]:
        """«Сравнивать конфигурацию с другими серверами раз в N ч»: событие (и уведомление), когда расхождения
        появились или изменились, и когда конфигурации снова совпали."""
        import hashlib
        import json as _json
        from .compare import compare
        hours = self.app.panel().peers_compare_hours
        if hours <= 0 and not force:
            return {}
        st = self.db.kv_get("peers_compare", {}) or {}
        now = time.time()
        out: Dict[str, Any] = {}
        for peer in self.peers():
            if not peer.token:
                continue
            prev = st.get(peer.id) or {}
            if not force and now - float(prev.get("auto_at") or 0) < hours * 3600:
                continue
            r = compare(self.app, peer)
            cur: Dict[str, Any] = {**prev, "auto_at": now}
            if not r.get("ok"):
                if prev.get("error") != r.get("error"):
                    self.db.event("warning", "peers", f"Сервер «{peer.name}»: сравнить конфигурацию не удалось — "
                                                      f"{r.get('error')}")
                cur["error"] = r.get("error")
                st[peer.id] = cur
                out[peer.id] = r
                continue
            parts = []
            for kind in ("sites", "streams"):
                o = r[kind]
                parts += [f"{kind}:here:{x['key']}" for x in o["only_here"]]
                parts += [f"{kind}:there:{x['key']}" for x in o["only_there"]]
                parts += [f"{kind}:diff:{x['key']}:{','.join(x['fields'])}" for x in o["changed"]]
            parts += [f"global:{x}" for x in r["global"]] + [f"protection:{x}" for x in r["protection"]]
            parts += [f"trusted:{x}" for x in r["trusted"]["only_here"] + r["trusted"]["only_there"]]
            ns = r.get("netsec") or {}
            for part, kinds in (("firewall", ("rules",)), ("fail2ban", ("jails", "filters"))):
                for kind in kinds:
                    for side, xs in ((ns.get(part) or {}).get(kind) or {}).items():
                        parts += [f"netsec:{part}:{kind}:{side}:{x}" for x in xs]
            for part in ("firewall", "fail2ban", "ids"):
                parts += [f"netsec:{part}:field:{x}" for x in (ns.get(part) or {}).get("fields") or []]
            if (ns.get("firewall") or {}).get("order"):
                parts.append("netsec:firewall:order")
            if (ns.get("ids") or {}).get("local_rules"):
                parts.append("netsec:ids:local_rules")
            sig = hashlib.sha256(_json.dumps(sorted(parts), ensure_ascii=False).encode()).hexdigest()[:16]
            cur.update(at=now, total=r["total"], sig=sig, error="")
            if r["total"] and sig != prev.get("sig"):
                s_, t_ = r["sites"], r["streams"]
                bits = [f"сайты только здесь: {', '.join(x['name'] for x in s_['only_here'][:5])}" if s_["only_here"]
                        else "", f"только там: {', '.join(x['name'] for x in s_['only_there'][:5])}"
                        if s_["only_there"] else "",
                        f"различаются: {', '.join(x['name'] for x in s_['changed'][:5])}" if s_["changed"] else "",
                        f"потоков с различиями: {len(t_['only_here']) + len(t_['only_there']) + len(t_['changed'])}"
                        if t_["only_here"] or t_["only_there"] or t_["changed"] else "",
                        f"общие настройки nginx: {', '.join(r['global'][:4])}" if r["global"] else "",
                        f"защита: {', '.join(r['protection'][:4])}" if r["protection"] else "",
                        f"сетевая защита: различий {ns['total']}" if ns.get("total") else ""]
                self.db.event("warning", "peers", f"Конфигурация расходится с сервером «{peer.name}»: различий "
                              f"{r['total']} — " + "; ".join(b for b in bits if b)
                              + ". «Блокировки IP → Другие серверы → Сравнить»", {"peer": peer.id})
            elif not r["total"] and prev.get("total"):
                self.db.event("info", "peers", f"Конфигурация совпадает с сервером «{peer.name}»", {"peer": peer.id})
            st[peer.id] = cur
            out[peer.id] = {"ok": True, "total": r["total"]}
        self.db.kv_set("peers_compare", st)
        return out

    def parts_tick(self) -> Dict[str, Any]:
        """Новая применённая версия → потоки и общие настройки nginx на серверы с их синхронизацией."""
        from . import cluster_parts as CP
        peers = [p for p in self.peers() if getattr(p, "streams", False) or getattr(p, "global_settings", False)]
        if not peers:
            return {}
        last = self.app.nginx.last_applied()
        if not last:
            return {}
        res: Dict[str, Any] = {}
        now = time.time()
        state = self.app.last_applied_state()
        keys = [CP.stream_key(s) for _, s in state.streams] if state else []
        for peer in peers:
            ps = self.status().get(peer.id) or {}
            want = f"{int(peer.streams)}{int(peer.global_settings)}"
            if ps.get("parts_version") == last["id"] and ps.get("parts_what") == want:
                continue
            if not ps.get("parts_ok", True) and ps.get("parts_tried_version") == last["id"] and \
                    now - (ps.get("parts_tried") or 0) < 60:
                continue
            payload: Dict[str, Any] = {"origin": self.origin(), "apply": True, "overwrite": True}
            if peer.streams:
                payload["streams"] = CP.export_streams(self.app, keys)
                payload["mirror"] = True
            if peer.global_settings:
                payload["global"] = CP.export_global(self.app)
            try:
                code, d = call(peer, "POST", "/sync/parts", payload, self.app.panel().peers_verify_tls, timeout=120)
                if code == 404 and not isinstance(d, dict):
                    raise ValueError("на сервере старая версия Nginx Manager — синхронизация потоков и общих "
                                     "настроек есть с 2.11")
                if code != 200 or not isinstance(d, dict):
                    raise ValueError(_err(code, d))
                st = d.get("streams") or {}
                self._set(peer.id, parts_ok=True, parts_version=last["id"], parts_what=want, parts_at=now,
                          parts_error="", parts_note=str(d.get("apply_error") or "")[:300],
                          parts_result={k: st.get(k, 0) for k in ("created", "updated", "deleted", "unchanged")},
                          parts_global=len(d.get("global") or []), parts_applied=d.get("applied"),
                          parts_tried_version=last["id"], parts_tried=now)
                res[peer.id] = {"ok": True, **d}
            except Exception as e:  # noqa: BLE001
                msg = str(e)[:300] if isinstance(e, ValueError) else f"нет связи: {e}"[:300]
                if ps.get("parts_ok", True) or ps.get("parts_error") != msg:
                    self.db.event("warning", "peers", f"Сервер «{peer.name}»: потоки и общие настройки не "
                                                      f"синхронизированы — {msg}")
                self._set(peer.id, parts_ok=False, parts_error=msg, parts_tried=now, parts_tried_version=last["id"])
                res[peer.id] = {"ok": False, "error": msg}
        return res

    def push_cert(self, cid: int) -> Dict[str, Any]:
        """Продлённый сертификат — на серверы, куда он раньше переносился вместе с сайтами."""
        from . import transfer as TF
        pids = TF.peers_for_cert(self.db, cid)
        if not pids:
            return {}
        c = TF.read_cert(self.db, cid)
        if not c:
            return {}
        res: Dict[str, Any] = {}
        for peer in self.peers():
            if peer.id not in pids:
                continue
            try:
                code, d = call(peer, "POST", "/sync/sites", {"origin": self.origin(), "sites": [], "certs": [c]},
                               self.app.panel().peers_verify_tls, timeout=120)
                if code != 200:
                    raise ValueError(_err(code, d))
                TF.remember(self.db, peer.id, [c])
                res[peer.id] = {"ok": True}
            except Exception as e:  # noqa: BLE001
                msg = str(e)[:300]
                self.db.event("warning", "peers", f"Сертификат «{c['name']}» не отправлен на сервер «{peer.name}»: "
                              f"{msg}")
                res[peer.id] = {"ok": False, "error": msg}
        return res

    def find_by_instance(self, oid: str):
        """Запись «Другие серверы» по номеру экземпляра панели (id из /sync/hello); номера запоминаются."""
        cache = self.db.kv_get("peers_instance", {}) or {}
        peers = {p.id: p for p in self.peers()}
        for pid, inst in cache.items():
            if inst == oid and pid in peers:
                return peers[pid]
        found = None
        for peer in peers.values():
            if peer.id in cache:
                continue
            try:
                code, d = call(peer, "GET", "/sync/hello", None, self.app.panel().peers_verify_tls, timeout=5)
            except Exception:  # noqa: BLE001
                continue
            if code == 200 and isinstance(d, dict) and d.get("id"):
                cache[peer.id] = d["id"]
                if d["id"] == oid:
                    found = peer
        self.db.kv_set("peers_instance", cache)
        return found

    def test(self, peer) -> Dict[str, Any]:
        try:
            code, d = call(peer, "GET", "/sync/hello", None, self.app.panel().peers_verify_tls, timeout=10)
        except Exception as e:  # noqa: BLE001
            return {"ok": False, "error": f"нет связи: {e}"[:300]}
        if code != 200:
            return {"ok": False, "error": _err(code, d)}
        if (d or {}).get("id") == instance_id(self.db):
            return {"ok": False, "error": "это этот же сервер"}
        if (d or {}).get("id"):
            cache = self.db.kv_get("peers_instance", {}) or {}
            cache[peer.id] = d["id"]
            self.db.kv_set("peers_instance", cache)
        return {"ok": True, **(d or {})}

    # ---------------------------------------------------------------- приём
    def receive_bans(self, origin: Dict[str, Any], bans: List[Dict[str, Any]], user: str) -> Dict[str, Any]:
        from .bans import in_any, normalize_net
        oid = str(origin.get("id") or "")[:32]
        oname = str(origin.get("name") or oid)[:80]
        if not oid or oid == instance_id(self.db):
            raise ValueError("неверный источник")
        src = f"{SYNC_SOURCE}:{oid}"
        now = time.time()
        trusted = self.app.bans.trusted_nets()
        want: Dict[str, Dict[str, Any]] = {}
        for b in bans[:50000]:
            try:
                net = normalize_net(str(b.get("net", "")))
            except ValueError:
                continue
            exp = b.get("expires_at")
            if exp is not None and float(exp) <= now:
                continue
            if in_any(net.split("/")[0], trusted):
                continue  # доверенные адреса этого сервера не блокируем
            want[net] = {"expires_at": None if exp is None else float(exp), "reason": str(b.get("reason") or "")[:200],
                         "country": str(b.get("country") or "")[:2], "rule": str(b.get("rule") or "")[:40]}
        have = {r["net"]: r for r in self.db.query("SELECT * FROM bans WHERE source=?", (src,))}
        own = {r["net"] for r in self.db.query("SELECT net FROM bans WHERE source NOT LIKE 'sync%'")}
        added = removed = updated = 0
        for net, b in want.items():
            if net in own:
                continue  # своя блокировка важнее (свой срок и причина)
            reason = f"с сервера «{oname}»: {b['reason']}" if b["reason"] else f"с сервера «{oname}»"
            if net not in have:
                self.db.execute("INSERT OR IGNORE INTO bans(net, reason, source, rule, username, created_at, "
                                "expires_at, country) VALUES(?,?,?,?,?,?,?,?)",
                                (net, reason[:300], src, b["rule"] or "sync", user, now, b["expires_at"], b["country"]))
                added += 1
            elif have[net]["expires_at"] != b["expires_at"]:
                self.db.execute("UPDATE bans SET expires_at=? WHERE net=? AND source=?", (b["expires_at"], net, src))
                updated += 1
        for net in set(have) - set(want):
            self.db.execute("DELETE FROM bans WHERE net=? AND source=?", (net, src))
            removed += 1
        if added or removed or updated:
            self.app.bans.dirty = True
            self.app.touch()
        st = self.db.kv_get("peers_incoming", {}) or {}
        st[oid] = {"name": oname, "at": now, "count": len(want), "added": added, "removed": removed}
        self.db.kv_set("peers_incoming", st)
        return {"added": added, "removed": removed, "updated": updated, "name": self.origin()["name"]}

    async def receive_trusted(self, origin: Dict[str, Any], entries: List[Dict[str, Any]], user: str) -> Dict[str, Any]:
        """Принять доверенные адреса другого сервера: заменить полученные от него ранее; при изменении — снять
        блокировки этих адресов и переприменить последнюю применённую конфигурацию (неприменённые правки не трогаем)."""
        from . import trusted as TR
        oid = str(origin.get("id") or "")[:32]
        oname = str(origin.get("name") or oid)[:80]
        if not oid or oid == instance_id(self.db):
            raise ValueError("неверный источник")
        res = await asyncio.to_thread(TR.store, self.db, oid, oname, entries)
        if res["changed"]:
            res["unbanned"] = await asyncio.to_thread(self.app.bans.drop_trusted)
            self.db.event("info", "peers", f"Сервер «{oname}»: доверенные адреса обновлены — {res['count']} "
                          f"(+{res['added']}, −{res['removed']})", {"user": user})
            self.app.touch()
            applied = await self.app.apply_snapshot(f"Доверенные адреса с сервера «{oname}»", "sync")
            res["applied"] = bool(applied)
        return res

    # ---------------------------------------------------------------- фон
    def mark(self) -> None:
        self.dirty = True

    async def run(self) -> None:
        await asyncio.sleep(15)
        while True:
            try:
                if self.peers() and (self.dirty and time.time() - self.last_push > 3 or
                                     time.time() - self.last_push > INTERVAL):
                    self.dirty = False
                    await asyncio.to_thread(self.push_bans)
                if time.time() - self.last_sites > 5:
                    self.last_sites = time.time()
                    await asyncio.to_thread(self.sites_tick)
                    await asyncio.to_thread(self.parts_tick)
                if time.time() - self.last_compare > 300:
                    self.last_compare = time.time()
                    await asyncio.to_thread(self.compare_tick)
            except asyncio.CancelledError:
                raise
            except Exception:  # noqa: BLE001
                log.exception("синхронизация блокировок")
            await asyncio.sleep(2)

    def start(self) -> None:
        self.task = asyncio.get_running_loop().create_task(self.run(), name="peers")
