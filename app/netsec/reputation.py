"""Репутация для IDS/IPS: отпечатки TLS-клиентов (JA3) известных вредоносов и хеши файлов вредоносов.

Списки скачиваются по расписанию (вместе с правилами) и хранятся в каталоге данных IDS. Совпадения:
  * JA3 входящего клиента — событие «IDS/IPS: TLS-клиент с отпечатком вредоноса»; отпечаток самого сервера в
    исходящем TLS — серьёзнее (возможно, на сервере вредонос);
  * SHA-256 файла, который Suricata увидела в трафике (HTTP без шифрования, SMTP, FTP, SMB) — событие «файл вредоноса».
Списки JA3 abuse.ch предупреждают о ложных срабатываниях — поэтому только события, без автоматической блокировки.
"""
from __future__ import annotations

import csv
import io
import json
import re
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HEX32 = re.compile(r"\b[0-9a-f]{32}\b")
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")


def store_path() -> Path:
    from .ids import data_dir
    return data_dir() / "reputation.json"


def parse_ja3(text: str) -> Dict[str, str]:
    """CSV abuse.ch SSLBL (ja3_md5, Firstseen, Lastseen, Listingreason) или просто список хешей → {хеш: причина}."""
    out: Dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = HEX32.search(line.lower())
        if not m:
            continue
        parts = [p.strip().strip('"') for p in line.split(",")]
        reason = parts[3] if len(parts) >= 4 and parts[3] else (parts[-1] if len(parts) > 1 else "")
        out[m.group(0)] = reason[:80] or "в списке"
    return out


def parse_hashes(text: str) -> Dict[str, str]:
    """CSV с заголовком (MalwareBazaar: sha256_hash, signature; ThreatFox: ioc_value, malware_printable) или список
    SHA-256 → {хеш: семейство}."""
    out: Dict[str, str] = {}
    lines = [ln for ln in text.splitlines() if ln.strip()]
    head = next((ln for ln in lines if ln.lstrip("# ").startswith('"') and "sha256" in ln.lower()
                 or "ioc_value" in ln.lower() or "sha256_hash" in ln.lower()), None)
    cols: List[str] = []
    if head:
        cols = [c.strip().strip('"').lower() for c in next(csv.reader([head.lstrip("# ")]))]
    name_col = next((cols.index(c) for c in ("signature", "malware_printable", "malware") if c in cols), None)
    hash_col = next((cols.index(c) for c in ("sha256_hash", "ioc_value", "sha256") if c in cols), None)
    for ln in lines:
        if ln.lstrip().startswith("#"):
            continue
        if cols and hash_col is not None:
            try:
                row = next(csv.reader(io.StringIO(ln), skipinitialspace=True))
            except (csv.Error, StopIteration):
                continue
            if len(row) <= hash_col:
                continue
            h = row[hash_col].strip().lower()
            if HEX64.fullmatch(h):
                out[h] = (row[name_col].strip() if name_col is not None and len(row) > name_col else "")[:80] or "вредонос"
            continue
        m = HEX64.search(ln.lower())
        if m:
            out[m.group(0)] = "вредонос"
    return out


class Reputation:
    """Загруженные списки: {"ja3": {хеш: причина}, "files": {sha256: семейство}, "state": {...}}."""

    def __init__(self) -> None:
        self.data: Dict[str, Any] = {}
        self.loaded = 0.0

    def load(self) -> Dict[str, Any]:
        p = store_path()
        try:
            mt = p.stat().st_mtime
        except OSError:
            self.data = {}
            return self.data
        if mt != self.loaded:
            try:
                self.data = json.loads(p.read_text())
            except (OSError, ValueError):
                self.data = {}
            self.loaded = mt
        return self.data

    def ja3(self, h: str) -> Optional[str]:
        return (self.load().get("ja3") or {}).get((h or "").lower())

    def file(self, sha256: str) -> Optional[str]:
        return (self.load().get("files") or {}).get((sha256 or "").lower())

    def counts(self) -> Dict[str, Any]:
        d = self.load()
        return {"ja3": len(d.get("ja3") or {}), "files": len(d.get("files") or {}), "state": d.get("state") or {}}

    def update(self, cfg, fetch) -> Dict[str, Any]:
        """Скачать списки из настроек IDS (ja3_lists, hash_lists; ключ abuse.ch подставляется в %(key)s)."""
        from ..utils import atomic_write
        old = self.load()
        state: Dict[str, Any] = {}
        ja3: Dict[str, str] = {}
        files: Dict[str, str] = {}
        for kind, urls, parser, dest in (("ja3", cfg.ja3_lists, parse_ja3, ja3),
                                         ("files", cfg.hash_lists, parse_hashes, files)):
            for url in urls:
                key = url
                if "%(key)s" in url:
                    if not cfg.abusech_key:
                        state[key] = {"ok": False, "error": "нужен ключ abuse.ch (Auth-Key)", "ts": time.time()}
                        continue
                    url = url.replace("%(key)s", cfg.abusech_key)
                try:
                    blob, _ = fetch(url, "", 120)
                    got = parser((blob or b"").decode("utf-8", "replace"))
                    if not got:
                        raise ValueError("в ответе нет ни одной записи")
                    dest.update(got)
                    state[key] = {"ok": True, "n": len(got), "ts": time.time()}
                except Exception as e:  # noqa: BLE001
                    state[key] = {"ok": False, "error": str(e)[:200], "ts": time.time()}
                    # недоступный список не обнуляет уже загруженное
                    prev = (old.get(kind) or {})
                    dest.update(prev)
        data = {"ja3": ja3, "files": files, "state": state, "ts": time.time()}
        atomic_write(store_path(), json.dumps(data, ensure_ascii=False), 0o600)
        self.data, self.loaded = data, store_path().stat().st_mtime
        return {"ja3": len(ja3), "files": len(files), "state": state}


def notify_once(db, key: str, ttl: float = 86400) -> bool:
    """Одно событие на ключ (отпечаток и адрес, хеш файла) в сутки."""
    seen: Dict[str, float] = db.kv_get("ids_rep_notified", {}) or {}
    now = time.time()
    if now - seen.get(key, 0) < ttl:
        return False
    seen = {k: v for k, v in seen.items() if now - v < ttl}
    seen[key] = now
    db.kv_set("ids_rep_notified", dict(list(seen.items())[-5000:]))
    return True


def file_row(ev: Dict[str, Any]) -> Optional[Tuple[Any, ...]]:
    f = ev.get("fileinfo") or {}
    sha = str(f.get("sha256") or "").lower()
    if not HEX64.fullmatch(sha):
        return None
    http = ev.get("http") or {}
    return (str(f.get("filename") or "")[:300], int(f.get("size") or 0), str(f.get("magic") or "")[:200],
            str(ev.get("app_proto") or "")[:20], str(http.get("hostname") or "")[:200], sha,
            str(f.get("md5") or "")[:32])
