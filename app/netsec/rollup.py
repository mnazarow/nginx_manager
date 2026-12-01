"""Сжатие старой поминутной статистики сетевой защиты в почасовую.

Графики за сутки и двое строятся по минутам и пятиминуткам, дальше — по часам; хранить минуты месяцами незачем:
счётчики брандмауэра (по строке на счётчик в минуту), журнал отброшенных пакетов, срабатывания IDS по сигнатурам и
адресам, производительность Suricata и состояние jail'ов fail2ban за месяц дают сотни тысяч строк. Строки старше
порога сворачиваются в строку начала часа (ts кратно 3600): суммы складываются, максимумы и минимумы берутся по часу.
Повторный запуск ничего не меняет — сворачиваются только строки не на границе часа.
"""
from __future__ import annotations

import time
from typing import Iterable, Sequence

ROLLUP_AFTER = 2 * 86400

# таблица: (ключевые поля кроме ts, суммы, максимумы, минимумы)
TABLES = {
    "fw_minute": (("counter",), ("packets", "bytes"), (), ()),
    "fw_drop_minute": (("tag", "src", "dport", "proto"), ("n",), ("country",), ()),
    "ids_minute": (("sid", "action"), ("n",), ("category",), ("severity",)),
    "ids_src_minute": (("ip",), ("n",), ("country",), ("severity",)),
    "ids_perf": ((), ("pkts", "kdrops", "bytes", "alerts", "flows", "invalid", "blocked"), ("memuse", "uptime"), ()),
    "f2b_status": (("jail",), (), ("failed", "failed_total", "banned", "banned_total"), ()),
}


def _sql(table: str, keys: Sequence[str], sums: Iterable[str], maxes: Iterable[str], mins: Iterable[str]) -> str:
    sums, maxes, mins = list(sums), list(maxes), list(mins)
    cols = ["ts", *keys, *sums, *maxes, *mins]
    sel = (["ts / 3600 * 3600"] + list(keys) + [f"SUM({c})" for c in sums] + [f"MAX({c})" for c in maxes]
           + [f"MIN({c})" for c in mins])
    upd = ([f"{c} = {c} + excluded.{c}" for c in sums] + [f"{c} = MAX({c}, excluded.{c})" for c in maxes]
           + [f"{c} = MIN({c}, excluded.{c})" for c in mins])
    group = ", ".join(["ts / 3600 * 3600", *keys])
    return (f"INSERT INTO {table}({', '.join(cols)}) SELECT {', '.join(sel)} FROM {table} "
            f"WHERE ts < ? AND ts % 3600 != 0 GROUP BY {group} "
            f"ON CONFLICT({', '.join(['ts', *keys])}) DO UPDATE SET {', '.join(upd)}")


def rollup(db, now: float = 0.0, after: int = ROLLUP_AFTER) -> int:
    """Свернуть строки старше after секунд; вернуть число удалённых поминутных строк."""
    cut = int((now or time.time()) - after) // 3600 * 3600
    removed = 0
    for table, (keys, sums, maxes, mins) in TABLES.items():
        n = db.scalar(f"SELECT COUNT(*) FROM {table} WHERE ts < ? AND ts % 3600 != 0", (cut,)) or 0
        if not n:
            continue
        with db.transaction() as con:
            con.execute(_sql(table, keys, sums, maxes, mins), (cut,))
            con.execute(f"DELETE FROM {table} WHERE ts < ? AND ts % 3600 != 0", (cut,))
        removed += n
    return removed
