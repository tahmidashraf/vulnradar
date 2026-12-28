"""Back-test: rank the backlog as it stood on a past day, then see what was exploited later."""

from __future__ import annotations

import random
import sqlite3

from .db import RANK

POLICIES = {"CVSS": "by_cvss", "EPSS": "by_epss", "CVSS x EPSS": "by_product"}


def _ci(ranks: list[int], budget: int, seed: int = 0, rounds: int = 2000) -> list[float]:
    """Bootstrap 95% interval for the share of exploited CVEs inside the budget."""
    rng, n = random.Random(seed), len(ranks)  # noqa: S311
    hit = [r <= budget for r in ranks]
    means = sorted(sum(rng.choices(hit, k=n)) / n for _ in range(rounds))
    return [round(means[int(rounds * 0.025)], 3), round(means[int(rounds * 0.975)], 3)]


def backtest(db: sqlite3.Connection, day: str, budgets=tuple(range(250, 6001, 250))) -> dict:
    rows = [dict(r) for r in db.execute(RANK, {"day": day})]
    exploited = [r for r in rows if r["exploited"]]
    if not exploited:
        raise ValueError(f"no backlog CVE was exploited after {day}; is the EPSS file loaded?")
    n, k = len(rows), len(exploited)

    def rule(name: str, test) -> dict:
        chosen = [r for r in rows if test(r)]
        found = sum(r["exploited"] for r in chosen)
        return {"rule": name, "to_patch": len(chosen), "found": found,
                "recall": round(found / k, 3),
                "patches_per_find": round(len(chosen) / found, 1) if found else None}  # fmt: skip

    critical = [r for r in rows if r["cvss"] >= 9]
    same_effort = {r["id"] for r in rows if r["by_epss"] <= len(critical)}
    curves = {
        name: {
            str(b): {
                "found": sum(r[col] <= b for r in exploited),
                "recall": round(sum(r[col] <= b for r in exploited) / k, 3),
                "ci95": _ci([r[col] for r in exploited], b),
            }
            for b in budgets
        }
        for name, col in POLICIES.items()
    }
    return {
        "day": day,
        "backlog": n,
        "exploited_later": k,
        "last_kev_date": db.execute("SELECT MAX(added) FROM kev").fetchone()[0],
        "rules": [
            rule("CVSS >= 9.0", lambda r: r["cvss"] >= 9),
            rule("CVSS >= 7.0", lambda r: r["cvss"] >= 7),
            rule("top EPSS, same effort as CVSS >= 9.0", lambda r: r["id"] in same_effort),
            rule("EPSS >= 0.10", lambda r: r["epss"] >= 0.10),
            rule("EPSS >= 0.01", lambda r: r["epss"] >= 0.01),
        ],
        "budgets": curves,
        "random_recall": {str(b): round(min(1.0, b / n), 4) for b in budgets},
    }
