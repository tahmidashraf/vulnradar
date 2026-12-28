"""Load NVD, CISA KEV and EPSS into SQL and answer patch-priority questions with queries."""

from __future__ import annotations

import csv
import gzip
import io
import json
import re
import sqlite3
from collections.abc import Iterator
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS cve (
  id TEXT PRIMARY KEY, published TEXT NOT NULL, status TEXT, cvss REAL, vector TEXT,
  cwe TEXT, summary TEXT);
CREATE INDEX IF NOT EXISTS cve_published ON cve(published);
CREATE TABLE IF NOT EXISTS product (
  cve_id TEXT NOT NULL REFERENCES cve(id), vendor TEXT NOT NULL, product TEXT NOT NULL,
  PRIMARY KEY (cve_id, vendor, product)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS product_name ON product(vendor, product);
CREATE TABLE IF NOT EXISTS kev (
  cve_id TEXT PRIMARY KEY, added TEXT NOT NULL, due TEXT, ransomware INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS epss (
  cve_id TEXT NOT NULL, day TEXT NOT NULL, score REAL NOT NULL,
  PRIMARY KEY (cve_id, day)) WITHOUT ROWID;
"""

# CVEs known on :day and not yet on the KEV list, with what was known about them that day.
BACKLOG = """
WITH backlog AS (
  SELECT c.id, c.published, c.cvss, e.score AS epss, c.summary,
         k.added AS exploited_on
  FROM cve c
  JOIN epss e ON e.cve_id = c.id AND e.day = :day
  LEFT JOIN kev k ON k.cve_id = c.id
  WHERE c.published <= :day AND c.cvss IS NOT NULL AND c.status <> 'Rejected'
    AND (k.added IS NULL OR k.added > :day)
)
"""

RANK = (
    BACKLOG
    + """
SELECT id, cvss, epss, exploited_on IS NOT NULL AS exploited,
       ROW_NUMBER() OVER (ORDER BY cvss DESC, id)              AS by_cvss,
       ROW_NUMBER() OVER (ORDER BY epss DESC, id)              AS by_epss,
       ROW_NUMBER() OVER (ORDER BY cvss * epss DESC, id)       AS by_product
FROM backlog
"""
)

INVENTORY = """
SELECT c.id, c.cvss, e.score AS epss, k.added, c.summary,
       GROUP_CONCAT(DISTINCT p.vendor || ':' || p.product) AS products
FROM cve c
JOIN product p ON p.cve_id = c.id
JOIN temp.asset a ON a.vendor = p.vendor AND a.product = p.product
LEFT JOIN epss e ON e.cve_id = c.id AND e.day = (SELECT MAX(day) FROM epss)
LEFT JOIN kev k ON k.cve_id = c.id
WHERE c.status <> 'Rejected'
GROUP BY c.id
ORDER BY k.added IS NULL, e.score DESC, c.cvss DESC, c.id
LIMIT :limit
"""


def connect(path: str | Path = ":memory:") -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.executescript(SCHEMA)
    return db


def _open(path: Path) -> io.TextIOBase:
    opener = gzip.open if path.suffix == ".gz" else open
    return opener(path, "rt", encoding="utf-8")


def best_cvss(metrics: dict) -> tuple[float | None, str | None]:
    """Newest CVSS version first, NVD's own ("Primary") score before a vendor's."""
    for version in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
        rows = sorted(metrics.get(version, []), key=lambda m: m.get("type") != "Primary")
        if rows:
            data = rows[0]["cvssData"]
            return data["baseScore"], data["vectorString"]
    return None, None


def split_cpe(cpe: str) -> tuple[str, str]:
    """Vendor and product from a CPE 2.3 name. Colons may be escaped with a backslash."""
    parts = re.split(r"(?<!\\):", cpe)
    return parts[3].replace("\\", ""), parts[4].replace("\\", "")


def _cves(path: Path) -> Iterator[dict]:
    with _open(path) as fh:
        for item in json.load(fh)["vulnerabilities"]:
            yield item["cve"]


def load_nvd(db: sqlite3.Connection, path: Path) -> int:
    rows, products = [], set()
    for c in _cves(path):
        score, vector = best_cvss(c.get("metrics", {}))
        summary = next((d["value"] for d in c["descriptions"] if d["lang"] == "en"), "")
        cwe = next(
            (d["value"] for w in c.get("weaknesses", []) for d in w["description"]
             if d["value"].startswith("CWE-")),
            None,
        )  # fmt: skip
        rows.append((c["id"], c["published"][:10], c.get("vulnStatus"), score, vector, cwe,
                     summary[:300]))  # fmt: skip
        for conf in c.get("configurations", []):
            for node in conf.get("nodes", []):
                for m in node.get("cpeMatch", []):
                    if m.get("vulnerable"):
                        products.add((c["id"], *split_cpe(m["criteria"])))
    with db:
        db.executemany("INSERT OR REPLACE INTO cve VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        db.executemany("INSERT OR IGNORE INTO product VALUES (?, ?, ?)", products)
    return len(rows)


def load_kev(db: sqlite3.Connection, path: Path) -> int:
    with _open(path) as fh:
        items = json.load(fh)["vulnerabilities"]
    with db:
        db.executemany(
            "INSERT OR REPLACE INTO kev VALUES (?, ?, ?, ?)",
            [
                (
                    k["cveID"],
                    k["dateAdded"],
                    k.get("dueDate"),
                    int(k.get("knownRansomwareCampaignUse") == "Known"),
                )
                for k in items
            ],  # fmt: skip
        )
    return len(items)


def load_epss(db: sqlite3.Connection, path: Path) -> tuple[str, int]:
    """Load one daily EPSS file. The date comes from the file's own header line."""
    with _open(path) as fh:
        head = fh.readline()
        found = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", head)
        if not found:
            raise ValueError(f"{path}: no score_date header")
        day = found.group(1)
        known = {r[0] for r in db.execute("SELECT id FROM cve")}
        rows = [(r["cve"], day, float(r["epss"])) for r in csv.DictReader(fh) if r["cve"] in known]
    with db:
        db.executemany("INSERT OR REPLACE INTO epss VALUES (?, ?, ?)", rows)
    return day, len(rows)


def for_inventory(db: sqlite3.Connection, assets: list[tuple[str, str]], limit: int = 20) -> list:
    """What to patch first for a list of (vendor, product) pairs: exploited, then likely."""
    db.execute("CREATE TEMP TABLE IF NOT EXISTS asset (vendor TEXT, product TEXT)")
    db.execute("DELETE FROM temp.asset")
    db.executemany("INSERT INTO temp.asset VALUES (?, ?)", assets)
    return [dict(r) for r in db.execute(INVENTORY, {"limit": limit})]
