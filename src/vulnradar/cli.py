"""Command line: load feeds, list what to patch first, back-test a priority policy."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import db as store
from .backtest import backtest


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="vulnradar")
    ap.add_argument("--db", default="vulnradar.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    load = sub.add_parser("load", help="load NVD, KEV and EPSS files")
    load.add_argument("--nvd", type=Path, nargs="*", default=[])
    load.add_argument("--kev", type=Path)
    load.add_argument("--epss", type=Path, nargs="*", default=[])
    top = sub.add_parser("patch", help="what to patch first for vendor:product pairs")
    top.add_argument("assets", nargs="+")
    top.add_argument("--limit", type=int, default=10)
    test = sub.add_parser("backtest", help="replay a past date")
    test.add_argument("--day", required=True)
    test.add_argument("--out", type=Path)
    args = ap.parse_args(argv)
    conn = store.connect(args.db)

    if args.cmd == "load":
        for p in args.nvd:
            print(p.name, store.load_nvd(conn, p), "CVEs")
        if args.kev:
            print(args.kev.name, store.load_kev(conn, args.kev), "exploited CVEs")
        for p in args.epss:
            print(p.name, *store.load_epss(conn, p))
    elif args.cmd == "patch":
        pairs = [tuple(a.split(":", 1)) for a in args.assets]
        if any(len(p) != 2 for p in pairs):
            ap.error("assets must look like vendor:product")
        for r in store.for_inventory(conn, pairs, args.limit):
            flag = f"exploited since {r['added']}" if r["added"] else "not known exploited"
            print(
                f"{r['id']}  CVSS {r['cvss']}  EPSS {r['epss'] or 0:.3f}  {flag}  {r['products']}"
            )
    else:
        result = backtest(conn, args.day)
        text = json.dumps(result, indent=2)
        if args.out:
            args.out.write_text(text, encoding="utf-8")
        print(text)


if __name__ == "__main__":
    main()
