import gzip
import json

import pytest

from vulnradar import cli, db
from vulnradar.backtest import backtest

DAY = "2025-01-31"


def cve(number, published, score, product="acme:router", status="Analyzed"):
    vendor, name = product.split(":")
    return {
        "cve": {
            "id": f"CVE-2025-{number}",
            "published": f"{published}T10:00:00.000",
            "vulnStatus": status,
            "descriptions": [{"lang": "es", "value": "no"}, {"lang": "en", "value": "a bug"}],
            "metrics": {
                "cvssMetricV31": [
                    {"type": "Secondary", "cvssData": {"baseScore": 1.0, "vectorString": "x"}},
                    {"type": "Primary", "cvssData": {"baseScore": score, "vectorString": "y"}},
                ]
            }
            if score
            else {},
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-79"}]}],
            "configurations": [
                {
                    "nodes": [
                        {
                            "cpeMatch": [
                                {
                                    "vulnerable": True,
                                    "criteria": f"cpe:2.3:o:{vendor}:{name}:1:*:*:*:*:*:*:*",
                                }
                            ]
                        }
                    ]
                }
            ],
        }
    }


@pytest.fixture
def files(tmp_path):
    items = [
        cve(1, "2025-01-05", 9.8),
        cve(2, "2025-01-06", 9.1),
        cve(3, "2025-01-07", 6.5, "acme:camera"),  # exploited later, low CVSS, high EPSS
        cve(4, "2025-01-08", 9.9),  # already on KEV on the day: not in the backlog
        cve(5, "2025-02-20", 9.9),  # published after the day
        cve(6, "2025-01-09", None),
        cve(7, "2025-01-09", 9.9, status="Rejected"),
    ]
    nvd = tmp_path / "nvd.json.gz"
    with gzip.open(nvd, "wt") as fh:
        json.dump({"vulnerabilities": items}, fh)
    kev = tmp_path / "kev.json"
    kev.write_text(
        json.dumps(
            {
                "vulnerabilities": [
                    {"cveID": "CVE-2025-4", "dateAdded": "2025-01-20"},
                    {
                        "cveID": "CVE-2025-3",
                        "dateAdded": "2025-03-01",
                        "knownRansomwareCampaignUse": "Known",
                    },
                ]
            }
        )
    )
    epss = tmp_path / "epss.csv"
    scores = {1: 0.01, 2: 0.02, 3: 0.6, 4: 0.9, 5: 0.9, 6: 0.1, 7: 0.1, 99: 1}
    body = "\n".join(f"CVE-2025-{i},{s},0.5" for i, s in scores.items())
    epss.write_text(
        f"#model_version:v1,score_date:{DAY}T00:00:00+0000\ncve,epss,percentile\n{body}\n"
    )
    return nvd, kev, epss


@pytest.fixture
def conn(files):
    c = db.connect()
    assert db.load_nvd(c, files[0]) == 7
    assert db.load_kev(c, files[1]) == 2
    assert db.load_epss(c, files[2]) == (DAY, 7)  # the unknown CVE is ignored
    return c


def test_primary_score_wins(conn):
    assert conn.execute("SELECT cvss, cwe FROM cve WHERE id='CVE-2025-1'").fetchone()[:] == (
        9.8,
        "CWE-79",
    )


def test_backlog_uses_only_what_was_known_that_day(conn):
    ids = {r["id"] for r in conn.execute(db.RANK, {"day": DAY})}
    assert ids == {"CVE-2025-1", "CVE-2025-2", "CVE-2025-3"}


def test_backtest_counts(conn):
    r = backtest(conn, DAY, budgets=(1, 3))
    assert (r["backlog"], r["exploited_later"]) == (3, 1)
    rules = {x["rule"]: x for x in r["rules"]}
    assert rules["CVSS >= 9.0"]["found"] == 0
    assert rules["top EPSS, same effort as CVSS >= 9.0"]["found"] == 1
    assert r["budgets"]["EPSS"]["1"]["recall"] == 1
    assert r["budgets"]["CVSS"]["1"]["recall"] == 0
    assert r["budgets"]["CVSS"]["3"]["recall"] == 1


def test_backtest_needs_scores_for_that_day(conn):
    with pytest.raises(ValueError):
        backtest(conn, "2020-01-01")


def test_loading_twice_changes_nothing(conn, files):
    db.load_nvd(conn, files[0])
    db.load_kev(conn, files[1])
    assert conn.execute("SELECT COUNT(*) FROM cve").fetchone()[0] == 7
    assert conn.execute("SELECT COUNT(*) FROM product").fetchone()[0] == 7


def test_inventory_puts_exploited_first(conn):
    got = db.for_inventory(conn, [("acme", "router"), ("acme", "camera")])
    assert [r["id"] for r in got[:2]] == ["CVE-2025-4", "CVE-2025-3"]
    assert "CVE-2025-7" not in {r["id"] for r in got}
    assert {r["products"] for r in db.for_inventory(conn, [("acme", "camera")])} == {"acme:camera"}


def test_escaped_cpe():
    cpe = r"cpe:2.3:a:some\:vendor:pro\+duct:1:*:*:*:*:*:*:*"
    assert db.split_cpe(cpe) == ("some:vendor", "pro+duct")


def test_cli(files, tmp_path, capsys):
    base = ["--db", str(tmp_path / "t.db")]
    cli.main(
        [*base, "load", "--nvd", str(files[0]), "--kev", str(files[1]), "--epss", str(files[2])]
    )
    cli.main([*base, "patch", "acme:router"])
    assert "CVE-2025-4" in capsys.readouterr().out
    with pytest.raises(SystemExit):
        cli.main([*base, "patch", "router"])
