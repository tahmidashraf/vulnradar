# VulnRadar

Which vulnerabilities should be patched first? VulnRadar loads the public CVE, exploited-CVE and exploit-prediction feeds into SQL, ranks the backlog, and checks each ranking against what attackers did next.

## Results

The back-test goes back to 30 June 2025. It ranks 54,069 CVEs published since January 2024 with the exploit scores from that day, then looks at the 45 that CISA added to its exploited list by 23 December 2026.

| Patches applied | Found by severity (CVSS) | Found by exploit score (EPSS) |
|---|---|---|
| 500 | 5 of 45 | 10 of 45 |
| 1,000 | 6 of 45 | 15 of 45 |
| 2,500 | 9 of 45 | 19 of 45 |
| 5,545 (every CVSS 9.0+) | 19 of 45 | 23 of 45 |

**Limits.** 45 events is a small number, so the intervals are wide: at 1,000 patches they are 4% to 24% for CVSS and 20% to 47% for EPSS. CVSS scores come from today's NVD files, and some were added after June 2025, which favours CVSS. The CISA list only covers exploitation that CISA confirmed.

## Why the date matters

Today's EPSS scores already know which CVEs were exploited. Testing with them would look excellent and mean nothing. The back-test only uses the score file published on the chosen day, and leaves out CVEs that were already on the exploited list.

## Run it

```bash
pip install -e ".[dev]"
pytest
vulnradar load --nvd nvdcve-2.0-2024.json.gz nvdcve-2.0-2025.json.gz --kev known_exploited_vulnerabilities.json --epss epss_scores-2025-06-30.csv.gz epss_scores-current.csv.gz
vulnradar backtest --day 2025-06-30
vulnradar patch fortinet:fortios microsoft:windows_server_2022
```

The last command lists what to patch first for your own products: known exploited, then most likely to be.

## Data

[NVD](https://nvd.nist.gov/vuln/data-feeds), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) and [EPSS](https://www.first.org/epss/). This product uses NVD data but is not endorsed or certified by the NVD.
