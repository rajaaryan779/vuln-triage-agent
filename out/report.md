# Vulnerability triage report

30 findings across 5 packages. CVSS alone flags 15 as high or critical; with EPSS and CISA KEV the queue is **P0: 0, P1: 3, P2: 13, P3: 14**.

Tier rule: P0 = in CISA KEV or EPSS >= 0.5; P1 = score >= 0.7 with a fix; P2 = score >= 0.5; else P3. Score = 0.35 x CVSS/10 + 0.45 x EPSS percentile + 0.2 if KEV.

## Ranked findings

| Tier | CVE | Package | CVSS | EPSS | Pctl | KEV | Fix | Note |
|---|---|---|---|---|---|---|---|---|
| P1 | CVE-2020-14343 | PyYAML 5.3 | 9.8 | 0.062 | 0.94 | no | 5.4 |  |
| P1 | CVE-2020-1747 | PyYAML 5.3 | 9.8 | 0.047 | 0.93 | no | 5.3.1 |  |
| P1 | CVE-2019-10906 | Jinja2 2.10 | 8.6 | 0.036 | 0.90 | no | 2.10.1 |  |
| P2 | CVE-2018-18074 | requests 2.19.1 | 7.5 | 0.069 | 0.95 | no | 2.20.0 |  |
| P2 | CVE-2018-1000656 | Flask 0.12.2 | 7.5 | 0.039 | 0.91 | no | 0.12.3 |  |
| P2 | CVE-2026-21441 | urllib3 1.24.1 | 7.5 | 0.039 | 0.91 | no | 2.6.3 |  |
| P2 | CVE-2019-11324 | urllib3 1.24.1 | 7.5 | 0.029 | 0.88 | no | 1.24.2 |  |
| P2 | CVE-2023-43804 | urllib3 1.24.1 | 8.1 | 0.015 | 0.75 | no | 1.26.17 |  |
| P2 | CVE-2019-1010083 | Flask 0.12.2 | 7.5 | 0.018 | 0.79 | no | 1.0 |  |
| P2 | CVE-2020-26137 | urllib3 1.24.1 | 6.5 | 0.023 | 0.84 | no | 1.25.9 |  |
| P2 | CVE-2023-32681 | requests 2.19.1 | 6.1 | 0.026 | 0.86 | no | 2.31.0 |  |
| P2 | CVE-2020-28493 | Jinja2 2.10 | 5.3 | 0.036 | 0.90 | no | 2.11.3 |  |
| P2 | CVE-2019-11236 | urllib3 1.24.1 | 6.1 | 0.021 | 0.82 | no | 1.24.3 |  |
| P2 | CVE-2023-30861 | Flask 0.12.2 | 7.5 | 0.013 | 0.71 | no | 2.2.5 |  |
| P2 | CVE-2024-37891 | urllib3 1.24.1 | 6.5 | 0.015 | 0.74 | no | 1.26.19 |  |
| P2 | CVE-2024-47081 | requests 2.19.1 | 5.3 | 0.013 | 0.71 | no | 2.32.4 |  |
| P3 | CVE-2025-27516 | Jinja2 2.10 | 8.8 | 0.006 | 0.42 | no | 3.1.6 |  |
| P3 | CVE-2025-66418 | urllib3 1.24.1 | 7.5 | 0.008 | 0.52 | no | 2.6.0 |  |
| P3 | CVE-2025-66471 | urllib3 1.24.1 | 7.5 | 0.008 | 0.52 | no | 2.6.0 |  |
| P3 | CVE-2024-22195 | Jinja2 2.10 | 6.1 | 0.010 | 0.61 | no | 3.1.3 |  |
| P3 | CVE-2024-56326 | Jinja2 2.10 | 7.8 | 0.006 | 0.43 | no | 3.1.5 |  |
| P3 | CVE-2024-34064 | Jinja2 2.10 | 5.4 | 0.010 | 0.60 | no | 3.1.4 |  |
| P3 | CVE-2018-25091 | urllib3 1.24.1 | 6.1 | 0.006 | 0.42 | no | 1.24.2 |  |
| P3 | CVE-2025-50181 | urllib3 1.24.1 | 6.1 | 0.006 | 0.42 | no | 2.5.0 |  |
| P3 | CVE-2026-97689 | urllib3 1.24.1 | 7.5 | 0.004 | 0.30 | no | 2.8.0 |  |
| P3 | CVE-2023-45803 | urllib3 1.24.1 | 4.2 | 0.006 | 0.44 | no | 1.26.18 |  |
| P3 | CVE-2026-27205 | Flask 0.12.2 | 4.3 | 0.005 | 0.37 | no | 3.1.3 |  |
| P3 | CVE-2024-35195 | requests 2.19.1 | 5.6 | 0.004 | 0.24 | no | 2.32.0 |  |
| P3 | CVE-2026-44431 | urllib3 1.24.1 | 5.3 | 0.003 | 0.20 | no | 2.7.0 |  |
| P3 | CVE-2026-25645 | requests 2.19.1 | 5.5 | 0.002 | 0.08 | no | 2.33.0 |  |

## Fix plan (one bump per package)

| Package | From | To | Breaking | Closes |
|---|---|---|---|---|
| Flask | 0.12.2 | 3.1.3 | YES, major version | 4 CVEs |
| Jinja2 | 2.10 | 3.1.6 | YES, major version | 6 CVEs |
| PyYAML | 5.3 | 5.4 | no | 2 CVEs |
| requests | 2.19.1 | 2.33.0 | no | 5 CVEs |
| urllib3 | 1.24.1 | 2.8.0 | YES, major version | 13 CVEs |
