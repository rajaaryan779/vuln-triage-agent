# vuln-triage-agent

Turns a Trivy scan into a short, ranked fix list. CVSS alone says "15 of 30 findings are high or critical"; this ranks them with
exploit likelihood so a team knows what to fix first, then collapses 30 findings into 5 package upgrades and writes the patch.

## What it does
1. Reads a Trivy JSON report (`trivy fs --scanners vuln --format json`).
2. Enriches each CVE with **EPSS** (FIRST.org) and the **CISA KEV** list of known-exploited CVEs.
3. Scores and tiers them: P0 (known exploited or EPSS >= 0.5), P1, P2, P3. The rule is in `triage.py:tier` and printed in the report.
4. Plans **one upgrade per package**, preferring a fix on the installed major version and flagging major-version jumps as breaking.
5. Writes `out/report.md`, `out/fixes.patch` (a `git apply` patch for `requirements.txt`) and `out/pr-body.md`.
6. Optional `--llm`: asks Claude whether each P0 to P2 finding is likely a false positive for the app in `--context`.

## Run it
```
docker run --rm -v "$PWD:/work" aquasec/trivy:latest fs --scanners vuln --format json -o /work/trivy-report.json /work/sample-app
python triage.py trivy-report.json --requirements sample-app/requirements.txt --out out
python test_triage.py
```
Python 3.9+, standard library only. `sample-app/` is a deliberately outdated Flask requirements file; `out/` holds the output from a real run.

## Result on the sample app (real scan, 28 Nov 2026)
- 30 findings across 5 packages. CVSS flags 15 as high or critical.
- Triage: P0 0, P1 3, P2 13, P3 14. Nothing was in CISA KEV and no EPSS score reached 0.5, so there is no emergency; the 3 P1s are the two PyYAML and one Jinja2 CVEs.
- Fix plan: 5 bumps close all 30 findings. Three are major-version jumps (Flask 0.12 to 3.1, Jinja2 2.10 to 3.1, urllib3 1.24 to 2.8) and are flagged as breaking.

## Limits (read before trusting it)
- It only knows pip `requirements.txt` pins. No lockfiles, npm, or Maven.
- It writes a patch and a PR description; it does not open the pull request or run your tests.
- It judges exploit likelihood, not reachability. `--llm` is meant to help with reachability but is **untested** (it needs an API key I have not used on this project), so treat it as a draft.
- Score weights (0.35 / 0.45 / 0.2) are a reasoned choice, not tuned on data.
