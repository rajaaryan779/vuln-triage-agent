"""Vulnerability triage agent: Trivy JSON -> ranked report + dependency fix patch.

Ranks findings with CVSS + EPSS (FIRST.org) + CISA KEV instead of CVSS alone, collapses them into one
fix per package, and writes report.md, fixes.patch and pr-body.md. Optional --llm asks Claude to flag
likely false positives for the app described in --context (needs ANTHROPIC_API_KEY; stdlib only).

    python triage.py trivy-report.json --requirements sample-app/requirements.txt --out out
"""
import argparse, difflib, json, os, re, sys, time, urllib.parse, urllib.request

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
SEV = {"CRITICAL": 9.5, "HIGH": 7.5, "MEDIUM": 5.0, "LOW": 2.0}


def get_json(url, headers=None, data=None, timeout=60):
    req = urllib.request.Request(url, headers=headers or {}, data=data)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def load_findings(path):
    """Flatten a Trivy report into unique (cve, package) findings."""
    seen, out = set(), []
    for res in json.load(open(path, encoding="utf8")).get("Results", []):
        for v in res.get("Vulnerabilities") or []:
            k = (v["VulnerabilityID"], v["PkgName"])
            if k in seen:
                continue
            seen.add(k)
            cv = v.get("CVSS", {})
            score = next((cv[s]["V3Score"] for s in ("nvd", "ghsa", "redhat") if s in cv and "V3Score" in cv[s]),
                         SEV.get(v.get("Severity"), 5.0))
            out.append(dict(cve=v["VulnerabilityID"], pkg=v["PkgName"], installed=v["InstalledVersion"],
                            fixed=[x.strip() for x in v.get("FixedVersion", "").split(",") if x.strip()],
                            cvss=float(score), severity=v.get("Severity", "UNKNOWN"), title=v.get("Title", ""),
                            desc=v.get("Description", "")))
    return out


def fetch_epss(cves):
    """{cve: (probability, percentile)}, 50 CVEs per request."""
    out = {}
    cves = sorted(set(cves))
    for i in range(0, len(cves), 50):
        d = get_json(EPSS_URL + ",".join(cves[i:i + 50]))
        for row in d.get("data", []):
            out[row["cve"]] = (float(row["epss"]), float(row["percentile"]))
    return out


def fetch_kev(cache=".cache/kev.json"):
    """Set of CVE ids in CISA's Known Exploited Vulnerabilities catalog (cached 24h)."""
    if not (os.path.exists(cache) and time.time() - os.path.getmtime(cache) < 86400):
        os.makedirs(os.path.dirname(cache), exist_ok=True)
        json.dump(get_json(KEV_URL), open(cache, "w"))
    return {v["cveID"] for v in json.load(open(cache))["vulnerabilities"]}


def tier(f):
    """Priority tier + score. Exploited or very likely to be exploited beats a high CVSS number."""
    f["score"] = round(0.35 * f["cvss"] / 10 + 0.45 * f["epss_pct"] + 0.2 * (1 if f["kev"] else 0), 3)
    if f["kev"] or f["epss"] >= 0.5:
        f["tier"] = "P0"
    elif f["score"] >= 0.7 and f["fixed"]:
        f["tier"] = "P1"
    elif f["score"] >= 0.5:
        f["tier"] = "P2"
    else:
        f["tier"] = "P3"
    return f


def vkey(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4]) or (0,)


def pick_fix(f):
    """Lowest fixed version on the installed major line if one exists, else the lowest fix overall."""
    if not f["fixed"]:
        return None
    major = vkey(f["installed"])[0]
    same = [x for x in f["fixed"] if vkey(x)[0] == major]
    return min(same or f["fixed"], key=vkey)


def plan_fixes(findings):
    """One bump per package: the highest of each finding's chosen fix. Flags major-version jumps."""
    plan = {}
    for f in findings:
        fx = pick_fix(f)
        if fx and (f["pkg"] not in plan or vkey(fx) > vkey(plan[f["pkg"]]["to"])):
            plan[f["pkg"]] = dict(frm=f["installed"], to=fx)
    for p in plan.values():
        p["breaking"] = vkey(p["to"])[0] != vkey(p["frm"])[0]
    for p, d in plan.items():
        d["closes"] = sorted(f["cve"] for f in findings if f["pkg"] == p and f["fixed"] and vkey(d["to"]) >= vkey(pick_fix(f)))
    return plan


def make_patch(req_path, plan):
    old = open(req_path, encoding="utf8", newline="").read().splitlines(keepends=True)  # keep CRLF/LF as-is
    new = []
    for line in old:
        m = re.match(r"^([A-Za-z0-9_.\-]+)==(\S+)", line)
        hit = next((p for p in plan if m and p.lower() == m.group(1).lower()), None)
        new.append(f"{m.group(1)}=={plan[hit]['to']}{line[len(line.rstrip(chr(13) + chr(10))):]}" if hit else line)
    name = os.path.basename(req_path)
    return "".join(difflib.unified_diff(old, new, f"a/{name}", f"b/{name}"))


def llm_review(findings, context):
    """Ask Claude whether each P0-P2 finding is likely a false positive for this app. Needs ANTHROPIC_API_KEY."""
    key = os.environ.get("ANTHROPIC_API_KEY")
    if not key:
        sys.exit("--llm needs ANTHROPIC_API_KEY in the environment")
    for f in findings:
        if f["tier"] == "P3":
            continue
        prompt = (f"App context: {context}\n\nFinding: {f['cve']} in {f['pkg']} {f['installed']} ({f['severity']}). "
                  f"{f['title']}. {f['desc'][:600]}\n\nIs this likely a false positive or unreachable for this app? "
                  'Reply with only JSON: {"false_positive": true|false, "reason": "<one sentence>"}')
        body = json.dumps({"model": "claude-sonnet-5-5", "max_tokens": 200,
                           "messages": [{"role": "user", "content": prompt}]}).encode()
        r = get_json("https://api.anthropic.com/v1/messages", data=body,
                     headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
        try:
            j = json.loads(re.search(r"\{.*\}", r["content"][0]["text"], re.S).group(0))
            f["llm_fp"], f["llm_reason"] = bool(j["false_positive"]), j["reason"]
        except Exception:
            f["llm_fp"], f["llm_reason"] = None, "unparseable model reply"
    return findings


def report(findings, plan):
    rows = sorted(findings, key=lambda f: -f["score"])
    n = {t: sum(f["tier"] == t for f in rows) for t in ("P0", "P1", "P2", "P3")}
    cvss_hi = sum(f["cvss"] >= 7 for f in rows)
    L = [f"# Vulnerability triage report\n",
         f"{len(rows)} findings across {len({f['pkg'] for f in rows})} packages. "
         f"CVSS alone flags {cvss_hi} as high or critical; with EPSS and CISA KEV the queue is "
         f"**P0: {n['P0']}, P1: {n['P1']}, P2: {n['P2']}, P3: {n['P3']}**.\n",
         "Tier rule: P0 = in CISA KEV or EPSS >= 0.5; P1 = score >= 0.7 with a fix; P2 = score >= 0.5; else P3. "
         "Score = 0.35 x CVSS/10 + 0.45 x EPSS percentile + 0.2 if KEV.\n",
         "## Ranked findings\n", "| Tier | CVE | Package | CVSS | EPSS | Pctl | KEV | Fix | Note |", "|---|---|---|---|---|---|---|---|---|"]
    for f in rows:
        note = f.get("llm_reason", "") if f.get("llm_fp") else ""
        L.append(f"| {f['tier']} | {f['cve']} | {f['pkg']} {f['installed']} | {f['cvss']} | {f['epss']:.3f} | "
                 f"{f['epss_pct']:.2f} | {'yes' if f['kev'] else 'no'} | {pick_fix(f) or 'none'} | {note} |")
    L += ["", "## Fix plan (one bump per package)\n", "| Package | From | To | Breaking | Closes |", "|---|---|---|---|---|"]
    for p, d in sorted(plan.items()):
        L.append(f"| {p} | {d['frm']} | {d['to']} | {'YES, major version' if d['breaking'] else 'no'} | {len(d['closes'])} CVEs |")
    return "\n".join(L) + "\n"


def pr_body(findings, plan):
    top = sorted(findings, key=lambda f: -f["score"])[:5]
    L = ["## Security: dependency upgrades", "",
         "Generated by vuln-triage-agent from a Trivy scan. One bump per package; see report.md for the full ranking.", "",
         "| Package | From | To | CVEs closed | Breaking |", "|---|---|---|---|---|"]
    L += [f"| {p} | {d['frm']} | {d['to']} | {len(d['closes'])} | {'major' if d['breaking'] else 'no'} |" for p, d in sorted(plan.items())]
    L += ["", "Highest priority findings:"]
    L += [f"- {f['tier']} {f['cve']} in {f['pkg']} (CVSS {f['cvss']}, EPSS {f['epss']:.3f}{', in CISA KEV' if f['kev'] else ''})" for f in top]
    L += ["", "Major-version bumps can break the app: run the test suite before merging."]
    return "\n".join(L) + "\n"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("trivy_json")
    ap.add_argument("--requirements", required=True)
    ap.add_argument("--out", default="out")
    ap.add_argument("--llm", action="store_true", help="LLM false-positive review (needs ANTHROPIC_API_KEY)")
    ap.add_argument("--context", default="A Flask web service that calls external HTTP APIs with requests.")
    a = ap.parse_args()
    findings = load_findings(a.trivy_json)
    epss, kev = fetch_epss(f["cve"] for f in findings), fetch_kev()
    for f in findings:
        f["epss"], f["epss_pct"] = epss.get(f["cve"], (0.0, 0.0))
        f["kev"] = f["cve"] in kev
        tier(f)
    if a.llm:
        llm_review(findings, a.context)
    plan = plan_fixes(findings)
    os.makedirs(a.out, exist_ok=True)
    open(os.path.join(a.out, "report.md"), "w", encoding="utf8").write(report(findings, plan))
    open(os.path.join(a.out, "fixes.patch"), "w", encoding="utf8", newline="").write(make_patch(a.requirements, plan))
    open(os.path.join(a.out, "pr-body.md"), "w", encoding="utf8").write(pr_body(findings, plan))
    print(f"{len(findings)} findings -> {a.out}/report.md, fixes.patch, pr-body.md")


if __name__ == "__main__":
    main()
