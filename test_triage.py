"""Offline checks: python test_triage.py"""
import os, tempfile
from triage import tier, pick_fix, plan_fixes, make_patch


def f(**kw):
    d = dict(cve="CVE-X", pkg="p", installed="1.0.0", fixed=["1.0.1"], cvss=9.8, epss=0.01, epss_pct=0.2, kev=False)
    d.update(kw)
    return d


# a CVSS 9.8 nobody exploits ranks below a lower-CVSS CVE in CISA KEV
assert tier(f())["tier"] in ("P2", "P3")
assert tier(f(cvss=5.0, kev=True))["tier"] == "P0"
assert tier(f(epss=0.6))["tier"] == "P0"
assert tier(f(cvss=9.8, epss_pct=0.95))["tier"] == "P1"
assert tier(f(cvss=9.8, epss_pct=0.95, fixed=[]))["tier"] == "P2"  # no fix available -> not P1

# fix choice: stay on the installed major line when a fix exists there
assert pick_fix(f(installed="1.24.1", fixed=["2.0.6", "1.26.17"])) == "1.26.17"
assert pick_fix(f(installed="1.24.1", fixed=["2.6.0"])) == "2.6.0"
assert pick_fix(f(fixed=[])) is None

# one bump per package = the highest needed; major jump flagged
plan = plan_fixes([f(pkg="u", installed="1.24.1", fixed=["1.24.2"]), f(cve="CVE-Y", pkg="u", installed="1.24.1", fixed=["2.6.0"])])
assert plan["u"]["to"] == "2.6.0" and plan["u"]["breaking"] and len(plan["u"]["closes"]) == 2

# patch rewrites only the pinned lines it has a plan for
with tempfile.TemporaryDirectory() as d:
    p = os.path.join(d, "requirements.txt")
    for eol in ("\n", "\r\n"):  # patch must keep the file's own line endings or it will not apply
        open(p, "w", newline="").write(f"u==1.24.1{eol}other==3.0{eol}")
        patch = make_patch(p, plan)
        assert f"+u==2.6.0{eol}" in patch and "other" not in patch.replace(f" other==3.0{eol}", "")
print("ok")
