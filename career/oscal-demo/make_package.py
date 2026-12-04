"""Build a small, schema-valid OSCAL package for a portfolio.

  python make_package.py OUT_DIR

Produces three documents from the book's code and sample data:
  component-definition.json   Chapter 17, from the Chapter 6 baseline
  assessment-results.json     Project 2, from the fixture snapshot
  poam.json                   Project 4, from items + the results above
and validates each against NIST's OSCAL 1.2.3 schema.
"""
import json
import pathlib
import shutil
import subprocess
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]
CH17 = REPO / "chapters/ch17"
P2 = REPO / "projects/02-control-validation"
P4 = REPO / "projects/04-poam-manager"


def run(cmd, cwd, **kw):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, **kw)
    if r.returncode not in (0, 1):
        raise RuntimeError(f"{cmd[:3]} failed: {r.stderr[-400:]}")
    return r


def main(argv):
    out = pathlib.Path(argv[0]).resolve()
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    py = sys.executable

    r = run([py, "build_component.py", "../ch06/baseline.yaml"], CH17)
    (out / "component-definition.json").write_text(r.stdout)

    tmp = out / "_p2"
    run([py, "-m", "validator.run", "--snapshot",
         "fixtures/snapshot.json", "--out", str(tmp)], P2)
    shutil.copy(tmp / "assessment-results.json", out)

    shutil.copy(P4 / "fixtures/state.yaml", tmp / "state.yaml")
    run([py, "-m", "poam.cli", "--items", "fixtures/items.json",
         "--assessment", str(out / "assessment-results.json"),
         "--rules", "rules.yaml", "--state", str(tmp / "state.yaml"),
         "--out", str(tmp / "poam"), "--system-id", "portfolio-demo",
         "--as-of", "2026-12-10"], P4)
    shutil.copy(tmp / "poam" / "poam.oscal.json", out / "poam.json")
    shutil.rmtree(tmp)

    checks = [
        ("component-definition.json", CH17 / "schemas" /
         "oscal_component_schema.json", CH17),
        ("assessment-results.json", P2 / "schemas" /
         "oscal_assessment-results_schema.json", P2),
        ("poam.json", P4 / "schemas" / "oscal_poam_schema.json", P4),
    ]
    status = 0
    for name, schema, cwd in checks:
        mod = "schema_check" if cwd == CH17 else (
            "validator.schema_check" if cwd == P2 else "poam.schema_check")
        r = subprocess.run([py, "-m", mod, str(schema), str(out / name)],
                           cwd=cwd, capture_output=True, text=True)
        print(f"{name:28} {r.stdout.strip().splitlines()[-1]}")
        status |= r.returncode
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
