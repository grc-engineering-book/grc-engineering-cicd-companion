"""Turn tool outputs into individual findings with stable keys.

Parsers adapted from Chapter 12's gate. Each finding has:
  key       what an exception names, e.g. "dependency:PYSEC-2026-1873"
  category  the threshold it counts toward
  detail    human-readable description
"""
import json
import xml.etree.ElementTree as ET

FILES = {"junit.xml": "tests", "bandit.json": "sast",
         "pip-audit.json": "dependencies", "gitleaks.json": "secrets"}


def tests(path):
    root = ET.parse(path).getroot()
    out = []
    for case in root.iter("testcase"):
        if case.find("failure") is not None or \
                case.find("error") is not None:
            name = f"{case.get('classname')}::{case.get('name')}"
            out.append({"key": f"test:{name}", "category": "tests_failed",
                        "detail": name})
    return out


def sast(path):
    data = json.loads(path.read_text())
    out = []
    for r in data.get("results", []):
        sev = r.get("issue_severity", "").upper()
        if sev not in ("HIGH", "MEDIUM"):
            continue
        where = f"{r['filename']}:{r['line_number']}"
        out.append({"key": f"sast:{r['test_id']}:{r['filename']}",
                    "category": f"sast_{sev.lower()}",
                    "detail": f"{r['test_id']} {where} {r['issue_text']}"})
    return out


def dependencies(path):
    data = json.loads(path.read_text())
    out, seen = [], set()
    for dep in data.get("dependencies", []):
        for v in dep.get("vulns", []):
            if not v.get("fix_versions"):
                continue
            key = f"dependency:{v['id']}"
            if key in seen:
                continue
            seen.add(key)
            out.append({"key": key, "category": "dependency_vulns",
                        "detail": f"{dep['name']}=={dep['version']} "
                                  f"{v['id']} (fix: "
                                  f"{', '.join(v['fix_versions'])})"})
    return out


def secrets(path):
    data = json.loads(path.read_text() or "[]")
    return [{"key": f"secret:{s['RuleID']}:{s['File']}:{s['StartLine']}",
             "category": "secrets",
             "detail": f"{s['RuleID']} in {s['File']} line "
                       f"{s['StartLine']}"} for s in data]


PARSERS = {"tests": tests, "sast": sast, "dependencies": dependencies,
           "secrets": secrets}


def collect(results_dir):
    """Return (findings, missing_files, input_paths)."""
    findings, missing, inputs = [], [], []
    for name, kind in FILES.items():
        path = results_dir / name
        if not path.exists():
            missing.append(name)
            continue
        inputs.append(path)
        findings += PARSERS[kind](path)
    return findings, missing, inputs
