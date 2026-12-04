"""Check a CycloneDX JSON SBOM against the 2026 SBOM Minimum Elements,
and diff two SBOMs.

  python sbom_check.py check SBOM.json
  python sbom_check.py diff OLD.json NEW.json
  python sbom_check.py enrich IN.json OUT.json "Author Name"

The check reports which elements are present. Some elements, such as
the author signature, are usually provided outside the document by an
attestation; those are reported as "external".
"""
import json
import sys

DOC_ELEMENTS = [
    ("SBOM Author", lambda d: bool(d.get("metadata", {}).get("authors")
                                   or d.get("metadata", {})
                                   .get("manufacturer"))),
    ("SBOM Data Format Name", lambda d: d.get("bomFormat") == "CycloneDX"),
    ("SBOM Data Format Version", lambda d: bool(d.get("specVersion"))),
    ("SBOM Generation Context",
     lambda d: bool(d.get("metadata", {}).get("lifecycles"))),
    ("SBOM Timestamp", lambda d: bool(d.get("metadata", {})
                                      .get("timestamp"))),
    ("SBOM Tool Name and Version", lambda d: any(
        t.get("name") and t.get("version") for t in
        d.get("metadata", {}).get("tools", {}).get("components", []))),
    ("SBOM Version", lambda d: "version" in d),
]

COMPONENT_ELEMENTS = [
    ("Component Name", lambda c: bool(c.get("name"))),
    ("Component Version", lambda c: bool(c.get("version"))),
    ("Component Identifiers", lambda c: bool(c.get("purl")
                                             or c.get("cpe"))),
    ("Component Producer", lambda c: bool(c.get("supplier")
                                          or c.get("manufacturer")
                                          or c.get("authors")
                                          or c.get("author"))),
    ("Component Hash", lambda c: bool(c.get("hashes"))),
    ("Component License", lambda c: bool(c.get("licenses"))),
]


def libraries(doc):
    return [c for c in doc.get("components", [])
            if c.get("type") in ("library", "application", "framework",
                                 "container", "operating-system")]


def check(doc):
    doc_rows = [(name, "present" if test(doc) else "missing")
                for name, test in DOC_ELEMENTS]
    doc_rows.append(("SBOM Author Signature", "external"))
    comps = libraries(doc)
    comp_rows = []
    for name, test in COMPONENT_ELEMENTS:
        have = sum(1 for c in comps if test(c))
        comp_rows.append((name, have, len(comps)))
    refs = {c.get("bom-ref") for c in comps}
    # A component listed with an empty dependsOn has no dependencies.
    # A component not listed at all leaves the question open.
    with_deps = {d["ref"] for d in doc.get("dependencies", [])}
    comp_rows.append(("Component Dependency Relationship",
                      len(refs & with_deps), len(comps)))
    return doc_rows, comp_rows


def index(doc):
    return {c["name"].lower(): c.get("version") for c in libraries(doc)}


def diff(old, new):
    a, b = index(old), index(new)
    added = sorted((n, b[n]) for n in b.keys() - a.keys())
    removed = sorted((n, a[n]) for n in a.keys() - b.keys())
    changed = sorted((n, a[n], b[n]) for n in a.keys() & b.keys()
                     if a[n] != b[n])
    return added, removed, changed


def enrich(doc, author, phase="build"):
    """Add SBOM-level elements the generator did not supply."""
    meta = doc.setdefault("metadata", {})
    meta["authors"] = [{"name": author}]
    meta["lifecycles"] = [{"phase": phase}]
    return doc


def main(argv):
    if argv[0] == "enrich":
        with open(argv[1], encoding="utf-8") as fh:
            doc = enrich(json.load(fh), argv[3])
        with open(argv[2], "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
        return 0
    if argv[0] == "check":
        with open(argv[1], encoding="utf-8") as fh:
            doc_rows, comp_rows = check(json.load(fh))
        for name, status in doc_rows:
            print(f"{name:34} {status}")
        for name, have, total in comp_rows:
            print(f"{name:34} {have}/{total} components")
        return 0
    with open(argv[1], encoding="utf-8") as fh:
        old = json.load(fh)
    with open(argv[2], encoding="utf-8") as fh:
        new = json.load(fh)
    added, removed, changed = diff(old, new)
    for n, v in added:
        print(f"+ {n} {v}")
    for n, v in removed:
        print(f"- {n} {v}")
    for n, v1, v2 in changed:
        print(f"~ {n} {v1} -> {v2}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
