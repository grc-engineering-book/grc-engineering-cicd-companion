"""Write evidence to a predictable folder layout and build a manifest.

Layout: evidence/<CONTROL>/<evidence-type>/<YYYY-MM-DD>/<evidence_id>.json
A record that maps to several controls is written once per control so an
assessor browsing one control folder sees everything for that control.
"""
import hashlib
import json
import pathlib

MANIFEST = "MANIFEST.sha256"


def record_paths(root, record):
    day = record["collected_at"][:10]
    name = f"{record['evidence_id']}.json"
    for cid in record["control_ids"]:
        yield (pathlib.Path(root) / cid / record["evidence_type"]
               / day / name)


def write_record(root, record):
    written = []
    body = json.dumps(record, indent=2, sort_keys=True) + "\n"
    for path in record_paths(root, record):
        if path.exists():
            # Evidence is write-once. An identical id means identical
            # content, so skipping is safe; anything else is an error.
            if path.read_text(encoding="utf-8") != body:
                raise FileExistsError(f"refusing to overwrite {path}")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
        written.append(path)
    return written


def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def build_manifest(root):
    root = pathlib.Path(root)
    lines = []
    for path in sorted(root.rglob("*.json")):
        rel = path.relative_to(root).as_posix()
        lines.append(f"{file_sha256(path)}  {rel}")
    text = "\n".join(lines) + ("\n" if lines else "")
    (root / MANIFEST).write_text(text, encoding="utf-8")
    return len(lines)


def verify_manifest(root):
    """Return a list of problems; an empty list means the tree matches."""
    root = pathlib.Path(root)
    problems = []
    listed = {}
    for line in (root / MANIFEST).read_text(encoding="utf-8").splitlines():
        sha, rel = line.split("  ", 1)
        listed[rel] = sha
    on_disk = {p.relative_to(root).as_posix()
               for p in root.rglob("*.json")}
    for rel, sha in sorted(listed.items()):
        if rel not in on_disk:
            problems.append(f"missing: {rel}")
        elif file_sha256(root / rel) != sha:
            problems.append(f"changed: {rel}")
    for rel in sorted(on_disk - set(listed)):
        problems.append(f"unlisted: {rel}")
    return problems


def index(root):
    """Flatten the tree into rows the gap report understands."""
    rows = []
    for path in sorted(pathlib.Path(root).rglob("*.json")):
        rec = json.loads(path.read_text(encoding="utf-8"))
        for cid in rec["control_ids"]:
            rows.append({"control_id": cid,
                         "evidence_type": rec["evidence_type"],
                         "collected_at": rec["collected_at"]})
    return rows
