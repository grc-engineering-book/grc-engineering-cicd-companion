"""Package one control's evidence for an assessor.

The zip contains the evidence files for the period, an index.csv, a
MANIFEST.sha256 covering every file in the package, and a README with
verification steps.
"""
import csv
import hashlib
import io
import json
import pathlib
import zipfile

from . import envelope, store

README = """Evidence package: {control}, {start} to {end}

Files: {count} evidence records in {control}/.
index.csv lists each record with its collection time, source run and
payload hash.

To verify the package:
  1. sha256sum --check MANIFEST.sha256
     Every line must report OK.
  2. For any record, recompute the payload hash:
     python -c "import json,hashlib,sys; r=json.load(open(sys.argv[1]));
       print(hashlib.sha256(json.dumps(r['payload'],sort_keys=True,
       separators=(',',':'),ensure_ascii=False).encode()).hexdigest()
       == r['payload_sha256'])" FILE
  3. Compare any file's hash with the object version stored in the
     evidence bucket under the same key.
"""


def select(root, control, start, end):
    base = pathlib.Path(root) / control
    out = []
    for path in sorted(base.rglob("*.json")):
        day = path.parent.name
        if start <= day <= end:
            out.append(path)
    return out


def export(root, control, start, end, out_zip):
    root = pathlib.Path(root)
    files = select(root, control, start, end)
    rows, manifest = [], []
    with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED) as z:
        for path in files:
            rel = path.relative_to(root).as_posix()
            data = path.read_bytes()
            rec = json.loads(data)
            if not envelope.verify_record(rec):
                raise ValueError(f"payload hash mismatch: {rel}")
            z.writestr(rel, data)
            manifest.append(f"{store.file_sha256(path)}  {rel}")
            rows.append({"evidence_id": rec["evidence_id"],
                         "evidence_type": rec["evidence_type"],
                         "collected_at": rec["collected_at"],
                         "collector": rec["collector"],
                         "run_id": rec["source"].get("run_id"),
                         "payload_sha256": rec["payload_sha256"],
                         "file": rel})
        buf = io.StringIO()
        w = csv.DictWriter(buf, fieldnames=list(rows[0]) if rows else
                           ["evidence_id"])
        w.writeheader()
        w.writerows(rows)
        z.writestr("index.csv", buf.getvalue())
        z.writestr("README.txt", README.format(
            control=control, start=start, end=end, count=len(files)))
        for name in ("index.csv", "README.txt"):
            digest = hashlib.sha256(z.read(name)).hexdigest()
            manifest.append(f"{digest}  {name}")
        z.writestr("MANIFEST.sha256", "\n".join(sorted(
            manifest, key=lambda l: l.split("  ", 1)[1])) + "\n")
    return len(files)
