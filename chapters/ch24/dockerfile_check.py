"""Small Dockerfile checks for the rules in Chapter 24.

  python dockerfile_check.py Dockerfile [...]

Rules:
  DF-01 every base image is pinned by digest (directly or via ARG)
  DF-02 the final stage sets a non-root USER
  DF-03 no ADD from a URL
  DF-04 no :latest tag
"""
import re
import sys

DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


def check(text):
    args = {}
    stages = []
    findings = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        word, _, rest = line.partition(" ")
        word = word.upper()
        if word == "ARG" and "=" in rest:
            k, v = rest.split("=", 1)
            args[k.strip()] = v.strip()
        elif word == "FROM":
            image = rest.split()[0]
            m = re.fullmatch(r"\$\{?(\w+)\}?", image)
            if m:
                image = args.get(m.group(1), image)
            stages.append({"line": n, "image": image, "user": None})
            aliases = [s.get("alias") for s in stages]
            if image in aliases:
                continue
            parts = rest.split()
            if len(parts) >= 3 and parts[1].upper() == "AS":
                stages[-1]["alias"] = parts[2]
            if image.endswith(":latest") or (":" not in image
                                             and "@" not in image):
                findings.append((n, "DF-04", f"unpinned tag: {image}"))
            if not DIGEST.search(image):
                findings.append((n, "DF-01", f"not pinned by digest: "
                                 f"{image}"))
        elif word == "USER" and stages:
            stages[-1]["user"] = rest.strip()
        elif word == "ADD" and re.search(r"https?://", rest):
            findings.append((n, "DF-03", "ADD from URL"))
    if stages:
        user = stages[-1]["user"]
        if user is None or user.split(":")[0] in ("root", "0"):
            findings.append((stages[-1]["line"], "DF-02",
                             "final stage runs as root"))
    return findings


def main(paths):
    bad = 0
    for p in paths:
        with open(p, encoding="utf-8") as fh:
            for line, rule, msg in check(fh.read()):
                print(f"{p}:{line}: {rule} {msg}")
                bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
