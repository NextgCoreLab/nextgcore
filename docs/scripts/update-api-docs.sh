#!/bin/bash
# update-api-docs.sh — Generates api-index.json from OpenAPI specs in docs/openapi/
# Usage: cd nextgcore && bash docs/scripts/update-api-docs.sh
#
# Each entry has the title of the file's `info` and the first sentence of its
# description. A file without one of them ends the script with an error. Only the
# standard library of Python: pages.yml installs nothing for it.

set -euo pipefail

DOCS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

python3 -I - "$DOCS_DIR" <<'PY'
import json
import pathlib
import re
import sys

docs = pathlib.Path(sys.argv[1])


def info(path):
    """The one-level `info` mapping: plain, quoted and block scalars."""
    text = path.read_text(encoding="utf-8")
    block = re.search(r"^info:\n((?:[ ]+.*\n|\n)+)", text, re.M)
    if not block:
        sys.exit(f"{path.name}: no info")
    out = {}
    for key, first, more in re.findall(
        r"^  (\w+):[ ]*(.*)\n((?:[ ]{3,}.*\n|\n)*)", block.group(1), re.M
    ):
        if re.fullmatch(r"[|>][+-]?", first):
            first = ""
        value = " ".join(f"{first}\n{more}".split())
        if value[:1] == "'" == value[-1:]:
            value = value[1:-1].replace("''", "'")
        elif value[:1] == '"' == value[-1:]:
            value = json.loads(value)
        out[key] = value
    return out


entries = []
for spec in sorted((docs / "openapi").glob("*.yaml")):
    fields = info(spec)
    for key in ("title", "description"):
        if not fields.get(key):
            sys.exit(f"{spec.name}: info has no {key}")
    sentence = re.split(r"(?<=\.)\s", fields["description"])[0].rstrip(".") + "."
    entries.append(
        {"name": fields["title"], "file": f"openapi/{spec.name}", "description": sentence}
    )
if not entries:
    sys.exit(f"no specs in {docs / 'openapi'}")

lines = ",\n".join("  " + json.dumps(e, ensure_ascii=False) for e in entries)
out = docs / "api-index.json"
out.write_text(f"[\n{lines}\n]\n", encoding="utf-8")
print(f"Generated {out} with {len(entries)} specs.")
PY
