#!/usr/bin/env python3
"""Regenerate mDNSShark/Resources/fcc_grantees.txt.

One "grantee code<TAB>company name" line per FCC grantee registration, from the
FCC's public domain dataset on opendata.fcc.gov (last updated by the FCC in March 2021).

Run from the repo root:
    python3 scripts/update_fcc_grantees.py
"""
import html
import json
import urllib.request
from pathlib import Path

URL = (
    "https://opendata.fcc.gov/resource/3b3k-34jp.json"
    "?$select=grantee_code,grantee_name&$limit=200000"
)
OUTPUT = (
    Path(__file__).resolve().parent.parent
    / "mDNSShark"
    / "Resources"
    / "fcc_grantees.txt"
)


def main() -> int:
    with urllib.request.urlopen(URL, timeout=120) as response:
        rows = json.loads(response.read())

    names = {}
    for row in rows:
        code = row.get("grantee_code", "").strip().upper()
        name = " ".join(html.unescape(row.get("grantee_name", "")).split())
        if code and name:
            names[code] = name
    if len(names) < 40000:
        raise SystemExit(f"Only {len(names)} grantees; refusing to overwrite {OUTPUT}")

    OUTPUT.write_text(
        "".join(f"{code}\t{names[code]}\n" for code in sorted(names)), encoding="utf-8"
    )
    print(f"Wrote {len(names)} grantees to {OUTPUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
