#!/usr/bin/env python3
# Merges the IEEE Registration Authority's public MA-L and CID lists into the sorted `prefix<TAB>vendor` table OUIDataset.parse reads (24-bit prefixes only, MA-L wins a collision). Standard library only, no network access.
#
#   curl -A "oui-table-generator/1.0" -o oui.csv https://standards-oui.ieee.org/oui/oui.csv
#   curl -A "oui-table-generator/1.0" -o cid.csv https://standards-oui.ieee.org/cid/cid.csv
#   python3 scripts/convert_ieee_oui.py oui.csv cid.csv mDNSShark/Resources/oui-database.txt
import csv
import html
import re
import sys

# Fewest prefixes each list may yield, so a truncated or wrong download is refused.
MINIMUM = {"MA-L": 30000, "CID": 150}

def read_registry(src_path: str, registry: str) -> dict:
    table = {}
    with open(src_path, encoding="utf-8", newline="") as src:
        rows = csv.reader(src)
        header = next(rows, [])
        if header[:3] != ["Registry", "Assignment", "Organization Name"]:
            sys.exit(f"{src_path}: unexpected header: {header!r}")
        for row in rows:
            if len(row) < 3 or row[0] != registry:
                continue
            prefix = row[1].strip().lower()
            if len(prefix) != 6 or not all(c in "0123456789abcdef" for c in prefix):
                continue
            vendor = re.sub(r"\s+", " ", html.unescape(row[2])).strip()
            if vendor and prefix not in table:
                table[prefix] = vendor
    if len(table) < MINIMUM[registry]:
        sys.exit(f"{src_path}: only {len(table)} {registry} prefixes, refusing to write")
    return table

def convert(oui_path: str, cid_path: str, dst_path: str) -> None:
    mal = read_registry(oui_path, "MA-L")
    cid = read_registry(cid_path, "CID")
    table = {**cid, **mal}
    with open(dst_path, "w", encoding="utf-8") as dst:
        for prefix in sorted(table):
            dst.write(f"{prefix}\t{table[prefix]}\n")
    print(f"Wrote {len(table)} entries to {dst_path} ({len(mal)} MA-L, {len(cid)} CID, {len(mal.keys() & cid.keys())} in both)")

if __name__ == "__main__":
    if len(sys.argv) != 4:
        print("usage: convert_ieee_oui.py <src oui.csv> <src cid.csv> <dst oui-database.txt>")
        sys.exit(1)
    convert(sys.argv[1], sys.argv[2], sys.argv[3])
