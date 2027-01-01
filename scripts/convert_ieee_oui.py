#!/usr/bin/env python3
# Merges the IEEE Registration Authority's public lists into the sorted `prefix<TAB>vendor` table OUIDataset.parse reads.
# Blocks are 24 bits (MA-L, CID), 28 bits (MA-M) or 36 bits (MA-S, IAB). A prefix that left the lists keeps its name, because devices
# with it are still in use. Standard library only, no network access.
#
#   for p in oui/oui cid/cid oui28/mam oui36/oui36 iab/iab; do
#     curl -sf -A "oui-table-generator/1.0" -o "$(basename $p).csv" "https://standards-oui.ieee.org/$p.csv"; done
#   python3 scripts/convert_ieee_oui.py <folder with the five files> mDNSShark/Resources/oui-database.txt
import csv
import html
import os
import re
import sys

# File, registry, hex digits of a prefix, and the fewest prefixes it may yield, so a truncated or wrong download is refused.
# A later list wins a collision.
LISTS = [("cid.csv", "CID", 6, 150), ("oui.csv", "MA-L", 6, 30000), ("mam.csv", "MA-M", 7, 5000), ("iab.csv", "IAB", 9, 4000), ("oui36.csv", "MA-S", 9, 6000)]

def read_registry(src_path, registry, digits, minimum):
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
            if len(prefix) != digits or not all(c in "0123456789abcdef" for c in prefix):
                continue
            vendor = re.sub(r"\s+", " ", html.unescape(row[2])).strip()
            if vendor and prefix not in table:
                table[prefix] = vendor
    if len(table) < minimum:
        sys.exit(f"{src_path}: only {len(table)} {registry} prefixes, refusing to write")
    return table

def convert(folder, dst_path):
    table, counts = {}, []
    if os.path.exists(dst_path):
        with open(dst_path, encoding="utf-8") as old:
            table = dict(line.rstrip("\n").split("\t", 1) for line in old if "\t" in line)
    before = set(table)
    for name, registry, digits, minimum in LISTS:
        rows = read_registry(os.path.join(folder, name), registry, digits, minimum)
        before -= rows.keys()
        table.update(rows)
        counts.append(f"{len(rows)} {registry}")
    with open(dst_path, "w", encoding="utf-8") as dst:
        for prefix in sorted(table):
            dst.write(f"{prefix}\t{table[prefix]}\n")
    print(f"oui-database.txt: {len(table)} rows ({', '.join(counts)}, {len(before)} kept from earlier lists)")

if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit("usage: convert_ieee_oui.py <folder with the IEEE lists> <dst oui-database.txt>")
    convert(sys.argv[1], sys.argv[2])
