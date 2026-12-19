"""Dynamic checks against observed records and optional, separately supplied CSVs."""
import csv
import hashlib
import re
from collections import Counter
from pathlib import Path

from .scan import LIMITS, archive, check, view


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate(result):
    parents = {"ROOT": result["archive_sha256"]}
    for r in result["rows"]:
        oid, parent = r["oid"], r["parent"]
        expected = ("" if parent == "ROOT" else parent + ".") + str(r["index"])
        require(oid == expected and oid not in parents, "invalid occurrence")
        require(parent in parents and parents[parent] == r["parent_sha256"], "invalid parent")
        require(len(r["chain"]) == r["depth"] + 1 == oid.count(".") + 1, "invalid depth")
        if r["status"] == "verified":
            require(re.fullmatch(r"[a-f0-9]{64}", r["sha256"]), "missing file digest")
            require(r["crc_read"] == r["crc"] and r["size_read"] == r["size"], "stream mismatch")
        else:
            require(not r["sha256"], "digest on unread occurrence")
        parents[oid] = r["sha256"]
    for f in result["flows"].values():
        if "start" in f:
            require(re.fullmatch(r"[a-f0-9]{64}", f["data_sha256"]), "missing data digest")


def rehash_nested(source, result, temp, limit=32):
    """Check the first verified child of each distinct direct ZIP with a fresh stream."""
    children = {}
    for row in result["rows"]:
        if row["depth"] == 1 and row["status"] == "verified":
            children.setdefault(row["parent"], row)
    budget = dict(entries=LIMITS["total_entries"], bytes=LIMITS["expanded_bytes"])
    checks = []
    seen = set()
    with source.open("rb") as fp, archive(fp, budget) as outer:
        for top in result["rows"]:
            child = children.get(top["oid"])
            if child is None or top["sha256"] in seen:
                continue
            if len(checks) >= limit:
                break
            member = outer.filelist[top["index"] - 1]
            check(member, budget)
            with view(outer, member, temp) as data, archive(data, budget) as inner:
                entry = inner.filelist[child["index"] - 1]
                check(entry, budget)
                with inner.open(entry) as f:
                    h = hashlib.file_digest(f, "sha256").hexdigest()
                require(h == child["sha256"], "nested rehash mismatch")
            checks.append(child["oid"])
            seen.add(top["sha256"])
    return checks


def compare_csv(path, kind, result):
    """Compare required fields by outer ordinal. Keep malformed rows visible."""
    columns = {
        "members": ("path", "expected_bytes", "bytes_read", "expected_crc32",
                    "computed_crc32", "sha256", "status"),
        "manifest": ("path", "size_bytes", "compressed_bytes", "crc32", "zip_timestamp"),
        "duplicates": ("path", "size_bytes", "crc32", "sha256", "group_count"),
    }[kind]
    outer = [r for r in result["rows"] if r["depth"] == 0]
    frequency = Counter(r["sha256"] for r in outer if r["sha256"])
    wanted = {r["oid"]: r for r in outer
              if kind != "duplicates" or frequency[r["sha256"]] > 1}
    errors = []
    seen = set()
    with Path(path).open(encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        header = reader.fieldnames or []
        require(len(set(header)) == len(header) and
                {"member_id", *columns}.issubset(header), "invalid " + kind + " schema")
        for row in reader:
            oid = row["member_id"]
            if oid in seen or oid not in wanted or None in row or None in row.values():
                errors.append(dict(oid=oid, error="duplicate, unexpected or malformed row"))
                continue
            seen.add(oid)
            r = wanted[oid]
            if row.get("path_prefixed", "").lower() == "true" and row["path"].startswith("'"):
                row["path"] = row["path"][1:]
            values = dict(path=r["path"], expected_bytes=str(r["size"]), size_bytes=str(r["size"]),
                          bytes_read=str(r.get("size_read", "")), compressed_bytes=str(r["packed"]),
                          expected_crc32=r["crc"], crc32=r["crc"], zip_timestamp=r["zip_time"],
                          computed_crc32=r.get("crc_read", ""), sha256=r["sha256"],
                          group_count=str(frequency[r["sha256"]]),
                          status="PASS" if r["status"] == "verified" else "FAIL")
            for name in columns:
                previous = row[name]
                if name.endswith("crc32"):
                    previous = previous.lower().removeprefix("0x")
                if name == "sha256":
                    previous = previous.lower()
                if previous != values[name]:
                    errors.append(dict(oid=oid, field=name, previous=previous, current=values[name]))
    errors.extend(dict(oid=i, error="missing row") for i in wanted if i not in seen)
    return errors

