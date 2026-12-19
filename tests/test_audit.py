"""Offline behavior, parser limits and repeatability on generated inputs."""
import csv
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from auditkit.analysis import analyze, version_evidence
from auditkit.scan import LIMITS, check, fcs_header, scan, stream, warning
from auditkit.structures import describe, owner, xml
from auditkit.validation import compare_csv, validate
from run import inspect_source
from tests.fixtures import fcs, make_zip, synthetic_archive


class Audit(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.tmp = Path(temp.name)
        self.source = self.tmp / "fixture.zip"
        self.output = self.tmp / "new"

    def inspect(self, contents):
        self.source.write_bytes(contents)
        result = scan(self.source, self.tmp)
        validate(result)
        return result

    def test_demo_links(self):
        data = synthetic_archive()
        result = self.inspect(data)
        self.assertFalse(result["errors"])
        self.assertEqual(result, scan(self.source, self.tmp))
        self.assertEqual(data, self.source.read_bytes())
        stats = analyze(result)
        self.assertEqual(stats["fcs_occurrences"], 3)
        self.assertEqual(stats["fcs_unique"], 2)
        self.assertEqual(stats["distinct_data"], 1)
        self.assertEqual(stats["workspace_references"][0]["method"], "guid")
        self.assertTrue(stats["project_comparisons"][0]["strict_extension"])
        self.assertEqual(stats["combined"]["files"], 8)
        self.assertEqual(stats["outer"]["extra_copies"], 1)
        self.assertEqual(len(stats["event_matches"]), 1)
        self.assertEqual(next(iter(stats["event_matches"].values()))["oids"], ["1.1", "2.1", "3"])
        self.assertTrue(any(p["same_container"] for p in stats["container_overlap"]))

    def test_same_name_and_unsafe_path(self):
        nested = make_zip([("item", b"a"), ("item", b"b"), ("../escape", b"a")])
        result = self.inspect(make_zip([("bundle.zip", nested), ("again.zip", nested)]))
        self.assertEqual([x["oid"] for x in result["rows"]],
                         ["1", "1.1", "1.2", "1.3", "2", "2.1", "2.2", "2.3"])
        self.assertIn("duplicate_path", result["rows"][1]["warnings"])
        self.assertIn("unsafe_path", result["rows"][3]["warnings"])
        self.assertIn("item", analyze(result)["same_name_different_content"])
        self.assertEqual(list(self.tmp.iterdir()), [self.source])

    def test_repackaged(self):
        a, b = make_zip([("a", b"x")]), make_zip([("b", b"x")])
        report = analyze(self.inspect(make_zip([("one", a), ("two", b)])))
        self.assertTrue(any(r["possible_repack"] for r in report["container_overlap"]))

    def test_broken_entry_does_not_stop_sibling(self):
        data = make_zip([("bad", b"flipme"), ("child", b"PK\x03\x04bad"), ("ok", b"ok")])
        result = self.inspect(data.replace(b"flipme", b"flipped"[:6], 1))
        self.assertEqual(len(result["errors"]), 2)
        self.assertEqual(result["rows"][0]["status"], "unread")
        self.assertEqual(result["rows"][2]["status"], "verified")

    def test_archive_limits(self):
        item = zipfile.ZipInfo("../outside")
        self.assertIn("unsafe_path", warning(item))
        for flags, codec, size in [(1, 0, 1), (0, 9, 1), (0, 8, 600), (0, 8, 3*2**30)]:
            item.flag_bits, item.compress_type = flags, codec
            item.file_size, item.compress_size = size, 1
            with self.assertRaises(ValueError):
                check(item, {"bytes": 2**34})
        with patch.dict(LIMITS, {"depth": 0}):
            data = self.inspect(make_zip([("a", make_zip([("b", b"c")]))]))
            self.assertIn("container_depth_limit", data["rows"][0]["warnings"])

    def test_fcs_inclusive_range_and_escaping(self):
        for alt in (True, False):
            data = fcs("a", alt, event_count=300000)
            with zipfile.ZipFile(io.BytesIO(make_zip([("s.fcs", data)]))) as z:
                payload, meta, _ = stream(z, z.filelist[0])
            self.assertEqual(meta["method"], "TEXT" if alt else "HEADER+TEXT")
            self.assertEqual(meta["kw"]["$FIL"], "a|b.fcs")
            self.assertEqual(meta["data_sha256"], hashlib.sha256(data[256:-7]).hexdigest())
            self.assertNotEqual(meta["data_sha256"], payload["sha256"])

    def test_conflicts_are_not_hashed(self):
        raw = fcs().replace(b"|263|", b"|262|")
        self.assertNotIn("start", fcs_header(raw, len(raw)))
        self.assertNotIn("start", fcs_header(fcs(), 258))

    def test_xml_entities_rejected(self):
        with self.assertRaises(ValueError):
            xml(b'<!DOCTYPE t [<!ENTITY a "x">]><t>&a;</t>')

    def test_sidecars(self):
        raw = struct.pack(">II16sHIII", 0x51607, 0x20000, b"", 1, 9, 38, 1) + b"x"
        self.assertTrue(describe(raw, "AppleDouble")["bounds_valid"])
        item = (b"\x01X".ljust(55) + b"\x01\x00X\x00").ljust(165)
        self.assertTrue(owner(item))
        self.assertFalse(owner(bytes(165)))
        result = self.inspect(make_zip([("._file", raw), ("file", b"other")]))
        self.assertEqual(analyze(result)["sidecars"][0]["candidates"], ["2"])

    def test_weak_history_is_not_an_extension(self):
        a = {"project": "a", "history": ["first"]}
        b = {"project": "a", "history": ["other", "next"]}
        self.assertFalse(version_evidence(a, b)["strict_extension"])
        self.assertFalse(version_evidence(a, dict(b, project="b")))

    def test_baselines_and_mismatch(self):
        raw = self.inspect(make_zip([("a", b"abc"), ("b", b"abc")]))
        table = self.tmp / "prior.csv"
        for kind in ("members", "duplicates", "manifest"):
            def write(change=False):
                with table.open("w", newline="") as f:
                    w = csv.writer(f)
                    w.writerow("member_id path expected_bytes bytes_read expected_crc32 computed_crc32 sha256 status size_bytes compressed_bytes crc32 zip_timestamp group_count".split())
                    for row in raw["rows"]:
                        crc = "0x" + row["crc"].upper()
                        w.writerow([row["oid"], row["path"] if not change else "different", 3, 3,
                                    crc, crc, row["sha256"], "PASS", 3, 3, crc, row["zip_time"], 2])
            write()
            self.assertFalse(compare_csv(table, kind, raw))
            write(True)
            self.assertEqual(len(compare_csv(table, kind, raw)), 2)

    def test_output_and_integrity(self):
        self.source.write_bytes(synthetic_archive())
        baseline = self.tmp / "checksum.txt"
        baseline.write_text(hashlib.sha256(self.source.read_bytes()).hexdigest())
        result = inspect_source(self.source, self.output, {"checksum": baseline}, True, True)
        self.assertFalse(result["requires_review"])
        self.assertEqual(result["nested_rehashed"], ["1.1"])
        for line in (self.output / "SHA256SUMS.txt").read_text().splitlines():
            h, name = line.split("  ")
            self.assertEqual(h, hashlib.sha256((self.output / name).read_bytes()).hexdigest())
        with self.assertRaises(FileExistsError):
            inspect_source(self.source, self.output)
        with self.assertRaises(ValueError):
            inspect_source(self.source, ROOT / "must-never-be-written")

    def test_cli(self):
        code = [sys.executable, "-IB", str(ROOT / "run.py")]
        run = subprocess.run(code + ["--demo", "--sample", "--repeat"], cwd=self.tmp,
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.source.write_bytes(synthetic_archive())
        prior = self.tmp / "mismatch.txt"
        prior.write_text("invalid")
        run = subprocess.run(code + [self.source, "--output", self.output, "--checksum", prior],
                             cwd=self.tmp, capture_output=True)
        self.assertEqual(run.returncode, 2)
        self.assertTrue(json.loads((self.output / "run.json").read_text())["differences"]["checksum"])


if __name__ == "__main__":
    unittest.main()

