"""Offline entry point for a private archive review."""
import argparse
import json
import os
import platform
import sys
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from auditkit.analysis import analyze
from auditkit.scan import LIMITS, digest, save, scan
from auditkit.validation import compare_csv, rehash_nested, require, validate


def stamp(path):
    s = path.stat()
    return dict(size=s.st_size, mtime_ns=s.st_mtime_ns, ctime_ns=s.st_ctime_ns,
                device=s.st_dev, inode=s.st_ino, birth_ns=getattr(s, "st_birthtime_ns", None))


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def inspect_source(source, output, baselines=None, repeat=False, sample=False):
    """Write only to a newly created private directory outside the code tree."""
    baselines = baselines or {}
    source = Path(source).expanduser().resolve(strict=True)
    output = Path(output).expanduser().absolute()
    files = {k: Path(v).expanduser().resolve(strict=True) for k, v in baselines.items()}
    require(all(p.is_file() for p in (source, *files.values())), "inputs must be regular files")
    require(not output.is_symlink() and not output.resolve().is_relative_to(ROOT),
            "choose a fresh output directory outside the code tree")
    require(not source.is_relative_to(ROOT) and all(not p.is_relative_to(ROOT) for p in files.values()),
            "keep inputs outside the code tree")
    output.mkdir(mode=0o700, exist_ok=False)
    started = timestamp()
    before = stamp(source)
    prior = {k: digest(p) for k, p in files.items()}
    with tempfile.TemporaryDirectory(dir=output) as tmp:
        result = scan(source, tmp)
        validate(result)
        if repeat:
            require(scan(source, tmp) == result, "repeat inspection changed")
        checked = rehash_nested(source, result, tmp) if sample else []
    differences = {}
    for kind, path in files.items():
        if kind == "checksum":
            with path.open(encoding="ascii") as f:
                first = f.readline(4096).split()
            differences[kind] = [] if first and first[0].lower() == result["archive_sha256"] else [
                {"error": "archive digest mismatch"}]
        else:
            differences[kind] = compare_csv(path, kind, result)
    require(before == stamp(source), "source metadata changed")
    require(prior == {k: digest(p) for k, p in files.items()}, "comparison file changed")
    relations = analyze(result)
    incomplete = (relations["combined"]["files"] != relations["combined"]["verified"]
                  or bool(result["errors"] or relations["skipped"] or any(differences.values())))
    run = dict(started_utc=started, finished_utc=timestamp(), python=platform.python_version(),
               limits=LIMITS, source_stat=before, archive_sha256=result["archive_sha256"],
               comparison_sha256=prior, differences=differences, passes=2 if repeat else 1,
               sample_requested=sample, nested_rehashed=checked, requires_review=incomplete,
               warning_rows=len(relations["warnings"]))
    artifacts = {"inventory.json": result, "relationships.json": relations, "run.json": run}
    checks = {}
    for name, content in artifacts.items():
        path = output / name
        save(path, content)
        with path.open(encoding="utf8") as f:
            reopened = json.load(f)
        if name == "inventory.json":
            validate(reopened)
        else:
            require(reopened == content, "result round trip failed")
        del reopened
        checks[name] = digest(path)
    with (output / "SHA256SUMS.txt").open("x", encoding="ascii") as f:
        for name, h in checks.items():
            f.write(f"{h}  {name}\n")
    for name, h in checks.items():
        require(h == digest(output / name), "output verification failed")
    return run


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", nargs="?", type=Path)
    parser.add_argument("--output", type=Path, help="new private directory outside this tree")
    parser.add_argument("--repeat", action="store_true", help="compare two full reads")
    parser.add_argument("--sample", action="store_true", help="rehash selected nested files")
    parser.add_argument("--demo", action="store_true", help="exercise synthetic inputs in temporary storage")
    kinds = ("checksum", "manifest", "members", "duplicates")
    for kind in kinds:
        parser.add_argument("--" + kind, type=Path, help="optional external " + kind + " baseline")
    args = parser.parse_args()
    prior = {k: getattr(args, k) for k in kinds if getattr(args, k) is not None}
    if args.demo:
        if args.archive or args.output or prior:
            parser.error("demo does not take file paths")
        from tests.fixtures import synthetic_archive
        with tempfile.TemporaryDirectory() as work:
            source, out = Path(work) / "demo.zip", Path(work) / "private"
            source.write_bytes(synthetic_archive())
            result = inspect_source(source, out, repeat=args.repeat, sample=args.sample)
            summary = json.loads((out / "relationships.json").read_text())
            print("Synthetic run", summary["combined"])
    else:
        if not args.archive or not args.output:
            parser.error("supply ARCHIVE and --output, or use --demo")
        result = inspect_source(args.archive, args.output, prior, args.repeat, args.sample)
    print("Warning rows", result["warning_rows"])
    if result["requires_review"]:
        print("Review discrepancies or incomplete stages in private results.")
        return 2
    print("Completed. Review format warnings separately.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print("Inspection stopped.", type(exc).__name__, file=sys.stderr)
        if isinstance(exc, ValueError) and type(exc) is ValueError:
            print(str(exc), file=sys.stderr)
        sys.exit(1)

