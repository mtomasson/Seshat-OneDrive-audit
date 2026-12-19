"""Read-only preflight of the proposed public tree. Never prints matched text."""
import ast
import json
from pathlib import Path
import re
import stat
import sys

FILES = {
    ".gitignore", "README.md", "review.ipynb", "check_package.py", "run.py",
    "auditkit/__init__.py", "auditkit/scan.py", "auditkit/analysis.py",
    "auditkit/structures.py", "auditkit/validation.py", "tests/__init__.py",
    "tests/fixtures.py", "tests/test_audit.py", "tests/test_package.py",
}
DIRECTORIES = {"tests", "auditkit"}

# These are warning heuristics. A clean run still requires human review.
RULES = {
    "local path": r"(?i)(?:[/\\](?:users|home|volumes|private|tmp)[/\\]|(?<![a-z0-9_])[a-z]:[\\/]|file:[/]{2}|~[/\\])",
    "email": r"(?i)\b[\w.%+-]+@[\w.-]+\.[a-z]{2,}\b",
    "key material": r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    "token pattern": r"(?:gh[pousr]_|github_pat_|sk-[a-z]+-|AKIA|ASIA|xox[baprs]-)[a-zA-Z0-9_-]{12,}",
    "credential": r"""(?i)\b(?:user(?:name)?|pass(?:word|wd)|token|secret|api[_-]?key|access[_-]?key)\s*[:=]\s*["'][^"'\n]{3,}["']""",
    "URL credentials": r"\w+://[^/\s]+:[^/\s]+@",
    "digest or opaque value": r"(?i)(?<![a-z0-9])(?:[a-f0-9]{32,}|[a-z0-9+/=_-]{85,})(?![a-z0-9])",
    "unique identifier": r"(?i)\b[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\b",
    "dated artifact": r"\b(?:19|20)\d\d[-_]?\d\d[-_]?\d\d(?:T\d{6}Z)?\b",
    "embedded payload": r"(?i)data:[\w.+/-]+;base64,",
}


def text_flags(text):
    flags = [name for name, pattern in RULES.items() if re.search(pattern, text)]
    if any(ord(c) < 32 and c not in "\n\t\r" for c in text):
        flags.append("control bytes")
    return flags


def notebook_flags(nb):
    if set(nb) != {"cells", "metadata", "nbformat", "nbformat_minor"}:
        return ["unexpected notebook fields"]
    metadata = {"kernelspec": {"display_name": "Python 3", "language": "python", "name": "python3"},
                "language_info": {"name": "python"}}
    if nb["metadata"] != metadata or (nb["nbformat"], nb["nbformat_minor"]) != (4, 5):
        return ["notebook metadata"]
    codes = 0
    ids = set()
    flags = []
    for c in nb["cells"]:
        allowed = {"cell_type", "source", "metadata", "id"}
        if c["cell_type"] == "code":
            codes += 1
            allowed.update(("execution_count", "outputs"))
            if c.get("execution_count", 0) is not None or c.get("outputs") != []:
                flags.append("executed code")
            ast.parse("".join(c["source"]))
        elif c["cell_type"] != "markdown":
            flags.append("unknown cell type")
        if set(c) != allowed or c["metadata"] or c["id"] in ids:
            flags.append("cell metadata or attachment")
        ids.add(c["id"])
        flags.extend(text_flags("".join(c["source"])))
    if codes != 2:
        flags.append("unexpected code cell count")
    return flags


def check_tree(root):
    found = set()
    warnings = []

    def visit(folder):
        for path in folder.iterdir():
            name = path.relative_to(root).as_posix()
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode) and name in DIRECTORIES:
                visit(path)
                continue
            if name not in FILES or not stat.S_ISREG(mode) or path.stat().st_nlink != 1:
                warnings.append("unexpected entry, link or special file")
                continue
            found.add(name)
            if path.stat().st_size > 128 * 1024:
                warnings.append(name + " exceeds review size")
                continue
            try:
                text = path.read_text(encoding="utf8")
                flags = text_flags(text)
                if name.endswith(".py"):
                    ast.parse(text)
                if name.endswith(".ipynb"):
                    flags.extend(notebook_flags(json.loads(text)))
                if name == ".gitignore":
                    lines = [x for x in text.splitlines() if x and not x.startswith("#")]
                    expected = {"!/" + f for f in FILES} | {"!/" + d + "/" for d in DIRECTORIES}
                    if lines[:1] != ["*"] or set(lines[1:]) != expected:
                        flags.append("unexpected allowlist")
                warnings.extend(name + " " + flag for flag in set(flags))
            except (SyntaxError, ValueError, KeyError, TypeError, UnicodeError):
                warnings.append(name + " invalid text or structure")

    visit(root)
    warnings.extend(name + " missing" for name in FILES - found)
    return sorted(warnings)


if __name__ == "__main__":
    problems = check_tree(Path(__file__).resolve().parent)
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        sys.exit(1)
    print(f"Preflight passed for {len(FILES)} expected files. Review content manually too.")

