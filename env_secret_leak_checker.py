"""env-secret-leak-checker: find leaked API keys, tokens and passwords in a project folder, with values masked."""
from __future__ import annotations

import argparse
import fnmatch
import json
import math
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass

__version__ = "0.1.0"

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", ".tox", ".mypy_cache",
             ".pytest_cache", ".ruff_cache", "site-packages", ".idea", ".terraform"}
BINARY_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz",
              ".7z", ".jar", ".class", ".so", ".dll", ".dylib", ".exe", ".bin", ".woff", ".woff2", ".ttf",
              ".otf", ".mp3", ".mp4", ".mov", ".pyc", ".sqlite", ".db"}
ENV_TEMPLATES = (".env.example", ".env.sample", ".env.template", ".env.dist")

# ---------------------------------------------------------------- gitignore semantics (for the .env check)
@dataclass
class Rule:
    source: str      # path of the .gitignore, relative to the repo root
    line: int
    text: str        # the line as written
    base: str        # directory the rule is relative to ("" for the root)
    negate: bool
    dir_only: bool
    regex: re.Pattern

    def matches(self, path: str, is_dir: bool) -> bool:
        if self.dir_only and not is_dir:
            return False
        if self.base:
            if not path.startswith(self.base + "/"):
                return False
            path = path[len(self.base) + 1:]
        return bool(self.regex.match(path))


def _translate(pat: str) -> str:
    """Translate one gitignore glob (no leading `!`, no trailing `/`) into a regex body."""
    out, i, n = [], 0, len(pat)
    while i < n:
        c = pat[i]
        if c == "\\" and i + 1 < n:
            out.append(re.escape(pat[i + 1]))
            i += 2
        elif pat.startswith("**", i):
            j = i
            while j < n and pat[j] == "*":
                j += 1
            starts = i == 0 or pat[i - 1] == "/"
            if starts and j == n:              # "**" or ".../**": everything below
                out.append(".+" if i else ".*")
            elif starts and pat[j] == "/":     # "**/" : zero or more directories
                out.append("(?:.*/)?")
                j += 1
            else:                              # "a**b" is just a "*"
                out.append("[^/]*")
            i = j
        elif c == "*":
            out.append("[^/]*")
            i += 1
        elif c == "?":
            out.append("[^/]")
            i += 1
        elif c == "[":
            j = i + 1
            if j < n and pat[j] in "!^":
                j += 1
            if j < n and pat[j] == "]":
                j += 1
            while j < n and pat[j] != "]":
                j += 1
            if j >= n:
                out.append(re.escape(c))
                i += 1
            else:
                body = pat[i + 1:j]
                neg = body[:1] in ("!", "^")
                body = body[1:] if neg else body
                body = body.replace("\\", "\\\\")
                out.append(f"[^{body}/]" if neg else f"[{body}]")
                i = j + 1
        else:
            out.append(re.escape(c))
            i += 1
    return "".join(out)


def parse_gitignore(text: str, source: str = ".gitignore", base: str = "") -> list[Rule]:
    rules = []
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw
        while line.endswith(" ") and not line.endswith("\\ "):
            line = line[:-1]
        if not line or line.startswith("#"):
            continue
        negate = line.startswith("!")
        body = line[1:] if negate else line
        dir_only = body.endswith("/") and not body.endswith("\\/")
        body = body.rstrip("/") if dir_only else body
        if not body:
            continue
        anchored = "/" in body
        body = body[1:] if body.startswith("/") else body
        rx = _translate(body)
        rx = f"^{rx}$" if anchored else f"^(?:.*/)?{rx}$"
        rules.append(Rule(source, no, raw.strip(), base, negate, dir_only, re.compile(rx, re.S)))
    return rules


class GitIgnore:
    """All .gitignore files of a tree, applied with git's precedence: deeper files and later lines win,
    and nothing inside an ignored directory can be re-included."""

    def __init__(self, files: dict[str, str]):
        # files: {"" : root text, "sub/dir": text of sub/dir/.gitignore}
        self.by_dir = {d: parse_gitignore(t, f"{d}/.gitignore" if d else ".gitignore", d) for d, t in files.items()}

    @classmethod
    def from_tree(cls, root: str) -> "GitIgnore":
        files = {}
        for dirpath, dirs, names in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and d != "node_modules")
            if ".gitignore" in names:
                rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
                with open(os.path.join(dirpath, ".gitignore"), encoding="utf-8", errors="replace") as fh:
                    files["" if rel == "." else rel] = fh.read()
        return cls(files)

    @property
    def rules(self) -> list[Rule]:
        return [r for d in sorted(self.by_dir, key=lambda d: (d.count("/") + bool(d), d)) for r in self.by_dir[d]]

    def _rules_for(self, path: str) -> list[Rule]:
        parts = path.split("/")[:-1]
        dirs = [""] + ["/".join(parts[:i + 1]) for i in range(len(parts))]
        return [r for d in dirs for r in self.by_dir.get(d, [])]

    def match(self, path: str, is_dir: bool = False) -> Rule | None:
        """The rule that decides `path` (last match wins), ignoring parent directories."""
        hit = None
        for r in self._rules_for(path):
            if r.matches(path, is_dir):
                hit = r
        return hit

    def is_ignored(self, path: str, is_dir: bool = False) -> bool:
        parts = path.strip("/").split("/")
        for i in range(1, len(parts)):
            r = self.match("/".join(parts[:i]), True)
            if r and not r.negate:
                return True
        r = self.match("/".join(parts), is_dir)
        return bool(r and not r.negate)


# ---------------------------------------------------------------- secret rules
# (rule id, regex with the secret in group 1, description)
PROVIDER_RULES = [
    ("aws-access-key-id", re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[A-Z0-9]{16})\b"),
     "AWS access key ID"),
    ("aws-secret-access-key", re.compile(
        r"(?i)\baws_?secret_?(?:access_?)?key[\"']?\s*(?::=|=>|=|:)\s*[\"']?([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"),
     "AWS secret access key"),
    ("github-token", re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"), "GitHub token"),
    ("github-token", re.compile(r"\b(github_pat_[A-Za-z0-9_]{22,255})\b"), "GitHub fine-grained token"),
    ("slack-token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,})"), "Slack token"),
    ("stripe-live-key", re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b"), "Stripe live secret key"),
    ("google-api-key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"), "Google API key"),
    ("private-key", re.compile(r"-----BEGIN ((?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----"), "private key block"),
    ("jwt", re.compile(r"\b(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})"), "JSON Web Token"),
    ("url-credentials", re.compile(r"\b[a-z][a-z0-9+.-]*://[^\s:/@'\"]+:([^\s@/'\"]{3,})@"),
     "password inside a connection URL"),
]
GENERIC = re.compile(
    r"(?i)\b([A-Za-z0-9_.\-]*(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key"
    r"|auth[_-]?key)s?(?:[_.\-][A-Za-z0-9_.\-]*)?)[\"']?\s*(?::=|=>|=|:)\s*"
    r"(?:\"([^\"\n]{6,})\"|'([^'\n]{6,})'|([^\s\"',;#`]{6,}))"
)
PLACEHOLDER = re.compile(
    r"(?i)example|changeme|change[-_]me|your[-_]|xxxx|placeholder|dummy|redacted|\*\*\*|<|>|^none$|^null$"
    r"|^true$|^false$|^todo|^fixme|^secret$|^password$"
)
ALLOW = re.compile(r"(?:#|//|/\*|--|;|<!--)\s*secret-ok\b")
RULE_HELP = {r[0]: r[2] for r in PROVIDER_RULES}
RULE_HELP["generic-secret"] = "password/secret/token/api_key assignment with a high-entropy value"


def entropy(s: str) -> float:
    """Shannon entropy in bits per character."""
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


def looks_fake(value: str) -> bool:
    """Placeholders (changeme, <your-key>, xxxx) and code names (module_name:func) rather than secrets."""
    if PLACEHOLDER.search(value) or value.lower() in ("pass", "passwd", "pwd", "user", "username"):
        return True
    parts = [x for x in re.split(r"[_.:/\-]", value) if x]
    return len(parts) >= 3 and all(x.isalpha() for x in parts)


def mask(value: str, rule: str) -> str:
    if rule == "private-key":
        return f"BEGIN {value}"
    return f"{value[:4]}… ({len(value)} chars)"


def scan_text(text: str, min_entropy: float = 3.0) -> list[dict]:
    """Findings for one file's text. Values are masked before they leave this function."""
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        if ALLOW.search(line):
            continue
        spans: list[tuple[int, int]] = []
        for rule, rx, _ in PROVIDER_RULES:
            for m in rx.finditer(line):
                if any(a <= m.start(1) < b for a, b in spans):
                    continue
                if rule == "url-credentials" and (looks_fake(m.group(1)) or m.group(1).startswith(("$", "{", "%"))):
                    continue
                spans.append(m.span(1))
                out.append({"line": no, "rule": rule, "masked": mask(m.group(1), rule)})
        for m in GENERIC.finditer(line):
            gi = next(i for i in (2, 3, 4) if m.group(i) is not None)
            value, start = m.group(gi), m.start(gi)
            if any(a <= start < b or start <= a < start + len(value) for a, b in spans):
                continue
            if value.startswith(("$", "%(", "{", "process.env", "os.environ", "ENV[", "env(")) or "(" in value:
                continue
            if looks_fake(value) or value.lower() == m.group(1).lower() or value.startswith("http"):
                continue
            if len(value) < 8 or entropy(value) < min_entropy:
                continue
            spans.append((start, start + len(value)))
            out.append({"line": no, "rule": "generic-secret", "masked": mask(value, "generic-secret"),
                        "key": m.group(1)})
    return sorted(out, key=lambda f: f["line"])


# ---------------------------------------------------------------- walking a project
def read_secretignore(root: str) -> list[str]:
    path = os.path.join(root, ".secretignore")
    if not os.path.isfile(path):
        return []
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [ln.strip() for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]


def secretignored(rel: str, globs: list[str]) -> bool:
    name = rel.rsplit("/", 1)[-1]
    for g in globs:
        g = g.lstrip("/")
        if g.endswith("/"):
            if rel.startswith(g) or f"/{g}" in f"/{rel}":
                return True
        elif fnmatch.fnmatchcase(rel, g) or fnmatch.fnmatchcase(name, g):
            return True
    return False


def is_env_file(name: str) -> bool:
    return (name == ".env" or name.startswith(".env.") or name.endswith(".env")) and name not in ENV_TEMPLATES


def scan(targets: list[str], max_bytes: int = 1_000_000, min_entropy: float = 3.0) -> dict:
    findings: list[dict] = []
    warnings: list[dict] = []
    skipped = Counter()
    scanned = 0

    def scan_file(path: str, shown: str) -> None:
        nonlocal scanned
        if os.path.splitext(path)[1].lower() in BINARY_EXT:
            skipped["binary"] += 1
            return
        try:
            if os.path.getsize(path) > max_bytes:
                skipped["too large"] += 1
                return
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            skipped["unreadable"] += 1
            return
        if b"\0" in data[:8192]:
            skipped["binary"] += 1
            return
        scanned += 1
        for f in scan_text(data.decode("utf-8", errors="replace"), min_entropy):
            findings.append({"file": shown, **f})

    for target in targets:
        if os.path.isfile(target):
            scan_file(target, target)
            continue
        globs = read_secretignore(target)
        gi = GitIgnore.from_tree(target)
        for dirpath, dirs, names in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS
                             and not os.path.isfile(os.path.join(dirpath, d, "pyvenv.cfg")))
            rel_dir = os.path.relpath(dirpath, target).replace(os.sep, "/")
            for name in sorted(names):
                rel = name if rel_dir == "." else f"{rel_dir}/{name}"
                if name == ".secretignore":
                    continue
                if secretignored(rel, globs):
                    skipped[".secretignore"] += 1
                    continue
                shown = rel if len(targets) == 1 else os.path.join(target, rel)
                if is_env_file(name) and not gi.is_ignored(rel):
                    warnings.append({"file": shown, "code": "env-not-ignored",
                                     "detail": "is not ignored by any .gitignore here; add .env to .gitignore "
                                               "before it gets committed"})
                scan_file(os.path.join(dirpath, name), shown)
    return {"files_scanned": scanned, "skipped": dict(skipped), "findings": findings, "warnings": warnings}


def render(rep: dict, label: str) -> str:
    sk = rep["skipped"]
    skip = ", ".join(f"{n} {why}" for why, n in sorted(sk.items())) if sk else "none"
    out = [f"{label}: scanned {rep['files_scanned']} files (skipped: {skip})"]
    if rep["findings"]:
        out.append("")
        w = max(len(f"{f['file']}:{f['line']}") for f in rep["findings"])
        for f in rep["findings"]:
            loc = f"{f['file']}:{f['line']}"
            extra = f"  ({f['key']})" if f.get("key") else ""
            out.append(f"  {loc:<{w}}  {f['rule']:<22} {f['masked']}{extra}")
    if rep["warnings"]:
        out.append("\nWarnings")
        out += [f"  {x['code']}  {x['file']} {x['detail']}" for x in rep["warnings"]]
    files = len({f["file"] for f in rep["findings"]})
    if rep["findings"]:
        out.append(f"\n{len(rep['findings'])} possible secrets in {files} files. Values are masked. "
                   "Rotate any real one: deleting it from the code does not un-leak it.")
    else:
        out.append("\nNo secrets found.")
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="env-secret-leak-checker", description=__doc__)
    p.add_argument("paths", nargs="*", default=["."], help="folders or files to scan (default: current folder)")
    p.add_argument("--max-bytes", type=int, default=1_000_000, help="skip files bigger than this (default 1 MB)")
    p.add_argument("--min-entropy", type=float, default=3.0,
                   help="bits per character a generic password/secret value needs to be reported (default 3.0)")
    p.add_argument("--list-rules", action="store_true", help="print the detection rules and exit")
    p.add_argument("--json", action="store_true")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    if a.list_rules:
        for rule, text in RULE_HELP.items():
            print(f"{rule:<24}{text}")
        return 0
    for path in a.paths:
        if not os.path.exists(path):
            print(f"env-secret-leak-checker: {path}: no such file or folder", file=sys.stderr)
            return 2
    rep = scan(a.paths, a.max_bytes, a.min_entropy)
    if a.json:
        print(json.dumps(rep, indent=2))
    else:
        print(render(rep, ", ".join(a.paths)))
    return 1 if rep["findings"] or rep["warnings"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
