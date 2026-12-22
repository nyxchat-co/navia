"""Implementation of scripts/gen-third-party-notices.sh; run it through that script."""

import difflib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
NOTICES = os.path.join(ROOT, "THIRD_PARTY_NOTICES.md")
GO_DIR = os.path.join(ROOT, "go-pt")
GO_LICENSES = os.path.join(GO_DIR, "LICENSES.md")
GO_TEXTS = os.path.join(GO_DIR, "LICENSE-TEXTS.txt")

DESKTOP = [
    "aarch64-apple-darwin", "x86_64-apple-darwin", "x86_64-pc-windows-msvc",
    "x86_64-unknown-linux-gnu", "aarch64-unknown-linux-gnu",
]
PHONES = ["aarch64-linux-android", "aarch64-apple-ios"]
# The manifests and the targets each is built for (scripts/build-for-desktop.sh builds the desktop ones). rust-call needs
# its patched crates unpacked first (rust-call/scripts/vendor.sh --crates-only).
BUILDS = [
    ("rust/navia-core/Cargo.toml", PHONES + DESKTOP),
    ("rust-tor/Cargo.toml", PHONES + DESKTOP),
    ("rust-call/Cargo.toml", DESKTOP),
]

LICENCE_FILE = re.compile(r"^(licen[cs]e|copying|unlicense)", re.I)
NOTICE_FILE = re.compile(r"^(licen[cs]e|copying|notice|patents)", re.I)
COPYRIGHT = re.compile(r"^\W*copyright\b(?!\s+(license|owner|notice|holder|statement|law|interest))", re.I)
PLACEHOLDER = re.compile(r"[\[{<]?(yyyy|name of copyright owner|fullname)[\]}>]?", re.I)


# Crates that give a licence-file instead of an SPDX field: the licence is read from the file.
LICENCE_FILE_ONLY = {"sshkeys": "BSD-2-Clause"}


def run(cmd, cwd):
    done = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    if done.returncode != 0:
        sys.exit("ERROR: {} failed:\n{}".format(" ".join(cmd), done.stderr.strip()))
    return done.stdout


def read(path):
    with open(path, encoding="utf-8", errors="replace") as f:
        return f.read()


def table_cell(text):
    return text.replace("|", "\\|").strip()


def copyright_of(pkg_dir, authors):
    lines = []
    for name in sorted(os.listdir(pkg_dir)):
        path = os.path.join(pkg_dir, name)
        if not (LICENCE_FILE.match(name) and os.path.isfile(path)):
            continue
        for line in read(path).splitlines():
            line = re.sub(r"\s+", " ", re.sub(r"\s*<[^>]*@[^>]*>", "", line.strip())).strip()
            if (COPYRIGHT.match(line) and re.search(r"\d|\(c\)|©", line, re.I)
                    and not PLACEHOLDER.search(line) and line not in lines):
                lines.append(line)
    if lines:
        return "; ".join(lines[:2])
    names = [re.sub(r"\s*<[^>]*>", "", a).strip() for a in authors]
    return "Authors: " + ", ".join(n for n in names if n) if any(names) else ""


def rust_packages():
    found = {}
    for manifest, targets in BUILDS:
        for target in targets:
            meta = json.loads(run(
                ["cargo", "metadata", "--locked", "--format-version", "1",
                 "--filter-platform", target, "--manifest-path", manifest], ROOT))
            packages = {p["id"]: p for p in meta["packages"]}
            nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
            seen, todo = set(), [meta["resolve"]["root"]]
            while todo:
                pid = todo.pop()
                if pid in seen:
                    continue
                seen.add(pid)
                for dep in nodes[pid]["deps"]:
                    if any(k["kind"] is None for k in dep["dep_kinds"]):
                        todo.append(dep["pkg"])
            for pid in seen:
                pkg = packages[pid]
                # Nyx's own crates (workspace members and the navia-didcomm git dependency) are covered by NOTICE.
                if pkg["source"] is None or "github.com/nyxchat-co/" in pkg["source"]:
                    continue
                found[(pkg["name"], pkg["version"])] = pkg
    return [found[key] for key in sorted(found)]


def rust_table():
    rows = ["| Crate | Version | Licence | Copyright |", "|---|---|---|---|"]
    for pkg in rust_packages():
        pkg_dir = os.path.dirname(pkg["manifest_path"])
        rows.append("| {} | {} | {} | {} |".format(
            pkg["name"], pkg["version"], table_cell((pkg["license"] or LICENCE_FILE_ONLY.get(pkg["name"], "UNKNOWN")).replace("/", " OR ")),
            table_cell(copyright_of(pkg_dir, pkg["authors"]))))
    return rows


def go_modules():
    """(path, version, licence) rows of go-pt/LICENSES.md."""
    rows = []
    in_table = False
    for line in read(GO_LICENSES).splitlines():
        if line.startswith("| Module "):
            in_table = True
            continue
        if in_table and line.startswith("|---"):
            continue
        if in_table and line.startswith("| "):
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            rows.append((cells[0], cells[1], cells[2]))
        elif in_table:
            break
    if not rows:
        sys.exit("ERROR: no module table in go-pt/LICENSES.md")
    return rows


def go_table(modules):
    rows = ["| Module | Version | Licence |", "|---|---|---|"]
    rows += ["| {} | {} | {} |".format(*m) for m in modules]
    return rows


def go_texts(modules):
    dirs = {}
    for line in run(["go", "list", "-m", "-f", "{{.Path}} {{.Version}} {{.Dir}}", "all"], GO_DIR).splitlines():
        parts = line.split(" ", 2)
        if len(parts) == 3:
            dirs[(parts[0], parts[1])] = parts[2]
    out = [
        "The full licence texts of the Go modules linked into go-pt (the Snowflake and webtunnel pluggable",
        "transport clients of Nyx), copied from the module cache at the versions listed in go-pt/LICENSES.md:",
        "every LICENSE, COPYING, NOTICE and PATENTS file at the root of each module. The Apache-2.0",
        "modules' NOTICE files are included.",
    ]
    for path, version, licence in modules:
        mod_dir = dirs.get((path, version))
        if not mod_dir or not os.path.isdir(mod_dir):
            sys.exit("ERROR: {} {} is not in the Go module cache (go mod download)".format(path, version))
        out += ["", "=" * 80, "{} {} ({})".format(path, version, licence), "=" * 80]
        files = [n for n in sorted(os.listdir(mod_dir))
                 if NOTICE_FILE.match(n) and os.path.isfile(os.path.join(mod_dir, n))]
        if not files:
            sys.exit("ERROR: {} {} has no licence file".format(path, version))
        for name in files:
            out += ["", "--- {} ---".format(name), ""]
            out += read(os.path.join(mod_dir, name)).strip("\n").rstrip().splitlines()
    return "\n".join(out) + "\n"


def replace_block(text, name, rows):
    begin, end = "<!-- generated:{}:begin -->".format(name), "<!-- generated:{}:end -->".format(name)
    a, b = text.find(begin), text.find(end)
    if a < 0 or b < a:
        sys.exit("ERROR: THIRD_PARTY_NOTICES.md has no {} ... {} block".format(begin, end))
    return text[:a + len(begin)] + "\n" + "\n".join(rows) + "\n" + text[b:]


def term_id(term):
    term = re.sub(r"\s+", " ", term.strip()).rstrip("+")
    return re.sub(r"[^a-z0-9]", "", term.lower().replace(" with ", " "))


def missing_texts(text, expressions):
    """Expressions with no alternative whose licences all have a text (an OR needs one permissive branch)."""
    headings = {re.sub(r"[^a-z0-9]", "", h.lower()) for h in re.findall(r"^### (.+)$", text, re.M)}
    missing = []
    for expression in sorted(expressions):
        flat = re.sub(r"[()]", "", expression)
        branches = [re.split(r"\s+AND\s+|/", branch) for branch in re.split(r"\s+OR\s+", flat)]
        if not any(all(term_id(t) in headings for t in branch if t.strip()) for branch in branches):
            missing.append(expression)
    return missing


def main():
    mode = sys.argv[1].lstrip("-")
    rust = rust_table()
    modules = go_modules()
    old = read(NOTICES)
    new = replace_block(old, "rust", rust)
    new = replace_block(new, "go", go_table(modules))
    new = re.sub(r"The \d+ Go modules below", "The {} Go modules below".format(len(modules)), new)
    texts = go_texts(modules)

    expressions = {r.split(" | ")[2].strip() for r in rust[2:]} | {m[2] for m in modules}
    gaps = missing_texts(new, expressions)

    if mode == "write":
        with open(NOTICES, "w", encoding="utf-8") as f:
            f.write(new)
        with open(GO_TEXTS, "w", encoding="utf-8") as f:
            f.write(texts)
        print("wrote THIRD_PARTY_NOTICES.md ({} crates, {} Go modules) and go-pt/LICENSE-TEXTS.txt".format(len(rust) - 2, len(modules)))
    else:
        stale = []
        for name, path, want in (("THIRD_PARTY_NOTICES.md", NOTICES, new), ("go-pt/LICENSE-TEXTS.txt", GO_TEXTS, texts)):
            have = read(path) if os.path.exists(path) else ""
            if have != want:
                stale.append(name)
                diff = list(difflib.unified_diff(have.splitlines(), want.splitlines(), name, name + " (generated)", lineterm="", n=0))
                print("\n".join(diff[:60]), file=sys.stderr)
        if stale:
            print("ERROR: stale: {}. Run scripts/gen-third-party-notices.sh --write and commit.".format(", ".join(stale)), file=sys.stderr)
    if gaps:
        print("ERROR: no licence text in THIRD_PARTY_NOTICES.md for: " + "; ".join(gaps), file=sys.stderr)
    if gaps or (mode == "check" and stale):
        sys.exit(1)
    if mode == "check":
        print("OK: notices are current")


main()
