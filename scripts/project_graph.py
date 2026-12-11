#!/usr/bin/env python3
"""Build and query the local Vault 443 property graph. Python 3.10+ and Git."""
import argparse
from collections import defaultdict, deque
from contextlib import closing
import hashlib
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import sqlite3
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
DATABASE = ROOT / ".cache/project-graph.sqlite3"
# These files can bootstrap the graph before the first commit. Other untracked
# files (including local VPN configurations) never enter the index.
COMPANIONS = {
    "scripts/project_graph.py", "tests/test_project_graph.py",
    ".agents/skills/vault443-graph/SKILL.md", "docs/AUDIT-2026-12-12.md",
}
SCHEMA = """
PRAGMA foreign_keys=ON;
CREATE TABLE meta (fingerprint TEXT NOT NULL);
CREATE TABLE nodes (
    id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
    path TEXT NOT NULL, line INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX by_kind ON nodes(kind, name);
CREATE TABLE edges (
    src TEXT REFERENCES nodes, rel TEXT, dst TEXT REFERENCES nodes,
    path TEXT NOT NULL, line INTEGER NOT NULL,
    PRIMARY KEY (src, rel, dst)
) WITHOUT ROWID;
CREATE INDEX incoming ON edges(dst, rel, src);
"""


def snapshot(root):
    raw = subprocess.check_output(["git", "ls-files", "-z", "--cached"], cwd=root)
    paths = set(raw.decode("utf-8").split("\0")) - {""}
    files = {}
    digest = hashlib.sha256()
    for path in sorted(paths | COMPANIONS):
        source = root / path
        if not source.is_file() or source.is_symlink() or not source.resolve().is_relative_to(root):
            continue
        digest.update(path.encode() + b"\0")
        # Images, archives and other binary resources are indexed by path only.
        data = ""
        if path.endswith((".go", ".mod", ".md", ".cpp", ".h", ".qml", ".py",
                          ".js", ".cjs", ".sh", ".yml", ".ps1", "CMakeLists.txt")):
            data = source.read_text(encoding="utf-8-sig")
        digest.update(hashlib.sha256(data.encode()).digest())
        files[path] = data
    return files, digest.hexdigest()


GO_FUNC = re.compile(r"^func (?:\((?:\w+\s+)?\*?(\w+)\)\s+)?(\w+)\s*[(\[]")
GO_IMPORT = re.compile(r'^(?:[\w.]+\s+)?"([^"]+)"')
CPP_FUNC = re.compile(r"^(?:[\w:*&<>]+ +)*(\w+::\w+)\(")
RESOURCE = re.compile(r"[\w./-]+\.(?:cpp|h|qml|png|ttf|ts|ico|rc\.in)\b")
LOCAL_REF = re.compile(r"(?<![\w./-])(?:[\w.-]+/)+[\w.-]+\.[a-z0-9]+\b")


class Graph:
    def __init__(self, files):
        self.files = files
        self.nodes = {}
        self.edges = {}
        self.modules = {}
        self.packages = {}
        self.services = defaultdict(list)
        self.methods = set()

    def node(self, key, kind, name, path, line=1):
        self.nodes[key] = (kind, name, path, line)
        return key

    def edge(self, src, rel, dst, path, line=1):
        # Retain the first piece of evidence for each distinct directed edge.
        self.edges.setdefault((src, rel, dst), (path, line))

    def collect(self):
        for path, data in self.files.items():
            p = PurePosixPath(path)
            self.node(path, "file", p.name, path)
            child = path
            for directory in p.parents:
                parent = self.node(f"dir:{directory}", "directory", directory.name or ".", str(directory))
                self.edge(parent, "child", child, path)
                child = parent
            if p.name == "go.mod":
                match = re.search(r"^module\s+(\S+)", data, re.M)
                if match:
                    self.modules[p.parent] = match[1]
        for path, data in self.files.items():
            if not path.endswith(".go"):
                continue
            directory = PurePosixPath(path).parent
            module = next((p for p in (directory, *directory.parents) if p in self.modules), None)
            if module is None:
                continue
            name = posixpath.normpath(f"{self.modules[module]}/{directory.relative_to(module)}")
            package = self.node(f"pkg:{directory}", "package", name, str(directory))
            self.packages[name] = package
            self.edge(package, "module", str(module / "go.mod"), path)
            if path.endswith("_test.go"):
                self.edge(path, "test_of", package, path)
                peer = path.removesuffix("_test.go") + ".go"
                if peer in self.files:
                    self.edge(path, "counterpart", peer, path)
            else:
                self.edge(package, "contains", path, path)
            for n, line in enumerate(data.splitlines(), 1):
                fn = GO_FUNC.match(line)
                if fn:
                    receiver, method = fn.groups()
                    label = f"{receiver}.{method}" if receiver else method
                    symbol = self.symbol(path, n, label)
                    if (directory == PurePosixPath("internal/service") and receiver == "Service"
                            and not path.endswith("_test.go")):
                        self.services[method].append(symbol)
                    if (directory == PurePosixPath("internal/ipc") and receiver == "API"
                            and method[0].isupper() and not path.endswith("_test.go")):
                        self.methods.add(method)
                        rpc = self.node("rpc:" + method, "rpc", method, path, n)
                        self.edge(rpc, "handler", symbol, path, n)
                elif m := re.match(r"^type (\w+)\b", line):
                    self.symbol(path, n, m[1])
        for path, data in self.files.items():
            if path.endswith(".go"):
                self.go_links(path, data)
            elif data:
                self.other_links(path, data)
        return self

    def symbol(self, path, n, label, kind="symbol"):
        key = self.node(f"{path}#L{n}", kind, label, path, n)
        self.edge(path, "defines", key, path, n)
        return key

    def go_links(self, path, data):
        package = f"pkg:{PurePosixPath(path).parent}"
        in_imports = False
        rpc = None
        for n, line in enumerate(data.splitlines(), 1):
            if line.startswith("import ("):
                in_imports = True
            elif line.startswith(")"):
                in_imports = False
            elif in_imports or line.startswith("import "):
                match = GO_IMPORT.match(line.removeprefix("import ").strip())
                if match and match[1] in self.packages:
                    target = self.packages[match[1]]
                    self.edge(path, "imports", target, path, n)
                    if package in self.nodes and not path.endswith("_test.go"):
                        self.edge(package, "depends", target, path, n)
            if path.startswith("internal/ipc/") and not path.endswith("_test.go"):
                if line.startswith("func "):
                    fn = GO_FUNC.match(line)
                    rpc = fn[2] if fn and fn[1] == "API" and fn[2] in self.methods else None
                if rpc:
                    for method in re.findall(r"\ba\.service\.(\w+)\(", line):
                        for symbol in self.services[method]:
                            self.edge("rpc:" + rpc, "delegates", symbol, path, n)
            if path.startswith("cmd/") or path.endswith("_test.go"):
                self.rpc_mentions(path, line, n)
            if line.startswith("//go:embed "):
                target = posixpath.join(posixpath.dirname(path), line.split()[-1])
                if target in self.files:
                    self.edge(path, "embeds", target, path, n)

    def rpc_mentions(self, path, line, n):
        if path == "ui/bridge.cpp":
            for name in re.findall(r'\b(?:call|mutate)\("([A-Z]\w+)"', line):
                if name in self.methods:
                    self.edge(path, "calls", "rpc:" + name, path, n)
        for name in re.findall(r'"([A-Z]\w+)"', line):
            if name in self.methods:
                self.edge(path, "mentions", "rpc:" + name, path, n)

    def other_links(self, path, data):
        parent = posixpath.dirname(path)
        fenced = False
        section = None
        for n, line in enumerate(data.splitlines(), 1):
            if path.endswith(".md"):
                if line.lstrip().startswith(("```", "~~~")):
                    fenced = not fenced
                if fenced:
                    continue
                if m := re.match(r"^#{1,6}\s+(.+)", line):
                    section = self.symbol(path, n, m[1].strip(), "section")
                for ref in re.findall(r"\]\(([^)#\s]+)", line):
                    target = posixpath.normpath(posixpath.join(parent, ref))
                    if target in self.files:
                        self.edge(path, "links", target, path, n)
                        if section:
                            self.edge(section, "links", target, path, n)
                for ref in re.findall(r"`(pkg:[\w./-]+)`", line):
                    if ref in self.nodes:
                        self.edge(section or path, "references", ref, path, n)
                for name in re.findall(r"\b([A-Z]\w+)\(", line):
                    if name in self.methods:
                        self.edge(path, "documents", "rpc:" + name, path, n)
            elif path.endswith((".cpp", ".h")):
                if m := CPP_FUNC.match(line):
                    self.symbol(path, n, m[1])
                elif path.endswith("_tests.cpp") and (m := re.match(r"^\s+void (\w+)\(\)\s*\{", line)):
                    self.symbol(path, n, m[1])
                if m := re.match(r'#include "([^"]+)"', line):
                    target = posixpath.normpath(posixpath.join(parent, m[1]))
                    if target in self.files:
                        self.edge(path, "includes", target, path, n)
                self.rpc_mentions(path, line, n)
            elif path.endswith(".qml"):
                for component in re.findall(r"\b([A-Z]\w+)\s*\{", line):
                    target = f"{parent}/{component}.qml"
                    if target in self.files:
                        self.edge(path, "uses", target, path, n)
                if re.search(r"\bbackend\.", line) and "ui/bridge.cpp" in self.files:
                    self.edge(path, "uses", "ui/bridge.cpp", path, n)
            elif path.endswith("CMakeLists.txt"):
                for target in RESOURCE.findall(line):
                    target = posixpath.normpath(posixpath.join(parent, target))
                    if target in self.files:
                        self.edge(path, "builds", target, path, n)
            elif path.endswith(".py"):
                if m := re.match(r"^\s*(?:async )?(?:class|def) (\w+)", line):
                    self.symbol(path, n, m[1])
                if m := re.match(r"^\s*(?:import|from) (\w+)", line):
                    target = posixpath.join(parent, m[1] + ".py")
                    if target in self.files:
                        self.edge(path, "imports", target, path, n)
            if path.endswith((".py", ".md", ".sh", ".yml", ".ps1", ".cjs")):
                for ref in LOCAL_REF.findall(line):
                    for target in (ref, posixpath.normpath(posixpath.join(parent, ref))):
                        if target in self.files and target != path:
                            self.edge(path, "references", target, path, n)
                            break
            if path == "website/build.py":
                if 'lang + ".json"' in line:
                    for lang in ("en", "ru"):
                        target = f"website/data/{lang}.json"
                        if target in self.files:
                            self.edge(path, "reads", target, path, n)
                if 'copytree(ROOT / "assets"' in line and "dir:website/assets" in self.nodes:
                    self.edge(path, "copies", "dir:website/assets", path, n)


def build(database, files, digest):
    graph = Graph(files).collect()
    database.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=database.parent, delete=False) as tmp:
        temp = Path(tmp.name)
    try:
        with closing(sqlite3.connect(temp)) as db:
            db.executescript(SCHEMA)
            db.execute("INSERT INTO meta VALUES (?)", (digest,))
            db.executemany("INSERT INTO nodes VALUES (?,?,?,?,?)",
                           ((key, *row) for key, row in graph.nodes.items()))
            db.executemany("INSERT INTO edges VALUES (?,?,?,?,?)",
                           ((*key, *row) for key, row in graph.edges.items()))
            db.commit()
        os.replace(temp, database)
    finally:
        temp.unlink(missing_ok=True)


def current(database, digest):
    if not database.is_file():
        return False
    try:
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute("SELECT fingerprint FROM meta").fetchone() == (digest,)
    except sqlite3.DatabaseError:
        return False


def adjacent(db, key, direction, relations):
    for src, dst, arrow in (("src", "dst", "out"), ("dst", "src", "in")):
        if direction not in ("both", arrow):
            continue
        sql = f"SELECT rel,{dst},path,line FROM edges WHERE {src}=? ORDER BY rel,{dst}"
        for rel, target, path, line in db.execute(sql, (key,)):
            if not relations or rel in relations:
                yield target, (f"-{rel}->" if arrow == "out" else f"<-{rel}-"), path, line


def shortest(db, start, end, direction, relations):
    queue = deque([start])
    visited = {start: None}
    while queue:
        key = queue.popleft()
        if key == end:
            result = []
            while key != start:
                key, hop = visited[key]
                result.append(hop)
            return result[::-1]
        for hop in adjacent(db, key, direction, relations):
            # Directory ancestry is useful for browsing but makes unrelated
            # files appear close in dependency searches.
            if not relations and hop[1] in ("-child->", "<-child-"):
                continue
            if hop[0] not in visited:
                visited[hop[0]] = (key, hop)
                queue.append(hop[0])
    return None


def describe(db, key):
    row = db.execute("SELECT kind,name,path,line FROM nodes WHERE id=?", (key,)).fetchone()
    if not row:
        raise ValueError(f"Unknown node {key!r}. Use search to get its exact ID.")
    kind, name, path, line = row
    if kind == "rpc":
        return f"{key} ({path}:{line})"
    return key if kind == "file" else f"{key}  {name}"


def run(args, db):
    if args.command in ("stats", "build", "check"):
        if args.command == "check":
            if db.execute("PRAGMA integrity_check").fetchone() != ("ok",) or db.execute("PRAGMA foreign_key_check").fetchone():
                raise ValueError("Invalid graph. Run build.")
            print("Graph is current and consistent.")
        for table, field in (("nodes", "kind"), ("edges", "rel")):
            counts = dict(db.execute(f"SELECT {field},count(*) FROM {table} GROUP BY {field}"))
            print(table, sum(counts.values()), counts)
        return
    if args.command == "search":
        def compact(value):
            return re.sub(r"[\s_-]+", "", value.casefold())

        term = compact(args.term)
        hits = []
        for key, kind, name in db.execute("SELECT id,kind,name FROM nodes"):
            if args.kind and args.kind != kind:
                continue
            label = compact(name)
            if term in label or term in compact(key):
                score = (label != term, term not in label, len(name), key)
                hits.append(score)
        for *_, key in sorted(hits)[:args.limit]:
            print(describe(db, key))
        if not hits:
            raise ValueError("No matching nodes.")
        return
    print(describe(db, args.start))
    if args.command == "path":
        describe(db, args.end)
        hops = shortest(db, args.start, args.end, args.direction, args.rel)
        if hops is None:
            raise ValueError("No path under these filters.")
    else:
        hops = list(adjacent(db, args.start, args.direction, args.rel))
        if len(hops) > args.limit:
            print(f"Showing {args.limit} of {len(hops)} edges. Use --limit or --rel.")
        hops = hops[:args.limit]
    for target, arrow, path, line in hops:
        print(f"  {arrow} {describe(db, target)}  [{path}:{line}]")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("build", "check", "stats", "search", "neighbors", "path"):
        cmd = commands.add_parser(name)
        if name == "search":
            cmd.add_argument("term")
            cmd.add_argument("--kind", choices=("file", "directory", "section", "package", "symbol", "rpc"))
        if name in ("search", "neighbors"):
            cmd.add_argument("--limit", type=int, default=25)
        if name in ("neighbors", "path"):
            cmd.add_argument("start")
            cmd.add_argument("--direction", choices=("out", "in", "both"), default="both")
            cmd.add_argument("--rel", action="append", help="Allowed relation, repeatable")
        if name == "path":
            cmd.add_argument("end")
    args = parser.parse_args()
    if getattr(args, "limit", 1) < 1:
        parser.error("--limit must be positive")
    files, digest = snapshot(ROOT)
    if args.command == "build" or not current(DATABASE, digest):
        if args.command == "check":
            raise ValueError("Graph missing or outdated. Run build.")
        build(DATABASE, files, digest)
    with closing(sqlite3.connect(DATABASE.as_uri() + "?mode=ro", uri=True)) as db:
        run(args, db)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, sqlite3.Error, subprocess.CalledProcessError) as error:
        sys.exit(str(error))
