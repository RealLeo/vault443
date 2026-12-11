"""Offline tests for the navigation graph, independent of the installed VPN."""
from contextlib import closing
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from scripts import project_graph as graph


class ProjectGraphTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        self.db = self.root / "graph.sqlite3"

    def test_api_edges_and_source_locations(self):
        files = {
            "go.mod": "module vault443\n",
            "internal/ipc/api.go": (
                "package ipc\nfunc (a *API) Import() {\n a.service.Validate()\n}\n"
                "func (a *API) hidden() {}\n"
            ),
            "internal/service/import.go": "package service\nfunc (s *Service) Validate() {}\n",
            "ui/bridge.cpp": 'if (method == "Import") {}\ncall("Import", {});\n',
            "ui/qml/Main.qml": "backend.doImport()\n",
            "docs/api.md": "# Import\nImport()\n",
        }
        graph.build(self.db, files, "fixture")
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(db.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertEqual(db.execute("SELECT id FROM nodes WHERE kind='rpc'").fetchall(),
                             [("rpc:Import",)])
            incoming = list(graph.adjacent(db, "rpc:Import", "in", None))
            self.assertIn(("ui/bridge.cpp", "<-calls-", "ui/bridge.cpp", 2), incoming)
            self.assertIn(("docs/api.md", "<-documents-", "docs/api.md", 2), incoming)
            target = "internal/service/import.go#L2"
            route = graph.shortest(db, "ui/qml/Main.qml", target, "out", None)
            self.assertEqual([step[0] for step in route], ["ui/bridge.cpp", "rpc:Import", target])
            self.assertEqual(route[-1][2:], ("internal/ipc/api.go", 3))

    def test_nested_modules_and_test_only_imports(self):
        g = graph.Graph({
            "go.mod": "module app\n",
            "internal/app/main.go": 'package app\nimport (\n alias "other/pkg"\n)\n',
            "internal/app/main_test.go": 'package app\nimport "app/fake"\n',
            "fake/stub.go": "package fake\n",
            "helpers/tool/go.mod": "module other\n",
            "helpers/tool/pkg/lib.go": "package pkg\n",
        }).collect()
        self.assertIn(("pkg:internal/app", "depends", "pkg:helpers/tool/pkg"), g.edges)
        self.assertIn(("internal/app/main_test.go", "imports", "pkg:fake"), g.edges)
        self.assertNotIn(("pkg:internal/app", "depends", "pkg:fake"), g.edges)
        self.assertIn(("internal/app/main_test.go", "counterpart", "internal/app/main.go"), g.edges)

    def test_paths_respect_direction_cycles_and_directory_filter(self):
        files = {"a.md": "[B](b.md)", "b.md": "[C](c.md)\n[A](a.md)", "c.md": "", "d.md": ""}
        graph.build(self.db, files, "fixture")
        with closing(sqlite3.connect(self.db)) as db:
            self.assertIsNone(graph.shortest(db, "c.md", "a.md", "out", None))
            self.assertEqual(len(graph.shortest(db, "c.md", "a.md", "in", ["links"])), 2)
            self.assertIsNone(graph.shortest(db, "a.md", "d.md", "both", None))
            self.assertEqual(len(graph.shortest(db, "a.md", "d.md", "both", ["child"])), 2)
            self.assertEqual(graph.shortest(db, "a.md", "a.md", "both", None), [])

    def test_queries_refresh_only_tracked_inputs(self):
        script = self.root / "scripts/project_graph.py"
        script.parent.mkdir()
        shutil.copyfile(graph.__file__, script)
        subprocess.run(["git", "init", "-q"], cwd=self.root, check=True)
        guide = self.root / "guide.md"
        guide.write_text("# Work VPN\n", encoding="utf-8")
        subprocess.run(["git", "add", "guide.md"], cwd=self.root, check=True)
        (self.root / "private.md").write_text("# PrivateDraft\n", encoding="utf-8")

        def cli(*args, expected=0):
            proc = subprocess.run([sys.executable, "-X", "utf8", str(script), *args],
                                  cwd=self.root, capture_output=True, encoding="utf-8")
            self.assertEqual(proc.returncode, expected, proc.stderr)
            return proc.stdout

        cli("check", expected=1)
        self.assertIn("guide.md#L1", cli("search", "workvpn", "--kind", "section"))
        cli("check")
        cli("search", "PrivateDraft", expected=1)
        guide.write_text("# Проверка\n", encoding="utf-8")
        cli("check", expected=1)
        self.assertIn("guide.md#L1", cli("search", "проверка"))
        cli("search", "workvpn", expected=1)
        guide.unlink()
        cli("search", "проверка", expected=1)
        cli("check")

    def test_real_contract_and_package_path(self):
        files, digest = graph.snapshot(graph.ROOT)
        graph.build(self.db, files, digest)
        with closing(sqlite3.connect(self.db)) as db:
            imports = graph.shortest(db, "pkg:internal/ipc", "pkg:internal/store", "out", ["depends"])
            self.assertIn("pkg:internal/service", [hop[0] for hop in imports])
            for method in ("GetSnapshot", "PrepareWorkImport", "CancelSwitch"):
                rpc = "rpc:" + method
                edges = {row[1] for row in graph.adjacent(db, rpc, "both", None)}
                self.assertTrue({"-handler->", "-delegates->", "<-documents-", "<-calls-"} <= edges)
            self.assertEqual(db.execute("SELECT count(*) FROM nodes WHERE kind='file'").fetchone()[0],
                             len(files))


if __name__ == "__main__":
    unittest.main()
