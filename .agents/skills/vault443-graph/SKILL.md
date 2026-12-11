---
name: vault443-graph
description: Navigate the local Vault 443 SQLite project graph for architecture, change impact, IPC from Qt/QML to Go, package dependencies, tests, release scripts and documentation. Use for questions about where Vault 443 behavior lives or what depends on it, and for rebuilding or validating this graph.
---

# Vault 443 project graph

Run `python3 scripts/project_graph.py` from the repository root with the arguments below. Use any Python 3.10+ with SQLite and Git. On Windows, if the Python alias points to WindowsApps, try the bundled interpreter `& "$HOME\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe" -X utf8 scripts/project_graph.py`.

- Start with `search <text>`. Copy the exact ID before the first space. Quote paths containing `#L`. Examples of IDs are `ui/bridge.cpp`, `dir:docs`, `pkg:internal/service` and `rpc:GetSnapshot`. Search matches names and paths, including Russian headings. `search workvpn --kind section` also finds “Work VPN”. Narrow results with `--kind file|directory|section|package|symbol|rpc`.
- Use `neighbors rpc:PrepareWorkImport` for the declared handler, actual service method, GUI mentions and documentation. Follow the evidence at `[path:line]`. Prefer `calls` for literal Qt invocations. `mentions` may identify a reply, cancellation or demo branch. For computed method names, check `rg -n 'PrepareWorkImport|prepareWorkImport|readWorkFiles' ui`. For Windows also read `internal/ipc/pipe_windows.go` and `ui/servicetransport.cpp`. The RPC index covers exported Go API methods. It excludes pipe-only operations such as GrantConsoleOperator.
- Use `neighbors pkg:internal/service --direction in --rel depends` for production importers, `--rel test_of` for test files, or `--direction out --rel contains` for implementation files. Use `--limit 100` for larger sets. Repeat `--rel` to allow multiple edge types.
- Use `path pkg:internal/ipc pkg:internal/store --direction out --rel depends` for a shortest dependency chain. Without filters, paths traverse in both directions except directory containment. For a structural path use `--rel child`. A path is a navigation aid. Confirm runtime ordering, build tags, ownership and test coverage in source.
- Run `stats` to list counts by type. The graph lives in ignored `.cache/project-graph.sqlite3`. Queries build or refresh it automatically. `check` tests freshness and SQLite integrity without rewriting. `build` forces replacement. Validate the generator with `python3 -m unittest discover -s tests -p test_project_graph.py`.

The index reads working-tree content of Git-tracked files and the named graph companions in the generator. Inspect untracked changes separately. Binary assets contribute paths only. Extraction is lexical, spans both platforms and retains one example per directed relation. `counterpart` uses test filenames, `mentions` uses literals, and `references` uses path text. None implies execution. Re-run search after edits because line-based IDs move.

For release questions check `VERSION`, then the corresponding release and validation files in `docs/`. Older progress notes describe past runs. Follow the project guidance in `AGENTS.md` before website work.
