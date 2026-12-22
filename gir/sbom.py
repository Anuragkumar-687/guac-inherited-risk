"""Resolve a root package in a throwaway workspace and turn it into a CycloneDX SBOM with Syft.

Each ecosystem gets a tiny project that depends on exactly one root package:

* npm:  package.json + `npm install --package-lock-only --ignore-scripts`
* PyPI: pyproject.toml + `uv lock`
* Go:   go.mod + main.go importing the root + `go mod tidy`

Syft scans the workspace. Its SBOM is rooted at the workspace directory, so we
re-anchor it on the real root package. GUAC needs this to tell direct from
transitive dependencies (see ossf/wg-bear#56 for what happens otherwise).

Syft emits no dependency relationships for Go modules, so for Go we add them
from `go mod graph`, restricted to the module versions the build selected.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from urllib.parse import unquote

from .guac import purl_key

# GUAC v1.1.0 does not recognise CycloneDX 1.7 (Syft 1.57's default);
# support landed later in guacsec/guac#3120.
SYFT_FORMAT = "cyclonedx-json@1.6"


def run(cmd: list[str], cwd: Path) -> str:
    out = subprocess.run(cmd, cwd=cwd, check=True, capture_output=True, text=True)
    return out.stdout


def strip_qualifiers(purl: str) -> str:
    return purl.split("#", 1)[0].split("?", 1)[0]


def prepare_npm(ws: Path, name: str, version: str) -> None:
    (ws / "package.json").write_text(json.dumps({"name": "gir-root", "version": "0.0.0", "private": True}))
    run(["npm", "install", "--package-lock-only", "--ignore-scripts", "--no-audit", "--no-fund", f"{name}@{version}"], ws)


def prepare_pypi(ws: Path, name: str, version: str) -> None:
    (ws / "pyproject.toml").write_text(
        "[project]\n"
        'name = "gir-root"\n'
        'version = "0.0.0"\n'
        'requires-python = ">=3.12"\n'
        f'dependencies = ["{name}=={version}"]\n'
    )
    run(["uv", "lock", "--quiet"], ws)


def pick_go_package(packages: list[str], module: str) -> str | None:
    """Choose a package to import from a module: the module root if it is one,
    otherwise the shortest non-internal, non-command, non-example package."""
    if module in packages:
        return module
    skip = ("/internal", "/cmd/", "/example", "/test", "/vendor/")
    usable = [p for p in packages if not any(s in p[len(module):] + "/" for s in skip)]
    return min(usable, key=lambda p: (p.count("/"), p)) if usable else None


def prepare_go(ws: Path, name: str, version: str, import_path: str | None) -> None:
    run(["go", "mod", "init", "example.com/gir-root"], ws)
    run(["go", "get", f"{name}@{version}"], ws)
    if import_path is None:
        # Library packages only; `main` packages cannot be imported.
        listed = run(["go", "list", "-e", "-f", '{{if ne .Name "main"}}{{.ImportPath}}{{end}}', f"{name}/..."], ws)
        import_path = pick_go_package([p for p in listed.split() if p], name)
        if import_path is None:
            raise ValueError(f"no importable package in {name}")
    (ws / "main.go").write_text(f'package main\n\nimport _ "{import_path}"\n\nfunc main() {{}}\n')
    run(["go", "mod", "tidy"], ws)


def syft_scan(ws: Path) -> dict:
    return json.loads(run(["syft", f"dir:{ws}", "-o", SYFT_FORMAT, "-q"], ws))


def go_selected_versions(ws: Path) -> dict[str, str]:
    """Module path -> version chosen by minimal version selection."""
    selected = {}
    for line in run(["go", "list", "-m", "all"], ws).splitlines():
        parts = line.split()
        if len(parts) >= 2:
            selected[parts[0]] = parts[1]
    return selected


def add_go_edges(bom: dict, graph: str, selected: dict[str, str]) -> dict:
    """Fill `dependencies` from `go mod graph` output.

    `go mod graph` lists every requirement, including versions MVS did not pick.
    Each edge is mapped onto the selected version of both ends and kept only if
    both modules are components of the SBOM.
    """
    ref_by_module = {}
    for comp in bom.get("components", []):
        purl = comp.get("purl") or ""
        if purl.startswith("pkg:golang/") and "@" in purl:
            module, version = strip_qualifiers(purl)[len("pkg:golang/"):].rsplit("@", 1)
            if selected.get(module) == version:
                ref_by_module[module] = comp["bom-ref"]

    edges: dict[str, set[str]] = {}
    for line in graph.splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        src, dst = (p.split("@", 1)[0] for p in parts)
        src_version = parts[0].split("@", 1)[1] if "@" in parts[0] else None
        if src_version is not None and selected.get(src) != src_version:
            continue  # requirement of a version that was not selected
        if src in ref_by_module and dst in ref_by_module and src != dst:
            edges.setdefault(ref_by_module[src], set()).add(ref_by_module[dst])

    bom["dependencies"] = [{"ref": ref, "dependsOn": sorted(deps)} for ref, deps in sorted(edges.items())]
    return bom


NPM_EDGE_FIELDS = (("dependencies", "dependency"), ("optionalDependencies", "optional"), ("peerDependencies", "peer"))


def _npm_resolve(lock: dict, from_path: str, dep: str) -> str | None:
    """Where npm puts `dep` for the package at `from_path`: the nearest node_modules going up."""
    base = from_path
    while True:
        candidate = f"{base}/node_modules/{dep}" if base else f"node_modules/{dep}"
        if candidate in lock:
            return candidate
        if not base:
            return None
        cut = base.rfind("/node_modules/")
        base = base[:cut] if cut > 0 else ""


def _npm_refs(bom: dict) -> dict[tuple[str, str], str]:
    """(name, version) -> bom-ref for every npm component, the root included."""
    ref = {}
    for comp in [bom.get("metadata", {}).get("component") or {}, *bom.get("components", [])]:
        purl = strip_qualifiers(comp.get("purl") or "")
        if purl.startswith("pkg:npm/") and "@" in purl[len("pkg:npm/"):] and comp.get("bom-ref"):
            name, version = unquote(purl[len("pkg:npm/"):]).rsplit("@", 1)
            ref[(name, version)] = comp["bom-ref"]
    return ref


def npm_lock_edges(bom: dict, lock: dict) -> tuple[set[str], dict[tuple[str, str], set[str]]]:
    """Edges between installed packages as npm resolves them, with the lockfile fields they come from.

    Returns the refs of components found in the lockfile and {(from_ref, to_ref): {kinds}}.
    A dependency that is not installed (an optional one for another platform, or a peer
    nobody provides) has no entry in the lockfile and gets no edge.
    """
    packages = lock.get("packages") or {}
    ref = _npm_refs(bom)
    in_lock, edges = set(), {}
    for path, entry in packages.items():
        if not path:
            continue
        src = ref.get((entry.get("name") or path.rsplit("node_modules/", 1)[-1], entry.get("version")))
        if src is None:
            continue
        in_lock.add(src)
        for field, kind in NPM_EDGE_FIELDS:
            for dep in entry.get(field) or {}:
                target = _npm_resolve(packages, path, dep)
                if target is None:
                    continue
                t = packages[target]
                dst = ref.get((t.get("name") or dep, t.get("version")))
                if dst and dst != src:
                    edges.setdefault((src, dst), set()).add(kind)
    return in_lock, edges


def add_npm_edges(bom: dict, lock: dict) -> dict:
    """Rebuild the npm edges of an SBOM from package-lock.json (v2/v3).

    Syft matches dependencies by name, so a package can end up linked to every installed
    copy of a dependency instead of the one Node resolves (gulp's chokidar and glob-stream
    each get both glob-parent 5.1.2 and 6.0.2), and it skips optional and peer dependencies.
    Every package found in the lockfile gets exactly the edges npm resolves for it; edges of
    components that are not in the lockfile are kept as Syft wrote them.
    """
    in_lock, lock_edges = npm_lock_edges(bom, lock)
    edges = {d["ref"]: set(d.get("dependsOn", [])) for d in bom.get("dependencies", []) if d["ref"] not in in_lock}
    for src, dst in lock_edges:
        edges.setdefault(src, set()).add(dst)
    bom["dependencies"] = [{"ref": r, "dependsOn": sorted(d)} for r, d in sorted(edges.items())]
    return bom


def npm_peer_edges(bom: dict, lock: dict) -> list[list[str]]:
    """Edges that exist only because of peerDependencies, as [from_purl, to_purl] keys.

    A peer is a requirement on the host project, not something the package installs, so the
    analysis reports question 2 with and without these edges.
    """
    purl = {}
    for comp in [bom.get("metadata", {}).get("component") or {}, *bom.get("components", [])]:
        if comp.get("bom-ref") and comp.get("purl"):
            purl[comp["bom-ref"]] = purl_key(comp["purl"])
    _, lock_edges = npm_lock_edges(bom, lock)
    return sorted([purl[s], purl[d]] for (s, d), kinds in lock_edges.items() if kinds == {"peer"})


def anchor(bom: dict, root_purl: str) -> dict:
    """Make the root package the SBOM's metadata.component and list its entry first.

    Raises ValueError when the root is not among the components, which usually
    means resolution failed or the purl was spelled differently.
    """
    root = None
    for comp in bom.get("components", []):
        if strip_qualifiers(comp.get("purl") or "").lower() == root_purl.lower():
            root = comp
            break
    if root is None:
        raise ValueError(f"root {root_purl} not found in SBOM components")

    bom.setdefault("metadata", {})["component"] = {k: v for k, v in root.items() if k != "properties"}
    deps = bom.get("dependencies") or []
    bom["dependencies"] = [d for d in deps if d["ref"] == root["bom-ref"]] + [
        d for d in deps if d["ref"] != root["bom-ref"]
    ]
    return bom


def root_purl(ecosystem: str, name: str, version: str) -> str:
    if ecosystem == "npm":
        if name.startswith("@"):
            scope, pkg = name.split("/", 1)
            return f"pkg:npm/{scope.replace('@', '%40')}/{pkg}@{version}"
        return f"pkg:npm/{name}@{version}"
    if ecosystem == "pypi":
        return f"pkg:pypi/{name.lower().replace('_', '-')}@{version}"
    if ecosystem == "go":
        return f"pkg:golang/{name}@{version}"
    raise ValueError(f"unknown ecosystem {ecosystem}")


def build(ecosystem: str, root: dict, workdir: Path) -> dict:
    """Resolve one root and return its anchored SBOM."""
    ws = workdir / f"{ecosystem}-{root['name'].replace('/', '_')}"
    if ws.exists():
        shutil.rmtree(ws)
    ws.mkdir(parents=True)
    name, version = root["name"], root["version"]

    if ecosystem == "npm":
        prepare_npm(ws, name, version)
    elif ecosystem == "pypi":
        prepare_pypi(ws, name, version)
    elif ecosystem == "go":
        prepare_go(ws, name, version, root.get("import"))
    else:
        raise ValueError(f"unknown ecosystem {ecosystem}")

    bom = syft_scan(ws)
    if ecosystem == "go":
        bom = add_go_edges(bom, run(["go", "mod", "graph"], ws), go_selected_versions(ws))
    if ecosystem == "npm":
        bom = add_npm_edges(bom, json.loads((ws / "package-lock.json").read_text()))
    return anchor(bom, root_purl(ecosystem, name, version))
