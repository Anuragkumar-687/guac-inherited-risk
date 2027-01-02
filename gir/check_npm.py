"""Compare one anchored npm SBOM with clean installations of the same lockfile."""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import tempfile
from collections import defaultdict
from pathlib import Path

from .guac import purl_key
from .sbom import run


def sbom_graph(bom: dict) -> tuple[str, set[str], set[tuple[str, str]]]:
    """Resolve opaque CycloneDX references, including the root repeated in components."""
    if bom.get("bomFormat") != "CycloneDX":
        raise ValueError("expected CycloneDX JSON")
    root = bom["metadata"]["component"]
    refs, packages = {}, {}
    for comp in [root, *bom["components"]]:
        ref = comp["bom-ref"]
        if not isinstance(ref, str) or not ref:
            raise ValueError("expected a nonempty bom-ref")
        key = purl_key(comp.get("purl") or "")
        if refs.setdefault(ref, key) != key:
            raise ValueError(f"conflicting identities for {ref}")
        if key.startswith("pkg:npm/"):
            name, _, version = key.removeprefix("pkg:npm/").rpartition("@")
            if not name or not version or "/" in version:
                raise ValueError(f"expected a versioned npm purl: {key}")
            if packages.setdefault(key, ref) != ref:
                raise ValueError(f"multiple SBOM references for {key}")

    root_key = refs[root["bom-ref"]]
    if root_key not in packages:
        raise ValueError("expected an npm root in metadata.component")
    edges = set()
    for entry in bom["dependencies"]:
        src = refs[entry["ref"]]
        for ref in entry.get("dependsOn", []):
            dst = refs[ref]
            if src in packages and dst in packages:
                edges.add((src, dst))
    return root_key, set(packages), edges


def installed_graph(rows: list[dict], root: str) -> tuple[set[str], set[tuple[str, str]]]:
    """Follow npm query locations from the study root, excluding the wrapper project."""
    by_path = {row["location"]: row for row in rows}
    if len(by_path) != len(rows):
        raise ValueError("duplicate npm query location")
    name = root.removeprefix("pkg:npm/").rsplit("@", 1)[0]
    start = f"node_modules/{name}"
    keys, pending = {}, [start]
    while pending:
        path = pending.pop()
        if path in keys:
            continue
        row = by_path[path]
        if not row.get("name") or not row.get("version") or not isinstance(row["to"], list):
            raise ValueError(f"incomplete npm query row at {path}")
        keys[path] = f"pkg:npm/{row['name']}@{row['version']}"
        pending.extend(row["to"])
    if keys[start] != root:
        raise ValueError(f"installed {keys[start]}, expected {root}")
    # Resolve children at each location, then combine edges by package name and version.
    edges = {(key, keys[child]) for path, key in keys.items() for child in by_path[path]["to"]}
    return set(keys.values()), edges


def reachable_edges(root: str, edges: set[tuple[str, str]]) -> int:
    """Count lock-wide edges reachable from the package, excluding the gir-root wrapper."""
    children = defaultdict(set)
    for src, dst in edges:
        children[src].add(dst)
    seen, pending = set(), [root]
    while pending:
        node = pending.pop()
        if node not in seen:
            seen.add(node)
            pending.extend(children[node])
    return sum(len(children[node]) for node in seen)


def compare(bom: dict, rows: list[dict]) -> dict:
    root, listed, edges = sbom_graph(bom)
    installed, expected = installed_graph(rows, root)
    active = {(a, b) for a, b in edges if a in installed and b in installed}
    outside = {(a, b) for a, b in edges if a in installed and b not in installed}
    return {
        "root": root,
        "sbom_reachable_edges": reachable_edges(root, edges),
        "installed_edges": len(expected),
        "missing_components": sorted(installed - listed),
        "missing_edges": sorted(expected - active),
        "extra_edges": sorted(active - expected),
        "outside_target_edges": sorted(outside),
        "matches": installed <= listed and active == expected,
    }


def target_flags(target: str) -> list[str]:
    if target == "host":
        return []
    parts = target.split("/")
    if len(parts) not in (2, 3) or not all(parts):
        raise ValueError("target must be host or OS/CPU[/LIBC]")
    return [f"--{key}={value}" for key, value in zip(("os", "cpu", "libc"), parts)]


def install(manifest: bytes, lock: bytes, flags: list[str]) -> list[dict]:
    """Never run npm ci in the original workspace or reuse a previous target's node_modules."""
    with tempfile.TemporaryDirectory() as tmp:
        ws = Path(tmp)
        (ws / "package.json").write_bytes(manifest)
        (ws / "package-lock.json").write_bytes(lock)
        run(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--omit=dev",
             "--include=optional", "--include=peer", *flags], ws)
        return json.loads(run(["npm", "query", "*", "--json", "--ignore-scripts"], ws))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sbom", type=Path, help="anchored CycloneDX JSON")
    parser.add_argument("workspace", type=Path, help="matching directory from the sbom step")
    parser.add_argument("--target", action="append", help="host (default) or OS/CPU[/LIBC], repeatable")
    args = parser.parse_args()
    try:
        bom = json.loads(args.sbom.read_bytes())
        manifest = (args.workspace / "package.json").read_bytes()
        lock = (args.workspace / "package-lock.json").read_bytes()
        targets = {t: target_flags(t) for t in args.target or ["host"]}
        npm = run(["npm", "--version"], Path.cwd()).strip()
        results = {t: compare(bom, install(manifest, lock, flags)) for t, flags in targets.items()}
        print(json.dumps({"npm": npm, "lock_sha256": hashlib.sha256(lock).hexdigest(), "targets": results}, indent=2))
        return 0 if all(r["matches"] for r in results.values()) else 1
    except subprocess.CalledProcessError as err:
        detail = (err.stderr or "").strip()
        parser.error(f"{err}\n{detail}" if detail else str(err))
    except (OSError, AttributeError, KeyError, TypeError, ValueError) as err:
        parser.error(str(err))


if __name__ == "__main__":
    raise SystemExit(main())
