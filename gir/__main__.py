"""guac-inherited-risk: Syft SBOMs -> GUAC (deps.dev + OSV enrichment) -> the three study questions.

    python -m gir top N     write roots-topN.json: the N most depended-on packages per ecosystem
    python -m gir sbom      resolve the roots and write anchored SBOMs to <results>/sboms/
    python -m gir guac      run GUAC, ingest the SBOMs, export <results>/snapshot.json
    python -m gir direct    query Scorecard API and OSV directly -> <results>/direct.json
    python -m gir analyze   <results>/analysis.json and <results>/report.md
    python -m gir all       sbom, guac, direct, analyze

Options: --roots FILE (default roots.json), --results DIR (default results).
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from datetime import date
from pathlib import Path

from . import analyze, direct, guac, report, sbom

HERE = Path(__file__).resolve().parent.parent
WORK = HERE / ".work"
ROOTS = HERE / "roots.json"
RESULTS = HERE / "results"

# ecosyste.ms asks automated clients for a descriptive User-Agent
USER_AGENT = "guac-inherited-risk/0.1 (research script)"
REGISTRIES = {"npm": "npmjs.org", "pypi": "pypi.org", "go": "proxy.golang.org"}


def load(name: str):
    return json.loads((RESULTS / name).read_text())


def save(name: str, data) -> None:
    (RESULTS / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def http_json(url: str):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def latest(eco: str, name: str) -> str:
    if eco == "npm":
        return subprocess.run(["npm", "view", name, "version"], capture_output=True, text=True, check=True).stdout.strip()
    if eco == "pypi":
        return http_json(f"https://pypi.org/pypi/{name}/json")["info"]["version"]
    if eco == "go":
        out = subprocess.run(["go", "list", "-m", "-json", f"{name}@latest"], capture_output=True, text=True, check=True,
                             cwd=tempfile.gettempdir(), env={**os.environ, "GOWORK": "off", "GOFLAGS": "-mod=mod"})
        return json.loads(out.stdout)["Version"]
    raise ValueError(eco)


def step_top(n: int) -> None:
    """Most depended-on packages per ecosystem, ranked by ecosyste.ms dependent_packages_count."""
    spec: dict = {"_source": f"packages.ecosyste.ms dependent_packages_count, fetched {date.today()}"}
    for eco, registry in REGISTRIES.items():
        rows = http_json(f"https://packages.ecosyste.ms/api/v1/registries/{registry}/packages"
                         f"?sort=dependent_packages_count&order=desc&per_page={n}")
        spec[eco] = [{"name": r["name"], "dependents": r["dependent_packages_count"]} for r in rows]
    out = HERE / f"roots-top{n}.json"
    out.write_text(json.dumps(spec, indent=2) + "\n")
    print(f"wrote {out}")


def step_sbom() -> None:
    sboms = RESULTS / "sboms"
    sboms.mkdir(parents=True, exist_ok=True)
    spec = json.loads(ROOTS.read_text())
    resolved, skipped, peers = [], [], {}
    for eco, roots in spec.items():
        if eco.startswith("_"):
            continue
        for root in roots:
            root = dict(root)
            fname = f"{eco}-{root['name'].replace('/', '_').replace('@', '')}.cdx.json"
            try:
                if (sboms / fname).exists():  # resume: keep SBOMs from an earlier, interrupted run
                    bom = json.loads((sboms / fname).read_text())
                    root["version"] = bom["metadata"]["component"]["version"]
                    lock = WORK / f"{eco}-{root['name'].replace('/', '_')}" / "package-lock.json"
                    if eco == "npm" and lock.exists():
                        bom = sbom.add_npm_edges(bom, json.loads(lock.read_text()))
                else:
                    if root.get("version", "latest") == "latest":
                        root["version"] = latest(eco, root["name"])
                    bom = sbom.build(eco, root, WORK)
            except (subprocess.CalledProcessError, ValueError, KeyError, OSError) as err:
                reason = (getattr(err, "stderr", "") or str(err)).strip().splitlines()
                skipped.append({"ecosystem": eco, "name": root["name"], "reason": reason[-1][:200] if reason else ""})
                print(f"skip  {eco:5} {root['name']}: {skipped[-1]['reason']}", file=sys.stderr)
                continue
            (sboms / fname).write_text(json.dumps(bom, indent=1) + "\n")
            lock = WORK / f"{eco}-{root['name'].replace('/', '_')}" / "package-lock.json"
            if eco == "npm" and lock.exists():
                peers[f"file:///sboms/{fname}"] = sbom.npm_peer_edges(bom, json.loads(lock.read_text()))
            resolved.append({
                "ecosystem": eco,
                "name": root["name"],
                "version": root["version"],
                "purl": guac.purl_key(sbom.root_purl(eco, root["name"], root["version"])),
                "origin": f"file:///sboms/{fname}",
                "components": len(bom.get("components", [])),
                "sbom_edges": sum(len(d.get("dependsOn", [])) for d in bom.get("dependencies", [])),
            })
            print(f"{eco:5} {root['name']}@{root['version']}: {resolved[-1]['components']} components")
    save("roots.lock.json", resolved)
    save("skipped.json", skipped)
    save("peer_edges.json", peers)


def step_guac() -> None:
    with guac.server(log=WORK / "guacgql.log") as client:
        # run from the results dir so GUAC records origins as file:///sboms/<file>
        cwd = Path.cwd()
        os.chdir(RESULTS)
        try:
            guac.ingest(Path("sboms"), client, WORK / "ingest.log")
        finally:
            os.chdir(cwd)
        snap = guac.export(client)
    roots = load("roots.lock.json")
    packages = sorted({p for r in roots for p in analyze.tree(snap["edges"], r["origin"], r["purl"])})
    snap["version_sources"] = guac.version_sources(snap, packages, direct.Fetcher(RESULTS / "raw"))
    save("snapshot.json", snap)


def step_direct() -> None:
    snap = load("snapshot.json")
    roots = load("roots.lock.json")
    trees = [analyze.tree(snap["edges"], r["origin"], r["purl"]) for r in roots]
    packages = sorted({p for t in trees for p in t})
    earlier = load("direct.json") if (RESULTS / "direct.json").exists() else None
    save("direct.json", direct.collect(snap, packages, RESULTS / "raw", earlier))


def step_analyze() -> None:
    roots = load("roots.lock.json")
    edges = {r["origin"]: r["sbom_edges"] for r in roots}
    sboms = {r["origin"]: json.loads(p.read_text())
             for r in roots if (p := RESULTS / "sboms" / Path(r["origin"]).name).exists()}
    peers = load("peer_edges.json") if (RESULTS / "peer_edges.json").exists() else None
    result = analyze.analyze(roots, load("snapshot.json"), load("direct.json"), edges, sboms, peers)
    save("analysis.json", result)
    (RESULTS / "report.md").write_text(report.render(result, roots))
    print(f"wrote {RESULTS / 'report.md'}")


STEPS = {"sbom": step_sbom, "guac": step_guac, "direct": step_direct, "analyze": step_analyze}


def main(argv: list[str]) -> None:
    global ROOTS, RESULTS
    parser = argparse.ArgumentParser(prog="python -m gir", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("step", choices=[*STEPS, "all", "top"])
    parser.add_argument("n", nargs="?", type=int, default=50, help="packages per ecosystem for `top`")
    parser.add_argument("--roots", type=Path, default=ROOTS)
    parser.add_argument("--results", type=Path, default=RESULTS)
    args = parser.parse_args(argv)

    ROOTS, RESULTS = args.roots.resolve(), args.results.resolve()
    WORK.mkdir(exist_ok=True)
    if args.step == "top":
        step_top(args.n)
        return
    RESULTS.mkdir(exist_ok=True)
    for name in STEPS if args.step == "all" else [args.step]:
        STEPS[name]()


if __name__ == "__main__":
    main(sys.argv[1:])
