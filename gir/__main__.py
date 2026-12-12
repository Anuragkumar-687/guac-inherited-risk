"""guac-inherited-risk: Syft SBOMs -> GUAC (deps.dev + OSV enrichment) -> the three study questions.

    python -m gir sbom      resolve roots.json and write anchored SBOMs to results/sboms/
    python -m gir guac      run GUAC, ingest the SBOMs, export results/snapshot.json
    python -m gir direct    query Scorecard API and OSV directly -> results/direct.json
    python -m gir analyze   results/analysis.json and results/report.md
    python -m gir all       all of the above
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

from . import analyze, direct, guac, report, sbom

HERE = Path(__file__).resolve().parent.parent
RESULTS = HERE / "results"
SBOMS = RESULTS / "sboms"
WORK = HERE / ".work"


def load(name: str):
    return json.loads((RESULTS / name).read_text())


def save(name: str, data) -> None:
    (RESULTS / name).write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def latest(eco: str, name: str) -> str:
    if eco == "npm":
        return subprocess.run(["npm", "view", name, "version"], capture_output=True, text=True, check=True).stdout.strip()
    if eco == "pypi":
        with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=60) as resp:
            return json.load(resp)["info"]["version"]
    if eco == "go":
        out = subprocess.run(["go", "list", "-m", "-json", f"{name}@latest"], capture_output=True, text=True, check=True,
                             cwd=tempfile.gettempdir(), env={**os.environ, "GOWORK": "off", "GOFLAGS": "-mod=mod"})
        return json.loads(out.stdout)["Version"]
    raise ValueError(eco)


def step_sbom() -> None:
    SBOMS.mkdir(parents=True, exist_ok=True)
    spec = json.loads((HERE / "roots.json").read_text())
    resolved = []
    for eco, roots in spec.items():
        for root in roots:
            root = dict(root)
            if root.get("version", "latest") == "latest":
                root["version"] = latest(eco, root["name"])
            fname = f"{eco}-{root['name'].replace('/', '_').replace('@', '')}.cdx.json"
            try:
                bom = sbom.build(eco, root, WORK)
            except (subprocess.CalledProcessError, ValueError) as err:
                print(f"skip {eco} {root['name']}: {err} {getattr(err, 'stderr', '')[:300]}", file=sys.stderr)
                continue
            (SBOMS / fname).write_text(json.dumps(bom, indent=1) + "\n")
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


def step_guac() -> None:
    with guac.server(log=WORK / "guacgql.log") as client:
        # run from results/ so GUAC records origins as file:///sboms/<file>
        cwd = Path.cwd()
        os.chdir(RESULTS)
        try:
            guac.ingest(Path("sboms"), client, WORK / "ingest.log")
        finally:
            os.chdir(cwd)
        save("snapshot.json", guac.export(client))


def step_direct() -> None:
    snap = load("snapshot.json")
    roots = load("roots.lock.json")
    trees = [analyze.tree(snap["edges"], r["origin"], r["purl"]) for r in roots]
    packages = sorted({p for t in trees for p in t})
    save("direct.json", direct.collect(snap, packages, RESULTS / "raw"))


def step_analyze() -> None:
    roots = load("roots.lock.json")
    edges = {r["origin"]: r["sbom_edges"] for r in roots}
    result = analyze.analyze(roots, load("snapshot.json"), load("direct.json"), edges)
    save("analysis.json", result)
    (RESULTS / "report.md").write_text(report.render(result, roots))
    print(f"wrote {RESULTS / 'report.md'}")


STEPS = {"sbom": step_sbom, "guac": step_guac, "direct": step_direct, "analyze": step_analyze}


def main(argv: list[str]) -> None:
    if not argv or argv[0] not in [*STEPS, "all"]:
        print(__doc__)
        sys.exit(2)
    WORK.mkdir(exist_ok=True)
    RESULTS.mkdir(exist_ok=True)
    for name in STEPS if argv[0] == "all" else [argv[0]]:
        STEPS[name]()


if __name__ == "__main__":
    main(sys.argv[1:])
