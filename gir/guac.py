"""Run GUAC locally, ingest SBOMs with its own enrichment, and export what it knows.

Everything here goes through GUAC: the dependency edges come from the ingested
SBOMs, source repositories and Scorecards come from GUAC's deps.dev enrichment
(`--add-depsdev-on-ingest`), and vulnerabilities from its OSV enrichment
(`--add-vuln-on-ingest`). Nothing is fetched around GUAC in this module.
"""

from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from contextlib import contextmanager
from pathlib import Path
from urllib.parse import unquote

GOBIN = Path(os.environ.get("GOBIN", Path.home() / "go" / "bin"))


def purl_key(purl: str) -> str:
    """Normalise a purl for joining: drop qualifiers, decode %40, lowercase PyPI names."""
    purl = unquote(purl.split("#", 1)[0].split("?", 1)[0])
    if purl.startswith("pkg:pypi/"):
        purl = purl.lower().replace("_", "-")
    return purl


def package_purl(pkg: dict, allow_name: bool = False) -> str | None:
    """GUAC package trie node -> purl key.

    Version-less nodes (GUAC attaches deps.dev source links at the package-name
    level) return the name-only purl when allow_name is set, otherwise None.
    """
    ns = pkg["namespaces"][0]
    name = ns["names"][0]
    prefix = f"{ns['namespace']}/" if ns.get("namespace") else ""
    base = f"pkg:{pkg['type']}/{prefix}{name['name']}"
    if not name.get("versions"):
        return purl_key(base) if allow_name else None
    return purl_key(f"{base}@{name['versions'][0]['version']}")


def source_repo(src: dict) -> str:
    ns = src["namespaces"][0]
    return f"{ns['namespace']}/{ns['names'][0]['name']}".lower()


class Client:
    def __init__(self, url: str):
        self.url = url

    def query(self, q: str) -> dict:
        req = urllib.request.Request(
            self.url, data=json.dumps({"query": q}).encode(), headers={"content-type": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=300) as resp:
            body = json.load(resp)
        if body.get("errors"):
            raise RuntimeError(body["errors"])
        return body["data"]


@contextmanager
def server(port: int = 8088, log: Path | None = None):
    """Start an in-memory guacgql and stop it on exit."""
    out = open(log, "w") if log else subprocess.DEVNULL
    proc = subprocess.Popen(
        [str(GOBIN / "guacgql"), "--gql-backend", "keyvalue", "--kv-store", "memmap", "--gql-listen-port", str(port)],
        stdout=out,
        stderr=subprocess.STDOUT,
    )
    client = Client(f"http://localhost:{port}/query")
    try:
        for _ in range(60):
            try:
                client.query("{ __typename }")
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise RuntimeError("guacgql did not start")
        yield client
    finally:
        proc.terminate()
        proc.wait(timeout=30)
        if hasattr(out, "close"):
            out.close()


def ingest(sbom_dir: Path, client: Client, log: Path) -> None:
    """Ingest every SBOM in sbom_dir with GUAC's deps.dev and OSV enrichment turned on."""
    cmd = [
        str(GOBIN / "guacone"), "collect", "files", str(sbom_dir),
        "--gql-addr", client.url,
        "--add-depsdev-on-ingest",
        "--add-vuln-on-ingest",
    ]
    with open(log, "w") as fh:
        subprocess.run(cmd, check=True, stdout=fh, stderr=subprocess.STDOUT)


PKG = "{ type namespaces { namespace names { name versions { version } } } }"
SRC = "{ namespaces { namespace names { name } } }"


def export(client: Client) -> dict:
    """Read edges, source mappings, Scorecards and vulnerabilities back out of GUAC."""
    snap: dict = {"edges": [], "sources": {}, "scorecards": {}, "vulns": {}}

    deps = client.query(
        f"{{ IsDependency(isDependencySpec: {{}}) {{ dependencyType origin package {PKG} dependencyPackage {PKG} }} }}"
    )["IsDependency"]
    for d in deps:
        src, dst = package_purl(d["package"]), package_purl(d["dependencyPackage"])
        if src and dst:
            snap["edges"].append({"origin": d["origin"], "from": src, "to": dst, "type": d["dependencyType"]})

    linked: dict[str, set[str]] = {}
    for h in client.query(f"{{ HasSourceAt(hasSourceAtSpec: {{}}) {{ package {PKG} source {SRC} }} }}")["HasSourceAt"]:
        purl = package_purl(h["package"], allow_name=True)
        if purl:
            linked.setdefault(purl, set()).add(source_repo(h["source"]))

    cards = client.query(
        f"{{ scorecards(scorecardSpec: {{}}) {{ source {SRC} scorecard {{ aggregateScore timeScanned checks {{ check score }} }} }} }}"
    )["scorecards"]
    for c in cards:
        repo = source_repo(c["source"])
        card = c["scorecard"]
        prev = snap["scorecards"].get(repo)
        if prev is None or card["timeScanned"] > prev["date"]:
            snap["scorecards"][repo] = {
                "score": round(card["aggregateScore"], 1),
                "date": card["timeScanned"][:10],
                "checks": {k["check"]: k["score"] for k in card["checks"]},
            }

    # deps.dev can link one package name to several repos (old and new homes, such as
    # es128/glob-parent and gulpjs/glob-parent). Pick one the same way every run: a repo
    # with a Scorecard first, then by name, and keep the others for the report.
    snap["source_alternatives"] = {}
    for purl, repos in sorted(linked.items()):
        ranked = sorted(repos, key=lambda r: (r not in snap["scorecards"], r))
        snap["sources"][purl] = ranked[0]
        if len(ranked) > 1:
            snap["source_alternatives"][purl] = ranked

    vulns = client.query(
        f"{{ CertifyVuln(certifyVulnSpec: {{}}) {{ package {PKG} vulnerability {{ type vulnerabilityIDs {{ vulnerabilityID }} }} }} }}"
    )["CertifyVuln"]
    for v in vulns:
        purl = package_purl(v["package"])
        if not purl:
            continue
        ids = snap["vulns"].setdefault(purl, [])  # an empty list means "scanned, nothing found"
        if v["vulnerability"]["type"] != "novuln":
            ids.extend(i["vulnerabilityID"].upper() for i in v["vulnerability"]["vulnerabilityIDs"])

    snap["edges"].sort(key=lambda e: (e["origin"], e["from"], e["to"]))
    snap["vulns"] = {k: sorted(set(v)) for k, v in sorted(snap["vulns"].items())}
    return snap
