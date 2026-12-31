"""Direct-API baseline: the same questions answered without GUAC.

For every repository GUAC mapped, ask the Scorecard API (api.securityscorecards.dev)
directly. For every package version in the SBOMs, ask OSV directly. This is what
most exploratory pilots do, so comparing it with the GUAC export shows what
GUAC's enrichment adds, drops or ages.

Responses are cached under raw/ so a rerun is reproducible. Failures are never
cached, so a resumed run retries them (the pitfall described in ossf/wg-bear#71).

GUAC stores repository names in lowercase, but the Scorecard API is case-sensitive:
a lowercased name can 404, or return a record that was last written years ago
(ossf/wg-bear#101). When that happens the lookup is retried with GitHub's own
spelling of the name.

GUAC also keeps whatever name a package's metadata uses, so one repository can appear as
an old name, a new name and links into its folders. repo_names maps those to a single
name, and the analysis merges them. Resolving names needs GITHUB_TOKEN.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from datetime import date, timedelta
from pathlib import Path
from typing import Callable

SCORECARD_API = "https://api.securityscorecards.dev/projects/"
GITHUB_GRAPHQL = "https://api.github.com/graphql"
# A lowercase result older than this is treated as a sign of the casing problem.
STALE_AFTER_DAYS = 365
OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"


class Fetcher:
    def __init__(self, cache: Path):
        self.cache = cache
        cache.mkdir(parents=True, exist_ok=True)

    def get(self, url: str, body: dict | None = None) -> dict | None:
        """Return parsed JSON, None for 404. Retries 429/5xx/network errors; caches answers (including 404), never failures."""
        key = hashlib.sha256((url + json.dumps(body, sort_keys=True)).encode()).hexdigest()[:32]
        path = self.cache / f"{key}.json"
        if path.exists():
            return json.loads(path.read_text())["body"]

        data = json.dumps(body).encode() if body is not None else None
        for attempt in range(4):
            req = urllib.request.Request(url, data=data, headers={"content-type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    parsed = json.load(resp)
                break
            except urllib.error.HTTPError as err:
                if err.code == 404:
                    parsed = None
                    break
                if err.code != 429 and err.code < 500:
                    raise
            except (urllib.error.URLError, TimeoutError):
                pass
            time.sleep(2**attempt)
        else:
            raise RuntimeError(f"giving up on {url}")

        path.write_text(json.dumps({"url": url, "body": parsed}))
        return parsed


def repo_root(repo: str) -> str:
    """github.com/owner/name for links into a repo, such as babel's .../tree/master/packages/babel-core."""
    return "/".join(repo.split("/")[:3]) if repo.startswith("github.com/") else repo


def _graphql(query: str) -> dict:
    token = os.environ.get("GITHUB_TOKEN")
    if not token:
        raise RuntimeError("set GITHUB_TOKEN: repository names are resolved through the GitHub API")
    req = urllib.request.Request(GITHUB_GRAPHQL, data=json.dumps({"query": query}).encode(),
                                 headers={"authorization": f"Bearer {token}", "content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.load(resp)


def github_names(repos: list[str], post: Callable[[str], dict] = _graphql) -> dict[str, str]:
    """GitHub's current name for each github.com/owner/name, following renames.

    Repos that no longer exist are left out. Any other error is raised, since a repo that
    silently fails to resolve would be counted under each of its names again.
    """
    repos = [r for r in repos if r.startswith("github.com/") and r.count("/") == 2]
    names = {}
    for i in range(0, len(repos), 80):
        chunk = repos[i : i + 80]
        fields = []
        for n, repo in enumerate(chunk):
            _, owner, name = repo.split("/")
            fields.append(f"r{n}: repository(owner: {json.dumps(owner)}, name: {json.dumps(name)}) {{ nameWithOwner }}")
        res = post("{ " + " ".join(fields) + " }")
        if bad := [e for e in res.get("errors", []) if e.get("type") != "NOT_FOUND"]:
            raise RuntimeError(f"GitHub name lookup failed: {bad[0].get('message')}")
        for n, repo in enumerate(chunk):
            if found := res["data"][f"r{n}"]:
                names[repo] = "github.com/" + found["nameWithOwner"]
    return names


def _card(repo: str, fetch: Fetcher) -> dict | None:
    card = fetch.get(SCORECARD_API + repo)
    if card is None:
        return None
    return {
        "score": card.get("score"),
        "date": (card.get("date") or "")[:10],
        "checks": {c["name"]: c["score"] for c in card.get("checks", [])},
    }


def scorecards(repos: list[str], fetch: Fetcher,
               lookup: Callable[[str], str | None],
               today: date | None = None) -> tuple[dict, dict]:
    """Scorecard per repo, keyed by GUAC's (lowercase) name, plus the names that had to be respelled."""
    cutoff = ((today or date.today()) - timedelta(days=STALE_AFTER_DAYS)).isoformat()
    out, respelled = {}, {}
    for repo in repos:
        card = _card(repo, fetch)
        if card is None or card["date"] < cutoff:
            name = lookup(repo)
            if name and name != repo:
                retry = _card(name, fetch)
                if retry and (card is None or retry["date"] > card["date"]):
                    card = retry
                    respelled[repo] = name
        out[repo] = card
    return out, respelled


def osv(purls: list[str], fetch: Fetcher) -> tuple[dict, dict]:
    """Exact-version OSV matches per purl, plus alias groups for every vuln seen."""
    vulns: dict[str, list[str]] = {}
    for i in range(0, len(purls), 500):
        chunk = purls[i : i + 500]
        res = fetch.get(OSV_BATCH, {"queries": [{"package": {"purl": p}} for p in chunk]})
        for purl, result in zip(chunk, res["results"]):
            vulns[purl] = sorted(v["id"].upper() for v in result.get("vulns", []))

    aliases = {}
    for vid in sorted({v for ids in vulns.values() for v in ids}):
        rec = fetch.get(OSV_VULN + vid) or {}
        aliases[vid] = sorted({a.upper() for a in rec.get("aliases", [])} | {vid})
    return vulns, aliases


def newest(cards: dict) -> str | None:
    return max((c["date"] for c in cards.values() if c), default=None)


def collect(snapshot: dict, packages: list[str], raw: Path, earlier: dict | None = None) -> dict:
    """`earlier` is the previous direct.json, if any, for a run that tops up the cache.

    Spellings that worked before are reused, because a repo can move after its Scorecard was
    published and the new name then has no result. The as-of date is kept too, so a few
    results fetched later don't make all the others look older. Delete raw/ and direct.json
    to start fresh.
    """
    earlier = earlier or {}
    spelled = earlier.get("scorecard_names", {})
    fetch = Fetcher(raw)
    linked = sorted(set(snapshot["sources"].values()))
    repos = sorted({repo_root(r) for r in linked})
    names = github_names(repos)
    # stdlib is not a package OSV or Scorecard can describe
    queryable = [p for p in packages if not p.startswith("pkg:golang/stdlib")]
    vulns, aliases = osv(queryable, fetch)
    cards, respelled = scorecards(repos, fetch, lambda r: spelled.get(r) or names.get(r))
    current = {r: names.get(repo_root(r), repo_root(r)).lower() for r in linked}
    as_of = earlier.get("as_of") or newest(earlier.get("scorecards", {})) or newest(cards)
    return {"as_of": as_of, "scorecards": cards, "scorecard_names": respelled, "vulns": vulns, "aliases": aliases,
            "repo_names": {r: c for r, c in current.items() if c != r}}
