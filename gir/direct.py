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
spelling of the name. Set GITHUB_TOKEN to avoid GitHub's unauthenticated rate limit.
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
GITHUB_REPOS_API = "https://api.github.com/repos/"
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


def github_name(repo: str) -> str | None:
    """GitHub's own spelling of github.com/owner/name, or None if it can't be looked up."""
    if not repo.startswith("github.com/") or repo.count("/") != 2:
        return None
    headers = {"accept": "application/vnd.github+json"}
    if token := os.environ.get("GITHUB_TOKEN"):
        headers["authorization"] = f"Bearer {token}"
    req = urllib.request.Request(GITHUB_REPOS_API + repo.removeprefix("github.com/"), headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return "github.com/" + json.load(resp)["full_name"]
    except (urllib.error.URLError, TimeoutError, KeyError, ValueError):
        return None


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
               lookup: Callable[[str], str | None] = github_name,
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


def collect(snapshot: dict, packages: list[str], raw: Path) -> dict:
    fetch = Fetcher(raw)
    repos = sorted(set(snapshot["sources"].values()))
    # stdlib is not a package OSV or Scorecard can describe
    queryable = [p for p in packages if not p.startswith("pkg:golang/stdlib")]
    vulns, aliases = osv(queryable, fetch)
    cards, respelled = scorecards(repos, fetch)
    return {"scorecards": cards, "scorecard_names": respelled, "vulns": vulns, "aliases": aliases}
