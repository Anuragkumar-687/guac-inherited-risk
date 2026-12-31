"""Answer the study's three questions from the GUAC export, then check them against the direct APIs.

Definitions (kept in one place so they are easy to argue with):

* A dependency is *weak* if its repository's aggregate Scorecard is below WEAK,
  or its exact version has at least one OSV advisory (aliases counted once).
* It is *unknown* if it is not weak and we have no Scorecard for it. Unknowns are
  reported next to the results, never folded into "not weak".
* A root is *well-scored* if its own repository scores at least WELL.
* A Scorecard check *fails* when it scores 0-4; -1 (not applicable or
  inconclusive) is excluded from the denominator and reported separately.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import date
from statistics import median

from .guac import purl_key

WEAK = 5.0
WELL = 7.0


def ecosystem_of(purl: str) -> str:
    return {"npm": "npm", "pypi": "pypi", "golang": "go"}[purl[4:].split("/", 1)[0]]


def package_name(purl: str) -> str:
    return purl.rsplit("@", 1)[0]


def tree(edges: list[dict], origin: str, root: str, skip: frozenset = frozenset()) -> dict[str, int]:
    """Shortest depth of every package reachable from root, using only this SBOM's declared edges.

    `skip` holds (from, to) edges to leave out, such as npm peer dependencies.
    """
    adj = defaultdict(set)
    for e in edges:
        if e["origin"] == origin and e["type"] == "DIRECT" and (e["from"], e["to"]) not in skip:
            adj[e["from"]].add(e["to"])
    depth = {root: 0}
    queue = deque([root])
    while queue:
        node = queue.popleft()
        for nxt in sorted(adj[node]):
            if nxt not in depth:
                depth[nxt] = depth[node] + 1
                queue.append(nxt)
    return depth


def alias_groups(ids: list[str], aliases: dict[str, list[str]]) -> int:
    """Number of distinct vulnerabilities once OSV aliases (GHSA/PYSEC/CVE...) are merged."""
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    for vid in ids:
        find(vid)
        for other in aliases.get(vid, []):
            parent[find(other)] = find(vid)
    return len({find(v) for v in ids})


class View:
    """Scorecards and vulnerabilities from one source ("guac" or "direct") over the same graph."""

    def __init__(self, snapshot: dict, cards: dict, vulns: dict, aliases: dict):
        self.sources = snapshot["sources"]
        self.cards = {k: v for k, v in cards.items() if v}
        self.vulns = vulns
        self.aliases = aliases

    def repo(self, purl: str) -> str | None:
        """Source repo for a package version, falling back to the name-level link."""
        return self.sources.get(purl) or self.sources.get(package_name(purl))

    def card(self, purl: str) -> dict | None:
        repo = self.repo(purl)
        return self.cards.get(repo) if repo else None

    def vuln_count(self, purl: str) -> int | None:
        ids = self.vulns.get(purl)
        return None if ids is None else alias_groups(ids, self.aliases)

    def status(self, purl: str, weak_below: float = WEAK) -> str:
        card = self.card(purl)
        if (self.vuln_count(purl) or 0) > 0 or (card and card["score"] < weak_below):
            return "weak"
        return "ok" if card else "unknown"


def q1_checks(packages_by_eco: dict[str, set[str]], view: View) -> dict:
    out = {}
    for eco, purls in sorted(packages_by_eco.items()):
        repos = {view.repo(p) for p in purls} & set(view.cards)
        stats: dict[str, Counter] = defaultdict(Counter)
        for repo in repos:
            for check, score in view.cards[repo]["checks"].items():
                stats[check]["na" if score < 0 else ("fail" if score < 5 else "pass")] += 1
        rows = []
        for check, c in stats.items():
            scored = c["fail"] + c["pass"]
            rows.append({
                "check": check,
                "repos": len(repos),
                "scored": scored,
                "fail": c["fail"],
                "fail_rate": round(c["fail"] / scored, 3) if scored else None,
                "na": c["na"],
            })
        rows.sort(key=lambda r: (-(r["fail_rate"] or 0), r["check"]))
        out[eco] = rows
    return out


def q2_roots(roots: list[dict], trees: dict[str, dict[str, int]], view: View) -> list[dict]:
    rows = []
    for r in roots:
        depth = trees[r["purl"]]
        deps = [p for p in depth if p != r["purl"]]
        status = {p: view.status(p) for p in deps}
        weak = [p for p in deps if status[p] == "weak"]
        card = view.card(r["purl"])
        rows.append({
            "root": r["purl"],
            "ecosystem": r["ecosystem"],
            "root_score": card["score"] if card else None,
            "well_scored": bool(card and card["score"] >= WELL),
            "deps": len(deps),
            "weak": len(weak),
            "vulnerable": sum(1 for p in deps if (view.vuln_count(p) or 0) > 0),
            "unknown": sum(1 for p in deps if status[p] == "unknown"),
            "shallowest_weak": min((depth[p] for p in weak), default=None),
        })
    return rows


def sensitivity(roots: list[dict], trees: dict[str, dict[str, int]], view: View,
                weak_cuts=(4.0, 5.0, 6.0), well_cuts=(6.0, 7.0, 8.0)) -> list[dict]:
    """How the question 2 answer moves with the two thresholds."""
    rows = []
    for well in well_cuts:
        well_roots = [r for r in roots if (c := view.card(r["purl"])) and c["score"] >= well]
        for weak in weak_cuts:
            hit = sum(1 for r in well_roots
                      if any(view.status(p, weak) == "weak" for p in trees[r["purl"]] if p != r["purl"]))
            rows.append({"well_at_least": well, "weak_below": weak, "well_scored": len(well_roots),
                         "with_weak_dep": hit})
    return rows


def without_peers(roots: list[dict], snapshot: dict, trees: dict[str, dict[str, int]],
                  peer_edges: dict[str, list[list[str]]], views: dict[str, View]) -> dict:
    """Question 2 again with npm peer-dependency edges left out of every tree.

    A peer is a requirement on the host project rather than something the package installs,
    so whether to count it is a judgment call; this shows how much it matters.
    """
    trimmed = {r["purl"]: tree(snapshot["edges"], r["origin"], r["purl"],
                               frozenset(map(tuple, peer_edges.get(r["origin"], []))))
               for r in roots}
    dropped = {r["purl"]: len(trees[r["purl"]]) - len(trimmed[r["purl"]]) for r in roots}
    q2 = {}
    for name, view in views.items():
        well = [r for r in roots if (c := view.card(r["purl"])) and c["score"] >= WELL]
        def hit(t):
            return sum(1 for r in well if any(view.status(p) == "weak" for p in t[r["purl"]] if p != r["purl"]))
        q2[name] = {"well_scored": len(well), "with_peers": hit(trees), "without_peers": hit(trimmed),
                    "changed": sorted(r["purl"] for r in well
                                      if any(view.status(p) == "weak" for p in trees[r["purl"]] if p != r["purl"])
                                      != any(view.status(p) == "weak" for p in trimmed[r["purl"]] if p != r["purl"]))}
    return {
        "peer_edges": sum(len(v) for v in peer_edges.values()),
        "roots_with_peer_only_packages": sum(1 for v in dropped.values() if v),
        "peer_only_packages": sum(dropped.values()),
        "most_affected": sorted(([k, v] for k, v in dropped.items() if v), key=lambda kv: (-kv[1], kv[0]))[:6],
        "q2": q2,
    }


def sbom_gaps(roots: list[dict], sboms: dict[str, dict], trees: dict[str, dict[str, int]], view: View) -> dict:
    """Components listed in an SBOM but not reachable from its root through dependsOn.

    Syft links npm packages through `dependencies` only, so peer and optional dependencies that
    npm installs (eslint for eslint plugins, fsevents, platform binaries) are listed without an edge
    and fall outside the root's tree.
    """
    per_root, by_eco = [], defaultdict(lambda: {"roots": 0, "roots_with_gaps": 0, "components": 0, "unlinked": 0})
    for r in roots:
        bom = sboms.get(r["origin"])
        if bom is None:
            continue
        root_ref = bom["metadata"]["component"].get("bom-ref")
        comps = {c["bom-ref"]: c for c in bom.get("components", [])
                 if c.get("purl") and not c["purl"].startswith(("pkg:golang/stdlib", f"pkg:{r['ecosystem']}/gir-root"))
                 and c["bom-ref"] != root_ref}
        adj = {d["ref"]: d.get("dependsOn", []) for d in bom.get("dependencies", [])}
        seen, stack = {root_ref}, [root_ref]
        while stack:
            for nxt in adj.get(stack.pop(), []):
                if nxt not in seen:
                    seen.add(nxt)
                    stack.append(nxt)
        unlinked = {purl_key(c["purl"]) for ref, c in comps.items() if ref not in seen} - set(trees[r["purl"]])
        eco = by_eco[r["ecosystem"]]
        eco["roots"] += 1
        eco["components"] += len(comps)
        eco["unlinked"] += len(unlinked)
        eco["roots_with_gaps"] += bool(unlinked)
        if unlinked:
            per_root.append({"root": r["purl"], "unlinked": len(unlinked),
                             "unlinked_weak": sum(1 for p in unlinked if view.status(p) == "weak")})
    per_root.sort(key=lambda x: -x["unlinked"])
    return {"by_ecosystem": dict(by_eco), "roots": per_root}


def q3_shared(roots: list[dict], trees: dict[str, dict[str, int]], view: View, top: int = 15) -> list[dict]:
    users: dict[str, set[str]] = defaultdict(set)
    reason: dict[str, str] = {}
    for r in roots:
        for p in trees[r["purl"]]:
            if p != r["purl"] and view.status(p) == "weak":
                name = package_name(p)
                users[name].add(r["purl"])
                card = view.card(p)
                if (view.vuln_count(p) or 0) > 0:
                    reason[name] = "osv"
                elif name not in reason:
                    reason[name] = f"scorecard {card['score']}" if card else "?"
    ranked = sorted(users.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:top]
    return [{"package": n, "roots": len(rs), "reason": reason[n]} for n, rs in ranked]


def days_between(a: str, b: str) -> int:
    return (date.fromisoformat(b) - date.fromisoformat(a)).days


def merge_cards(cards: dict, names: dict[str, str]) -> dict:
    """Scorecards keyed by current repo name: the newest one, preferring the current name's on a tie."""
    out: dict = {}
    for repo in sorted(cards, key=lambda r: (r in names, r)):
        card, name = cards[repo], names.get(repo, repo)
        if card and (not out.get(name) or card["date"] > out[name]["date"]):
            out[name] = card
        else:
            out.setdefault(name, None)
    return out


def merge_repo_names(snapshot: dict, direct: dict) -> tuple[dict, dict]:
    """Treat every name of a repository (old names, links into its folders) as one repository."""
    names = direct.get("repo_names", {})
    snapshot = {**snapshot, "scorecards": merge_cards(snapshot["scorecards"], names)}
    for key in ("sources", "version_sources"):
        snapshot[key] = {p: names.get(r, r) for p, r in snapshot.get(key, {}).items()}
    return snapshot, {**direct, "scorecards": merge_cards(direct["scorecards"], names)}


def crosscheck(roots, trees, snapshot, direct, guac_view, direct_view, sbom_edges, as_of: str) -> dict:
    repos = sorted(set(snapshot["sources"].values()))
    g, d = guac_view.cards, direct_view.cards
    both = [r for r in repos if r in g and r in d]
    lag = [days_between(g[r]["date"], d[r]["date"]) for r in both]
    delta = [abs(d[r]["score"] - g[r]["score"]) for r in both]
    flips = [r for r in both if (g[r]["score"] < WEAK) != (d[r]["score"] < WEAK)]

    all_pkgs = sorted({p for t in trees.values() for p in t})
    queryable = [p for p in all_pkgs if not p.startswith("pkg:golang/stdlib")]
    no_guac_vuln_node = [p for p in queryable if p not in snapshot["vulns"]]
    osv_disagree = [
        p for p in queryable
        if p in snapshot["vulns"]
        and (guac_view.vuln_count(p) or 0) != (direct_view.vuln_count(p) or 0)
    ]
    raw_vs_dedup = sum(len(snapshot["vulns"].get(p, [])) for p in queryable), sum(
        guac_view.vuln_count(p) or 0 for p in queryable
    )

    q2_g = {r["root"]: r for r in q2_roots(roots, trees, guac_view)}
    q2_d = {r["root"]: r for r in q2_roots(roots, trees, direct_view)}
    q2_changes = [
        {"root": k, "guac_weak": q2_g[k]["weak"], "direct_weak": q2_d[k]["weak"],
         "guac_well": q2_g[k]["well_scored"], "direct_well": q2_d[k]["well_scored"]}
        for k in q2_g
        if (q2_g[k]["weak"] > 0) != (q2_d[k]["weak"] > 0) or q2_g[k]["well_scored"] != q2_d[k]["well_scored"]
    ]

    guac_direct_edges = Counter(e["origin"] for e in snapshot["edges"] if e["type"] == "DIRECT")
    edge_gaps = {o: {"sbom": n, "guac": guac_direct_edges.get(o, 0)} for o, n in sbom_edges.items()
                 if guac_direct_edges.get(o, 0) != n}

    packages_without_source = [p for p in queryable if not guac_view.repo(p)]
    return {
        "as_of": as_of,
        "repos_mapped": len(repos),
        "packages": len(queryable),
        "packages_without_source": len(packages_without_source),
        "packages_without_source_by_eco": dict(Counter(ecosystem_of(p) for p in packages_without_source)),
        "scorecard_coverage": {
            "both": len(both),
            "guac_only": sum(1 for r in repos if r in g and r not in d),
            "api_only": sum(1 for r in repos if r in d and r not in g),
            "neither": sum(1 for r in repos if r not in g and r not in d),
        },
        "guac_scorecard_age_days_median": median(days_between(g[r]["date"], as_of) for r in g) if g else None,
        "api_scorecard_age_days_median": median(days_between(d[r]["date"], as_of) for r in d) if d else None,
        "api_newer_by_days": {"median": median(lag) if lag else None, "max": max(lag) if lag else None,
                              "over_30": sum(1 for x in lag if x > 30)},
        "score_abs_delta": {"median": round(median(delta), 2) if delta else None,
                            "at_least_1": sum(1 for x in delta if x >= 1)},
        "weak_flips": [{"repo": r, "guac": g[r]["score"], "api": d[r]["score"]} for r in flips],
        "osv": {"packages_with_no_guac_vuln_node": len(no_guac_vuln_node),
                "packages_count_disagrees": osv_disagree,
                "guac_raw_ids_vs_distinct": raw_vs_dedup},
        "q2_changes": q2_changes,
        "edge_gaps": edge_gaps,
    }


def analyze(roots: list[dict], snapshot: dict, direct: dict, sbom_edges: dict[str, int],
            sboms: dict[str, dict] | None = None, peer_edges: dict[str, list[list[str]]] | None = None) -> dict:
    linked = set(snapshot["sources"].values())
    snapshot, direct = merge_repo_names(snapshot, direct)
    trees = {r["purl"]: tree(snapshot["edges"], r["origin"], r["purl"]) for r in roots}
    guac_view = View(snapshot, snapshot["scorecards"], snapshot["vulns"], direct["aliases"])
    direct_view = View(snapshot, direct["scorecards"], direct["vulns"], direct["aliases"])

    # Ages are measured against the day the Scorecard API was queried (its newest result at
    # the time), so rerunning the analysis later gives the same numbers.
    as_of = direct.get("as_of") or date.today().isoformat()

    by_eco: dict[str, set[str]] = defaultdict(set)
    for r in roots:
        by_eco[r["ecosystem"]].update(trees[r["purl"]])

    result = {
        "definitions": {"weak_below": WEAK, "well_scored_at_least": WELL, "check_fail_below": 5},
        "roots": len(roots),
        "q1_checks_guac": q1_checks(by_eco, guac_view),
        "q1_checks_api": q1_checks(by_eco, direct_view),
        "q2_guac": q2_roots(roots, trees, guac_view),
        "q3_guac": q3_shared(roots, trees, guac_view),
        "q2_threshold_sensitivity": {"guac": sensitivity(roots, trees, guac_view),
                                     "api": sensitivity(roots, trees, direct_view)},
        "sbom_gaps": sbom_gaps(roots, sboms or {}, trees, guac_view),
        "crosscheck": crosscheck(roots, trees, snapshot, direct, guac_view, direct_view, sbom_edges, as_of),
    }
    names = direct.get("repo_names", {})
    result["crosscheck"]["repo_names"] = {
        "linked": len(linked),
        "folder_links": sum(1 for r in linked if r.startswith("github.com/") and r.count("/") > 2),
        "renamed": sum(1 for r in linked if r in names and r.count("/") == 2),
    }
    if snapshot.get("source_alternatives"):
        found = snapshot["version_sources"]
        result["crosscheck"]["version_sources"] = {
            "packages": len(snapshot["source_alternatives"]),
            "same_repo": sum(1 for repos in snapshot["source_alternatives"].values()
                             if len({names.get(r, r) for r in repos}) == 1),
            "versions": len(found),
            "without_repo": sum(1 for r in found.values() if not r),
            "guac_without_scorecard": sorted(p for p, r in found.items() if r and r not in snapshot["scorecards"]),
        }
    if peer_edges:
        result["npm_peer_edges"] = without_peers(roots, snapshot, trees, peer_edges,
                                                 {"guac": guac_view, "api": direct_view})
    return result
