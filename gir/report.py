"""Render analysis.json as a short Markdown report."""

from __future__ import annotations

from collections import defaultdict


def pct(n: int, d: int) -> str:
    return f"{n}/{d} ({100 * n / d:.0f}%)" if d else "n/a"


def short(purl: str) -> str:
    return purl.split("/", 1)[1]


def render(result: dict, roots: list[dict]) -> str:
    x = result["crosscheck"]
    out = ["# Inherited supply-chain risk through GUAC: pilot report", ""]
    by_eco = defaultdict(list)
    for r in roots:
        by_eco[r["ecosystem"]].append(r)
    out += [
        f"{len(roots)} roots ({', '.join(f'{len(v)} {k}' for k, v in sorted(by_eco.items()))}), "
        f"{x['packages']} unique package versions, {x['repos_mapped']} source repositories.",
        "",
        f"Definitions: weak = aggregate Scorecard < {result['definitions']['weak_below']} or >= 1 OSV advisory "
        f"(aliases merged); well-scored root = Scorecard >= {result['definitions']['well_scored_at_least']}; "
        "a check fails at 0-4, and -1 is left out of the denominator.",
        "",
        "## Q1. Which Scorecard checks fail most often? (GUAC Scorecards, unique repos)",
        "",
    ]
    q1 = result["q1_checks_guac"]
    checks = sorted({row["check"] for rows in q1.values() for row in rows})
    rate = {eco: {row["check"]: row for row in rows} for eco, rows in q1.items()}
    ecos = sorted(q1)
    out.append("| Check | " + " | ".join(f"{e} fail (n)" for e in ecos) + " |")
    out.append("|---|" + "---:|" * len(ecos))
    order = sorted(checks, key=lambda c: -sum((rate[e].get(c, {}).get("fail_rate") or 0) for e in ecos))
    for c in order:
        cells = []
        for e in ecos:
            row = rate[e].get(c)
            cells.append(f"{100 * row['fail_rate']:.0f}% ({row['scored']})" if row and row["fail_rate"] is not None else "–")
        out.append(f"| {c} | " + " | ".join(cells) + " |")

    out += ["", "## Q2. Do well-scored roots inherit weak dependencies? (GUAC view)", ""]
    out.append("| Root | Score | Deps | Weak | Vulnerable | Unknown | Shallowest weak |")
    out.append("|---|---:|---:|---:|---:|---:|---:|")
    q2 = result["q2_guac"]
    for r in q2:
        if r["well_scored"]:
            out.append(f"| {short(r['root'])} | {r['root_score']} | {r['deps']} | {r['weak']} | {r['vulnerable']} | "
                       f"{r['unknown']} | {r['shallowest_weak'] if r['shallowest_weak'] is not None else '–'} |")
    well = [r for r in q2 if r["well_scored"]]
    out += ["", f"{pct(sum(1 for r in well if r['weak']), len(well))} well-scored roots have at least one weak "
            f"dependency; {pct(sum(1 for r in well if r['vulnerable']), len(well))} have a dependency with a known OSV advisory.", ""]

    sens = result.get("q2_threshold_sensitivity")
    if sens:
        out += ["### How the answer depends on the thresholds", "",
                "Well-scored roots with at least one weak dependency, for different cut-offs "
                "(GUAC Scorecards / Scorecard API):", "",
                "| Well-scored at | weak < 4 | weak < 5 | weak < 6 |", "|---|---:|---:|---:|"]
        for well in sorted({row["well_at_least"] for row in sens["guac"]}):
            cells = []
            for weak in (4.0, 5.0, 6.0):
                g = next(x for x in sens["guac"] if x["well_at_least"] == well and x["weak_below"] == weak)
                a = next(x for x in sens["api"] if x["well_at_least"] == well and x["weak_below"] == weak)
                cells.append(f"{g['with_weak_dep']}/{g['well_scored']} · {a['with_weak_dep']}/{a['well_scored']}")
            out.append(f"| >= {well:g} | " + " | ".join(cells) + " |")
        out.append("")

    peers = result.get("npm_peer_edges")
    if peers:
        g, a = peers["q2"]["guac"], peers["q2"]["api"]
        out += ["### Peer dependencies", "",
                "npm lists peer dependencies as requirements on the host project, not as packages the dependent "
                f"installs. {peers['peer_edges']} edges in the npm SBOMs exist only because of a peer dependency. "
                f"Leaving them out removes {peers['peer_only_packages']} packages from "
                f"{peers['roots_with_peer_only_packages']} trees (" + ", ".join(
                    f"{short(k)} {v}" for k, v in peers["most_affected"]) + ").", "",
                f"Well-scored roots with a weak dependency, with and without peer edges: "
                f"{g['with_peers']}/{g['well_scored']} and {g['without_peers']}/{g['well_scored']} (GUAC Scorecards), "
                f"{a['with_peers']}/{a['well_scored']} and {a['without_peers']}/{a['well_scored']} (Scorecard API)."
                + (" Roots that change: " + ", ".join(short(r) for r in sorted(set(g["changed"]) | set(a["changed"]))) + "."
                   if g["changed"] or a["changed"] else ""), ""]

    gaps = result.get("sbom_gaps")
    if gaps and gaps["by_ecosystem"]:
        out += ["## Components the SBOM lists but does not link to the root", "",
                "Packages present in an SBOM but not reachable from its root through `dependsOn`, so they fall "
                "outside the tree used above. Syft on its own links npm packages through `dependencies` only; the "
                "pipeline rebuilds npm edges from `package-lock.json`, so peer and optional dependencies that npm "
                "installs are linked.", "",
                "| Ecosystem | Roots with gaps | Unlinked / listed components |", "|---|---:|---:|"]
        for eco, g in sorted(gaps["by_ecosystem"].items()):
            out.append(f"| {eco} | {g['roots_with_gaps']} of {g['roots']} | {g['unlinked']} / {g['components']} |")
        top = gaps["roots"][:8]
        if top:
            out += ["", "Most affected roots: " + ", ".join(
                f"{short(x['root'])} ({x['unlinked']} unlinked, {x['unlinked_weak']} weak)" for x in top) + "."]
        out.append("")

    out += ["## Q3. Shared weak points (GUAC view)", "", "| Package | Roots depending on it | Why weak |", "|---|---:|---|"]
    for row in result["q3_guac"]:
        out.append(f"| {row['package'][4:]} | {row['roots']} | {row['reason']} |")

    cov = x["scorecard_coverage"]
    out += [
        "",
        "## Does going through GUAC change the answers?",
        "",
        "Same graph, two sources of enrichment: GUAC's built-in deps.dev and OSV enrichment versus calling the "
        "Scorecard API and OSV directly.",
        "",
        f"- **Scorecard freshness.** GUAC's Scorecards (from deps.dev) have a median age of "
        f"{x['guac_scorecard_age_days_median']:g} days, against {x['api_scorecard_age_days_median']:g} days for the Scorecard API "
        f"(as of {x['as_of']}). "
        f"For {x['api_newer_by_days']['over_30']} of {cov['both']} repos the API result is more than 30 days newer.",
        f"- **Scores move.** The median absolute difference is {x['score_abs_delta']['median']}, but "
        f"{x['score_abs_delta']['at_least_1']} repos differ by a point or more and {len(x['weak_flips'])} cross the "
        f"weak threshold.",
        f"- **Question 2 changes.** {len(x['q2_changes'])} of {len(roots)} roots change either their well-scored status or "
        "whether they have a weak dependency: " + ", ".join(short(c["root"]) for c in x["q2_changes"]) + ".",
        f"- **Coverage.** Of {x['repos_mapped']} mapped repos: {cov['both']} have a Scorecard in both, {cov['guac_only']} "
        f"only through deps.dev, {cov['api_only']} only in the API, {cov['neither']} in neither.",
        f"- **Lost source links.** {x['packages_without_source']} package versions have no source repository in GUAC "
        f"({', '.join(f'{v} {k}' for k, v in x['packages_without_source_by_eco'].items())}), so they show up as unknown.",
        f"- **Repository names.** GUAC's source links use {x['repo_names']['linked']} names for "
        f"{x['repos_mapped']} repositories: {x['repo_names']['folder_links']} are links into a folder of a repo and "
        f"{x['repo_names']['renamed']} are old names of renamed repos. They are merged before anything is counted.",
    ] + ([
        f"- **Per-version source repos.** GUAC attaches each version's source repo to the package name, so "
        f"{vs['packages']} packages whose versions name different repos are linked to all of them. For "
        f"{vs['same_repo']} of these the names are old and new names of one repo. "
        f"The pipeline looks up the repo of each of their {vs['versions']} versions on deps.dev instead"
        + (f" ({vs['without_repo']} have none)" if vs["without_repo"] else "")
        + f"; {len(vs['guac_without_scorecard'])} versions come from a repo with no Scorecard in GUAC and count as "
        "unknown rather than borrowing another repo's score"
        + (": " + ", ".join(short(p) for p in vs["guac_without_scorecard"]) if vs["guac_without_scorecard"] else "")
        + ".",
    ] if (vs := x.get("version_sources")) else []) + [
        f"- **Alias double counting.** GUAC stores {x['osv']['guac_raw_ids_vs_distinct'][0]} vulnerability IDs that collapse "
        f"to {x['osv']['guac_raw_ids_vs_distinct'][1]} distinct advisories once OSV aliases are merged.",
        f"- **OSV agreement.** {len(x['osv']['packages_count_disagrees'])} packages disagree between GUAC's OSV enrichment "
        "and a direct OSV query.",
        f"- **Edges.** {'Every' if not x['edge_gaps'] else 'Not every'} SBOM's declared edges came back out of GUAC unchanged.",
        "",
    ]
    return "\n".join(out)
