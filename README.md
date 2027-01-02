# guac-inherited-risk

[![test](https://github.com/Anuragkumar-687/guac-inherited-risk/actions/workflows/test.yml/badge.svg)](https://github.com/Anuragkumar-687/guac-inherited-risk/actions/workflows/test.yml)

A small, reproducible pilot for the OpenSSF BEAR question *"do projects with good
Scorecard scores still inherit risk from weak or vulnerable dependencies?"*, built
the way the project describes it: **Syft SBOMs → GUAC → Scorecard + OSV**, with the
three study questions answered from what GUAC knows.

It also answers a methodology question: **does going through GUAC change the answers**
compared with calling the Scorecard API and OSV directly, as most quick pilots do?

## At a glance

On the 50 most depended-on packages per ecosystem (147 roots, 1,687 package versions, 907 repos):

- **Hidden dependency risk.** 20 of the 39 well-scored roots (Scorecard >= 7) depend on at least one
  weak package, and 8 on a package with a known OSV advisory. Depending on the thresholds, that is
  anywhere from 15 to 22 of 39 ([table](#thresholds)).
- **The data source matters.** Through GUAC, Scorecards come from deps.dev and are dated 2026-08-24.
  Against the Scorecard API, 47 repos cross the "< 5" line and 25 of 147 roots change their answer.
- **Missing data has causes.** 150 package versions lose their source link in GUAC because of URL forms
  it rejects. Syft's npm SBOMs left 1,283 installed peer and optional dependencies unlinked from the
  root and linked some packages to the wrong copy of a dependency; the pipeline now builds npm edges
  from `package-lock.json` ([details](#incomplete-sboms)).
- **Shared weak points.** `picocolors` (Scorecard 3.2) is in 18 of the 50 npm trees,
  `escape-string-regexp` (3.7) and `supports-color` (4.2) in 16, `js-tokens` (2.9) in 15.

Upstream work that came out of this pilot:

- guacsec/guac#3364: normalize `http://` and scp-style source URLs from deps.dev (builds on #3363)
- guacsec/guac#3365: deps.dev lookup errors were hidden behind a missing metrics counter
- google/deps.dev#432: deps.dev Scorecard data has not been refreshed since 2026-08-24
- anchore/syft#5746: npm `package-lock.json` optional and peer dependencies get no relationships
- ossf/wg-bear#94: write-up and open questions for the BEAR project

Results for 24 roots (8 npm, 8 PyPI, 8 Go) are in [`results/report.md`](results/report.md).
A larger run over the 50 most depended-on packages per ecosystem (ranked by
[ecosyste.ms](https://packages.ecosyste.ms) dependents; 147 of 150 resolved) is in
[`results-top50/report.md`](results-top50/report.md).

## Pipeline

```
roots.json ──► sbom   one throwaway workspace per root (npm lock / uv lock / go mod tidy)
                      Syft → CycloneDX 1.6, re-anchored on the real root package
                      Go: edges added from `go mod graph` (Syft emits none for Go)
                      npm: edges rebuilt from package-lock.json (peer edges listed
                      in peer_edges.json)
          ──► guac    in-memory guacgql, `guacone collect files`
                      with --add-depsdev-on-ingest (sources + Scorecards) and
                      --add-vuln-on-ingest (OSV); export via GraphQL
          ──► direct  Scorecard API + OSV queried directly for the same repos/versions
          ──► analyze Q1 check failure rates, Q2 inherited weak deps, Q3 shared weak
                      packages, and a GUAC-vs-direct comparison
```

Only the Python standard library is used. External tools: `syft`, `npm`, `uv`, `go`,
and GUAC's `guacone`/`guacgql`:

```bash
brew install syft
go install github.com/guacsec/guac/cmd/guacone@v1.1.0
go install github.com/guacsec/guac/cmd/guacgql@v1.1.0
export GITHUB_TOKEN=...     # for the direct step, to follow renamed repos
python3 -m gir all          # or: sbom | guac | direct | analyze
python3 -m gir top 50       # roots-top50.json from ecosyste.ms
python3 -m gir all --roots roots-top50.json --results results-top50
python3 -m unittest discover -s tests -t .
```

The SBOMs, GUAC export (`snapshot.json`), direct-API responses (`raw/`) and analysis
are committed, so `python3 -m gir analyze` reproduces the report offline. CI checks that it
reproduces byte for byte on every push.

### Check npm edges against an installation

After the `sbom` step, use the **same** workspace and anchored SBOM to check which
exact parent and child versions npm linked. For example, for a locally generated
Rollup run with `--results results-top50`:

```bash
python3 -m gir.check_npm results-top50/sboms/npm-rollup.cdx.json .work/npm-rollup \
  --target host --target linux/x64/glibc --target win32/x64
```

This optional check needs npm (tested with 10.9.8 and 11.6.2). The repository
doesn't include the original lockfiles. Resolving the same root again can change
transitive versions. Use a trusted workspace. Each target gets a temporary copy
of only `package.json` and `package-lock.json`. The check runs `npm ci` with
lifecycle scripts disabled, dev dependencies omitted and peers and optionals
included. It may download packages. The default target is the host. Other
targets use npm's OS, CPU and optional libc overrides on the same machine.
They describe installation layouts and cannot establish native runtime behavior.

The JSON includes the npm version and lockfile hash. For each target,
`sbom_reachable_edges` counts links from the study root across the full SBOM.
`installed_edges` follows `npm query '*'` locations from that root. Both
exclude the wrapper. If npm installs the same name and version in several
locations, the check resolves each copy's children separately and combines
their links to match the SBOM's single entry for that version. Each distinct
parent and child version pair counts once.

Missing components, missing edges and extra links between
installed versions fail the check. For example, linking a parent to both
versions of `glob-parent` when it resolves only one produces an extra edge.
Links from installed parents to packages outside that target appear separately
in `outside_target_edges` and can be valid for other platforms.

Exit codes are 0 for a match on every target, 1 for a mismatch and 2 for
unusable input or a failed command. Failed npm commands include npm's stderr
when available. Duplicate query locations and multiple SBOM references for
one name and version remain ambiguous and fail the check. The SBOM and study
reports stay unchanged.

## What going through GUAC changes

From the 2026-12-13 run, with Scorecard API lookups redone on 2026-12-14 (details in the report):

1. **GUAC's Scorecards are about 3.5 months old.** GUAC takes Scorecards from deps.dev,
   and deps.dev still serves results dated 2026-08-24 (median age 112 days, against 14
   for the Scorecard API). 16 repositories cross the weak threshold depending on the
   source, and 5 of 24 roots change their well-scored status or whether they have a
   weak dependency (question 2). Any pipeline that reads
   Scorecards from deps.dev, with or without GUAC, inherits this.
2. **Source links with `git://`, `http://` or `git@host:path` URLs are dropped.**
   `helpers.VcsToSrc` accepts only `https://` on known hosts and `<tool>+<transport>://`.
   deps.dev returns bare `git://` for many old npm packages (`debug`, `once`, `inherits`,
   `safe-buffer`, `form-data`…), so 33 of 383 package versions have no source and no
   Scorecard in GUAC and count as *unknown*. The `git://` case is guacsec/guac#3362
   (fix in #3363); `http://` and scp-style URLs are not covered by that fix.
3. **Vulnerability IDs are not alias-merged.** GUAC stores GHSA, PYSEC and GO IDs
   separately: 61 IDs are 46 distinct advisories.
4. **GUAC keeps the edges it is given.** Once each SBOM is anchored on its root package, every
   `dependsOn` edge comes back out of GUAC unchanged, and edges stay attributable to their SBOM
   through `origin`, so roots that share packages don't leak edges into each other's trees.
   The edges Syft never writes are a different problem ([below](#incomplete-sboms)).

Setup pitfalls worth knowing:

- Syft 1.57 writes CycloneDX **1.7** by default; GUAC v1.1.0 classifies it as UNKNOWN and
  ingests nothing (`0 of N were successful`). Use `-o cyclonedx-json@1.6` until a release
  includes guacsec/guac#3120.
- Scanning a workspace makes the directory the SBOM's root, with no edge to the package
  you care about. Re-anchor `metadata.component` on the root package.
- GUAC logs deps.dev version-lookup failures only at debug level; at info level you see an
  unrelated `failed to add counter ... not found` message instead (guacsec/guac#3365).
- GUAC stores repository names in lowercase, but the Scorecard API is case-sensitive
  (ossf/wg-bear#101). `pycqa/isort` returns a 2022-08-15 result and `peculiarventures/x509`
  returns 404, while `PyCQA/isort` and `PeculiarVentures/x509` return current ones. The
  direct step retries with GitHub's own spelling when a lookup 404s or is more than a year
  old.
- One repository can have several names in GUAC: an old name, a new one, and links into its
  folders (`babel/babel/tree/master/packages/...`). The direct step asks GitHub for the current name
  of each, and the analysis merges them, Scorecards included. This needs `GITHUB_TOKEN`.

## At 147 roots

The same effects hold on the larger sample (1,687 package versions, 907 repos):

- GUAC's Scorecards: median age 112 days vs 14 for the API; 47 repos cross the < 5
  threshold and 25 of 147 roots change their question 2 classification.
- 150 package versions have no source link in GUAC v1.1.0 (123 npm, 23 PyPI, 4 Go). With
  guacsec/guac#3363 and #3364 applied, 32 remained in the Dec 16 run, and GUAC ingested 963
  Scorecards instead of 858.
- Shared weak points show up in npm: `picocolors` (Scorecard 3.2) is in 18 of 50 root
  trees, `escape-string-regexp` (3.7) and `supports-color` (4.2) in 16, `js-tokens` (2.9) in 15.
- Alias double counting is small here (64 IDs, 63 advisories); the 24-root figure was
  driven by `golang.org/x` modules.
- Ranking by dependents favours npm build tooling (typescript, eslint, babel), and only
  17 of the 49 Go roots have any module dependencies.

## Open design questions from the project description

### Thresholds

Well-scored roots with at least one weak dependency (147 roots; GUAC Scorecards · Scorecard API).
The definitions used everywhere else are the middle cell.

| Well-scored at | weak < 4 | weak < 5 | weak < 6 |
|---|---:|---:|---:|
| >= 6 | 28/67 · 26/64 | 35/67 · 31/64 | 38/67 · 33/64 |
| >= 7 | 15/39 · 13/39 | **20/39** · 17/39 | 22/39 · 18/39 |
| >= 8 | 4/12 · 5/15 | 6/12 · 7/15 | 7/12 · 8/15 |

The answer to question 2 moves more with the weak cut-off than with the data source, so the study
should publish it as a range, not a single number.

### Incomplete SBOMs

A component can be in an SBOM without any path to the root. Syft links npm packages through
`dependencies` only, so peer and optional dependencies that npm installs are listed without an edge
and fall outside the root's tree. In the first 147-root run this affected 25 of 50 npm roots: 1,283 of
3,276 listed components were unlinked. Checked against each root's `package-lock.json`, 958 were peer
dependencies (eslint and its plugins pulled in by eslint plugins, `@babel/core` by babel tools) and 284
optional (`fsevents`, platform binaries such as `@rollup/rollup-darwin-arm64`); 41 could not be
matched by name. PyPI and Go SBOMs had none. `rollup` is the example raised on ossf/wg-bear#94:
`fsevents` (3.1) is installed but was not linked.

The pipeline now adds the missing edges from `package-lock.json` (`sbom.add_npm_edges`), the same way it
uses `go mod graph` for Go, and every unlinked component is now in a tree. The Syft side is anchore/syft#5746. GUAC keeps all the added
edges. The trees grow from 1,473 to 1,687 package versions. Which well-scored roots have a weak
dependency does not change with GUAC's Scorecards (20 of 37 in that run), but with the Scorecard API it goes from
16 to 17 (rollup), and the shared weak points get sharper: `picocolors` goes from 13 to 18 npm trees.

Syft also links npm packages to their dependencies by name, so when a lockfile has two versions of
a package, every package that needs it gets an edge to both. In `gulp`, `chokidar` asks for
`glob-parent ~5.1.2` (the hoisted copy) and `glob-stream` for `^6.0.2` (a nested copy), and Syft
links each of them to both. That was 499 edges in 16 of the 50 npm SBOMs. The pipeline now builds
every npm edge from `package-lock.json`, resolving each dependency the way Node does (nearest
`node_modules` first), and keeps Syft's edges only for components the lockfile doesn't list. No tree
gains or loses a package, so the answers don't change; the depths and paths are now correct.

Peer dependencies are a judgment call: npm installs them, but they are requirements on the host
project rather than something the package itself pulls in. The pipeline links them and writes the
edges that exist only because of a peer to `peer_edges.json`; the report gives question 2 with and
without them. In the 147-root run, 226 edges are peer-only, and leaving them out removes 1,077 packages
from 17 trees (`ts-jest` loses 300, since `jest`, `babel-jest`, `@babel/core` and `typescript` are its
peers). Question 2 is the same either way:
20 of 39 with GUAC's Scorecards, 17 of 39 with the API.

## Corrections

- 2026-12-14: the first version of these results queried the Scorecard API with GUAC's
  lowercase repo names, so 36 repos in the 147-root run (15 in the 24-root run) got no API
  result or one from 2022. With the names fixed, 47 repos cross the weak threshold
  (was 45) and 25 of 147 roots change their question 2 answer (was 27; `typescript` and
  `flake8` drop out). In the 24-root run, 5 roots change (was 6; `jsonwebtoken` drops out).
  The GUAC-side results (questions 1–3) are unchanged, and so are the conclusions.

- 2026-12-23: rerun with lockfile-only npm edges (above). Three things moved that are not about
  edges. OSV narrowed GHSA-c6wh-w8c3-cv3g to `glob` 14.0.0–14.0.5 and added advisories for
  `pillow` 13.0.0 and `docutils` 0.22.4, so 8 of 37 well-scored roots now depend on a package with an
  advisory (was 7; `matplotlib` is new). deps.dev now links `@babel/plugin-transform-class-properties`
  to a repo, so 150 package versions lack a source link (was 151). The 20 of 37 headline and the
  per-ecosystem split are unchanged.
- 2026-12-23, later: package versions are now scored against the repo they were published from.
  GUAC's deps.dev ingest attaches each version's source repo to the package name
  (`PkgMatchTypeAllVersions` in `pkg/ingestor/parser/deps_dev/deps_dev.go`), so a package whose
  versions name different repos is linked to all of them: 14 npm packages in the 147-root run
  (10 of them turned out to be renames of one repo, see the next entry).
  Earlier runs scored every version against whichever repo the export kept, and the first commit of
  the day picked the one with a Scorecard, which gave `@jridgewell/trace-mapping` 0.3.31 the 2.8 of
  its old repo although it is published from `jridgewell/sourcemaps`, which has no Scorecard in GUAC.
  The pipeline now looks up each of the 32 affected versions on deps.dev; 7 of them come from repos
  with no Scorecard in GUAC and count as unknown, following the rule agreed on ossf/wg-bear#101. The
  repo count goes from 967 to 980 and 49 repos cross the weak line against the API (was 47). At the
  default thresholds question 2 is unchanged (20 of 37 with GUAC's Scorecards, 17 of 37 with the API);
  together with the OSV changes, the weak < 4 column of the threshold table is 1–2 higher than on Dec 16.
- 2026-12-31: repositories are now counted once, whatever name a package uses for them. GUAC's source
  links in the 147-root run use 980 names for 907 repos: 55 are old names of renamed repos and 63 are
  links into a folder, mostly Babel 6 packages. This was wrong in every earlier version, and the
  previous entry made it worse by treating renames such as `es128/glob-parent` and
  `gulpjs/glob-parent` as different repos. What changes:
  - 39 roots are well-scored, not 37, so question 2 is 20 of 39 (17 of 39 with the API). `react` and
    `react-dom` point to `react/react`, but the Scorecard (7.0) is still published under
    `facebook/react`. Neither has a weak dependency.
  - 47 repos cross the weak line against the API, not 49; the other two were counted under both names.
  - `jest-worker` 30.5.1 gets jest's 6.1, so 6 of the 32 versions are unknown, not 7.

  The 25 roots that change their answer, the peer comparison and the 24-root results stay the same.

## Limitations

- 24 roots is a convenience sample of popular packages, not a statistical sample.
  Nothing here estimates ecosystem-wide rates.
- PyPI resolution uses `uv lock` with `requires-python >= 3.12` and includes optional
  markers as uv resolves them; npm uses `--package-lock-only`, so dev dependencies of the
  root are excluded but optional peer dependencies may be included.
- A renamed repo is matched to a Scorecard under its old name only if some package in the run still
  uses that name.
- Go edges are module-requirement edges from `go mod graph`, not package imports.
- A dependency's Scorecard describes its repository's default branch today, not the
  version in use.
- Only vulnerabilities already public in OSV are reported. Anything new would go
  privately to maintainers, as the BEAR project description requires.
