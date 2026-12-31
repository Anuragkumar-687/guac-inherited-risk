# Inherited supply-chain risk through GUAC: pilot report

24 roots (8 go, 8 npm, 8 pypi), 383 unique package versions, 287 source repositories.

Definitions: weak = aggregate Scorecard < 5.0 or >= 1 OSV advisory (aliases merged); well-scored root = Scorecard >= 7.0; a check fails at 0-4, and -1 is left out of the denominator.

## Q1. Which Scorecard checks fail most often? (GUAC Scorecards, unique repos)

| Check | go fail (n) | npm fail (n) | pypi fail (n) |
|---|---:|---:|---:|
| CII-Best-Practices | 98% (40) | 99% (164) | 92% (38) |
| Branch-Protection | 91% (23) | 90% (140) | 94% (18) |
| SAST | 72% (40) | 77% (163) | 71% (38) |
| Fuzzing | 68% (40) | 98% (164) | 45% (38) |
| Pinned-Dependencies | 59% (34) | 75% (130) | 57% (37) |
| Token-Permissions | 55% (33) | 61% (130) | 62% (37) |
| Code-Review | 45% (40) | 80% (164) | 37% (38) |
| Maintained | 50% (40) | 73% (164) | 34% (38) |
| Signed-Releases | 100% (3) | – | 54% (13) |
| Security-Policy | 70% (40) | 40% (164) | 34% (38) |
| Binary-Artifacts | 0% (40) | 1% (164) | 3% (38) |
| License | 0% (40) | 1% (164) | 0% (38) |
| Dangerous-Workflow | 0% (33) | 0% (130) | 0% (37) |
| Packaging | 0% (5) | 0% (7) | 0% (14) |

## Q2. Do well-scored roots inherit weak dependencies? (GUAC view)

| Root | Score | Deps | Weak | Vulnerable | Unknown | Shallowest weak |
|---|---:|---:|---:|---:|---:|---:|
| express@5.3.0 | 8.5 | 64 | 18 | 0 | 17 | 1 |
| axios@1.22.0 | 7.7 | 25 | 8 | 0 | 14 | 1 |
| mocha@12.0.3 | 7.3 | 24 | 16 | 2 | 3 | 1 |
| flask@3.1.3 | 7.1 | 6 | 0 | 0 | 1 | – |
| requests@2.34.2 | 8.2 | 4 | 0 | 0 | 1 | – |
| pytest@9.2.0 | 7 | 5 | 1 | 0 | 1 | 1 |
| github.com/prometheus/client_golang@v1.25.0 | 7.2 | 8 | 3 | 0 | 2 | 1 |
| google.golang.org/grpc@v1.86.0 | 8.5 | 5 | 1 | 1 | 3 | 1 |
| github.com/redis/go-redis/v9@v9.24.1 | 7.7 | 3 | 1 | 0 | 1 | 1 |

7/9 (78%) well-scored roots have at least one weak dependency; 2/9 (22%) have a dependency with a known OSV advisory.

### How the answer depends on the thresholds

Well-scored roots with at least one weak dependency, for different cut-offs (GUAC Scorecards / Scorecard API):

| Well-scored at | weak < 4 | weak < 5 | weak < 6 |
|---|---:|---:|---:|
| >= 6 | 11/17 · 11/16 | 13/17 · 13/16 | 14/17 · 14/16 |
| >= 7 | 6/9 · 7/11 | 7/9 · 8/11 | 8/9 · 9/11 |
| >= 8 | 2/3 · 2/2 | 2/3 · 2/2 | 2/3 · 2/2 |

### Peer dependencies

npm lists peer dependencies as requirements on the host project, not as packages the dependent installs. 7 edges in the npm SBOMs exist only because of a peer dependency. Leaving them out removes 0 packages from 0 trees ().

Well-scored roots with a weak dependency, with and without peer edges: 7/9 and 7/9 (GUAC Scorecards), 8/11 and 8/11 (Scorecard API).

## Components the SBOM lists but does not link to the root

Packages present in an SBOM but not reachable from its root through `dependsOn`, so they fall outside the tree used above. Syft on its own links npm packages through `dependencies` only; the pipeline rebuilds npm edges from `package-lock.json`, so peer and optional dependencies that npm installs are linked.

| Ecosystem | Roots with gaps | Unlinked / listed components |
|---|---:|---:|
| go | 0 of 8 | 0 / 50 |
| npm | 0 of 8 | 0 / 311 |
| pypi | 0 of 8 | 0 / 50 |

## Q3. Shared weak points (GUAC view)

| Package | Roots depending on it | Why weak |
|---|---:|---|
| golang/github.com/cespare/xxhash/v2 | 2 | scorecard 3 |
| golang/golang.org/x/net | 2 | osv |
| golang/golang.org/x/sys | 2 | osv |
| npm/acorn | 2 | scorecard 4.9 |
| npm/ajv | 2 | scorecard 4.8 |
| npm/fast-deep-equal | 2 | scorecard 2.3 |
| npm/function-bind | 2 | scorecard 4.5 |
| npm/get-intrinsic | 2 | scorecard 3.8 |
| npm/gopd | 2 | scorecard 3.8 |
| npm/has-flag | 2 | scorecard 3.6 |
| npm/hasown | 2 | scorecard 4 |
| npm/json-schema-traverse | 2 | scorecard 3 |
| npm/picocolors | 2 | scorecard 3.2 |
| npm/supports-color | 2 | scorecard 4.2 |
| golang/github.com/beorn7/perks | 1 | scorecard 2.1 |

## Does going through GUAC change the answers?

Same graph, two sources of enrichment: GUAC's built-in deps.dev and OSV enrichment versus calling the Scorecard API and OSV directly.

- **Scorecard freshness.** GUAC's Scorecards (from deps.dev) have a median age of 112 days, against 14 days for the Scorecard API (as of 2026-12-14). For 228 of 239 repos the API result is more than 30 days newer.
- **Scores move.** The median absolute difference is 0.1, but 27 repos differ by a point or more and 16 cross the weak threshold.
- **Question 2 changes.** 5 of 24 roots change either their well-scored status or whether they have a weak dependency: webpack@5.113.0, mocha@12.0.3, fastapi@0.168.0, celery@5.7.0, go.uber.org/zap@v1.28.0.
- **Coverage.** Of 287 mapped repos: 239 have a Scorecard in both, 3 only through deps.dev, 2 only in the API, 43 in neither.
- **Lost source links.** 33 package versions have no source repository in GUAC (32 npm, 1 pypi), so they show up as unknown.
- **Repository names.** GUAC's source links use 287 names for 287 repositories: 0 are links into a folder of a repo and 7 are old names of renamed repos. They are merged before anything is counted.
- **Alias double counting.** GUAC stores 61 vulnerability IDs that collapse to 46 distinct advisories once OSV aliases are merged.
- **OSV agreement.** 0 packages disagree between GUAC's OSV enrichment and a direct OSV query.
- **Edges.** Every SBOM's declared edges came back out of GUAC unchanged.
