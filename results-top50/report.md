# Inherited supply-chain risk through GUAC: pilot report

147 roots (49 go, 50 npm, 48 pypi), 1687 unique package versions, 907 source repositories.

Definitions: weak = aggregate Scorecard < 5.0 or >= 1 OSV advisory (aliases merged); well-scored root = Scorecard >= 7.0; a check fails at 0-4, and -1 is left out of the denominator.

## Q1. Which Scorecard checks fail most often? (GUAC Scorecards, unique repos)

| Check | go fail (n) | npm fail (n) | pypi fail (n) |
|---|---:|---:|---:|
| CII-Best-Practices | 100% (53) | 100% (621) | 96% (113) |
| Branch-Protection | 89% (27) | 95% (488) | 88% (65) |
| SAST | 81% (53) | 88% (620) | 78% (113) |
| Signed-Releases | 67% (3) | 100% (3) | 57% (37) |
| Fuzzing | 72% (53) | 98% (621) | 51% (113) |
| Pinned-Dependencies | 55% (42) | 86% (451) | 74% (108) |
| Code-Review | 45% (53) | 85% (621) | 58% (111) |
| Maintained | 68% (53) | 83% (621) | 34% (113) |
| Token-Permissions | 49% (41) | 81% (451) | 53% (106) |
| Security-Policy | 68% (53) | 40% (621) | 42% (113) |
| License | 0% (53) | 1% (621) | 5% (113) |
| Binary-Artifacts | 0% (53) | 0% (621) | 2% (113) |
| Dangerous-Workflow | 0% (41) | 0% (451) | 0% (106) |
| Packaging | 0% (3) | 0% (27) | 0% (44) |

## Q2. Do well-scored roots inherit weak dependencies? (GUAC view)

| Root | Score | Deps | Weak | Vulnerable | Unknown | Shallowest weak |
|---|---:|---:|---:|---:|---:|---:|
| typescript@7.0.2 | 8.2 | 20 | 0 | 0 | 0 | – |
| react@19.3.1 | 7 | 0 | 0 | 0 | 0 | – |
| mocha@12.0.3 | 7.3 | 24 | 16 | 2 | 3 | 1 |
| react-dom@19.3.1 | 7 | 2 | 0 | 0 | 0 | – |
| @babel/core@8.1.7 | 7.2 | 38 | 12 | 0 | 8 | 1 |
| lodash@4.18.1 | 7.5 | 0 | 0 | 0 | 0 | – |
| @babel/preset-env@8.1.5 | 7.2 | 119 | 23 | 0 | 8 | 1 |
| babel-core@6.26.3 | 7.2 | 49 | 27 | 2 | 8 | 1 |
| babel-cli@6.26.0 | 7.2 | 187 | 137 | 7 | 29 | 1 |
| axios@1.22.0 | 7.7 | 25 | 8 | 0 | 14 | 1 |
| express@5.3.0 | 8.5 | 64 | 18 | 0 | 16 | 1 |
| babel-preset-es2015@6.24.1 | 7.2 | 65 | 21 | 1 | 3 | 2 |
| @babel/cli@8.1.7 | 7.2 | 49 | 15 | 0 | 10 | 1 |
| commander@15.1.0 | 7.5 | 0 | 0 | 0 | 0 | – |
| numpy@2.5.5 | 7.6 | 0 | 0 | 0 | 0 | – |
| requests@2.34.2 | 8.2 | 4 | 0 | 0 | 1 | – |
| pytest@9.2.0 | 7 | 5 | 1 | 0 | 1 | 1 |
| pandas@3.1.2 | 7.1 | 3 | 1 | 0 | 0 | 1 |
| matplotlib@3.11.2 | 9.1 | 10 | 3 | 1 | 1 | 1 |
| tqdm@4.70.1 | 7.1 | 1 | 1 | 0 | 0 | 1 |
| click@8.5.1 | 7.4 | 0 | 0 | 0 | 0 | – |
| black@26.12.0 | 7.8 | 6 | 0 | 0 | 3 | – |
| scikit-learn@1.10.0 | 9.4 | 6 | 2 | 0 | 1 | 1 |
| typing-extensions@4.16.0 | 8.7 | 0 | 0 | 0 | 0 | – |
| twine@7.0.0 | 7.8 | 27 | 9 | 0 | 5 | 1 |
| urllib3@2.8.0 | 8.6 | 0 | 0 | 0 | 0 | – |
| aiohttp@3.14.5 | 7.3 | 9 | 0 | 0 | 2 | – |
| packaging@26.4 | 8.8 | 0 | 0 | 0 | 0 | – |
| pillow@13.0.0 | 7.6 | 0 | 0 | 0 | 0 | – |
| boto3@1.44.23 | 7.4 | 6 | 2 | 0 | 0 | 2 |
| cryptography@51.0.1 | 8.3 | 2 | 0 | 0 | 0 | – |
| pylint@4.2.0 | 8.1 | 8 | 3 | 0 | 2 | 1 |
| github.com/google/go-cmp@v0.7.0 | 7.7 | 0 | 0 | 0 | 0 | – |
| google.golang.org/grpc@v1.86.0 | 8.5 | 5 | 1 | 1 | 3 | 1 |
| google.golang.org/appengine@v1.6.8 | 7.7 | 2 | 2 | 1 | 0 | 1 |
| github.com/prometheus/common@v0.74.0 | 8.8 | 17 | 6 | 1 | 5 | 1 |
| github.com/go-logr/logr@v1.4.4 | 7.7 | 0 | 0 | 0 | 0 | – |
| github.com/prometheus/client_golang@v1.25.0 | 7.2 | 0 | 0 | 0 | 0 | – |
| github.com/prometheus/procfs@v0.23.0 | 7.2 | 1 | 0 | 0 | 1 | – |

20/39 (51%) well-scored roots have at least one weak dependency; 8/39 (21%) have a dependency with a known OSV advisory.

### How the answer depends on the thresholds

Well-scored roots with at least one weak dependency, for different cut-offs (GUAC Scorecards / Scorecard API):

| Well-scored at | weak < 4 | weak < 5 | weak < 6 |
|---|---:|---:|---:|
| >= 6 | 28/67 · 26/64 | 35/67 · 31/64 | 38/67 · 33/64 |
| >= 7 | 15/39 · 13/39 | 20/39 · 17/39 | 22/39 · 18/39 |
| >= 8 | 4/12 · 5/15 | 6/12 · 7/15 | 7/12 · 8/15 |

### Peer dependencies

npm lists peer dependencies as requirements on the host project, not as packages the dependent installs. 226 edges in the npm SBOMs exist only because of a peer dependency. Leaving them out removes 1077 packages from 17 trees (ts-jest@29.4.15 300, eslint-plugin-react@7.37.5 80, eslint-plugin-import@2.32.0 78, eslint-plugin-prettier@5.5.7 77, eslint-config-prettier@10.2.0 76, babel-eslint@10.1.0 74).

Well-scored roots with a weak dependency, with and without peer edges: 20/39 and 20/39 (GUAC Scorecards), 17/39 and 17/39 (Scorecard API).

## Components the SBOM lists but does not link to the root

Packages present in an SBOM but not reachable from its root through `dependsOn`, so they fall outside the tree used above. Syft on its own links npm packages through `dependencies` only; the pipeline rebuilds npm edges from `package-lock.json`, so peer and optional dependencies that npm installs are linked.

| Ecosystem | Roots with gaps | Unlinked / listed components |
|---|---:|---:|
| go | 0 of 49 | 0 / 59 |
| npm | 0 of 50 | 0 / 3276 |
| pypi | 0 of 48 | 0 / 215 |

## Q3. Shared weak points (GUAC view)

| Package | Roots depending on it | Why weak |
|---|---:|---|
| npm/picocolors | 18 | scorecard 3.2 |
| npm/escape-string-regexp | 16 | scorecard 3.7 |
| npm/supports-color | 16 | scorecard 4.2 |
| npm/js-tokens | 15 | scorecard 2.9 |
| npm/esutils | 13 | scorecard 2.3 |
| npm/is-extglob | 13 | scorecard 3 |
| npm/is-glob | 13 | scorecard 3.6 |
| npm/isexe | 13 | scorecard 4.5 |
| npm/acorn | 12 | scorecard 4.9 |
| npm/ajv | 12 | scorecard 4.8 |
| npm/ansi-styles | 12 | scorecard 4 |
| npm/chalk | 12 | scorecard 4.6 |
| npm/cross-spawn | 12 | scorecard 3.2 |
| npm/escalade | 12 | scorecard 2.9 |
| npm/fast-deep-equal | 12 | scorecard 2.3 |

## Does going through GUAC change the answers?

Same graph, two sources of enrichment: GUAC's built-in deps.dev and OSV enrichment versus calling the Scorecard API and OSV directly.

- **Scorecard freshness.** GUAC's Scorecards (from deps.dev) have a median age of 112 days, against 14 days for the Scorecard API (as of 2026-12-14). For 762 of 778 repos the API result is more than 30 days newer.
- **Scores move.** The median absolute difference is 0.1, but 93 repos differ by a point or more and 47 cross the weak threshold.
- **Question 2 changes.** 25 of 147 roots change either their well-scored status or whether they have a weak dependency: mocha@12.0.3, webpack@5.113.0, @babel/core@8.1.7, chai@6.3.0, lodash@4.18.1, @babel/preset-env@8.1.5, babel-core@6.26.3, rollup@4.70.2, @typescript-eslint/eslint-plugin@8.75.0, @typescript-eslint/parser@8.75.0, babel-cli@6.26.0, babel-preset-es2015@6.24.1, @babel/cli@8.1.7, pandas@3.1.2, scipy@1.18.1, tqdm@4.70.1, pydantic@2.14.4, aiohttp@3.14.5, importlib-metadata@10.2.0, pillow@13.0.0, tox@4.68.3, build@1.6.1, go.uber.org/atomic@v1.12.0, go.uber.org/zap@v1.28.0, github.com/klauspost/compress@v1.20.5.
- **Coverage.** Of 907 mapped repos: 778 have a Scorecard in both, 9 only through deps.dev, 13 only in the API, 107 in neither.
- **Lost source links.** 150 package versions have no source repository in GUAC (4 go, 123 npm, 23 pypi), so they show up as unknown.
- **Repository names.** GUAC's source links use 980 names for 907 repositories: 63 are links into a folder of a repo and 55 are old names of renamed repos. They are merged before anything is counted.
- **Per-version source repos.** GUAC attaches each version's source repo to the package name, so 14 packages whose versions name different repos are linked to all of them. For 10 of these the names are old and new names of one repo. The pipeline looks up the repo of each of their 32 versions on deps.dev instead; 6 versions come from a repo with no Scorecard in GUAC and count as unknown rather than borrowing another repo's score: @jridgewell/trace-mapping@0.3.31, file-entry-cache@11.1.5, file-entry-cache@8.0.0, flat-cache@4.0.1, flat-cache@6.1.23, mkdirp@0.5.6.
- **Alias double counting.** GUAC stores 64 vulnerability IDs that collapse to 63 distinct advisories once OSV aliases are merged.
- **OSV agreement.** 0 packages disagree between GUAC's OSV enrichment and a direct OSV query.
- **Edges.** Every SBOM's declared edges came back out of GUAC unchanged.
