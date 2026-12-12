# guac-inherited-risk

A small, reproducible pilot for the OpenSSF BEAR question *"do projects with good
Scorecard scores still inherit risk from weak or vulnerable dependencies?"*, built
the way the project describes it: **Syft SBOMs → GUAC → Scorecard + OSV**, with the
three study questions answered from what GUAC knows.

It also answers a methodology question: **does going through GUAC change the answers**
compared with calling the Scorecard API and OSV directly, as most quick pilots do?

Results for 24 roots (8 npm, 8 PyPI, 8 Go) are in [`results/report.md`](results/report.md).

## Pipeline

```
roots.json ──► sbom   one throwaway workspace per root (npm lock / uv lock / go mod tidy)
                      Syft → CycloneDX 1.6, re-anchored on the real root package
                      Go: edges added from `go mod graph` (Syft emits none for Go)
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
python3 -m gir all          # or: sbom | guac | direct | analyze
python3 -m unittest discover -s tests -t .
```

The SBOMs, GUAC export (`snapshot.json`), direct-API responses (`raw/`) and analysis
are committed, so `python3 -m gir analyze` reproduces the report offline.

## What going through GUAC changes

From the 2026-12-13 run (details in the report):

1. **GUAC's Scorecards are about 3.5 months old.** GUAC takes Scorecards from deps.dev,
   and deps.dev still serves results dated 2026-08-24 (median age 111 days, against 13
   for the Scorecard API). 16 repositories cross the weak threshold depending on the
   source, and 6 of 24 roots change their well-scored status or whether they have a
   weak dependency (question 2). Any pipeline that reads
   Scorecards from deps.dev, with or without GUAC, inherits this.
2. **Source links with `git://`, `http://` or `git@host:path` URLs are dropped.**
   `helpers.VcsToSrc` accepts only `https://` on known hosts and `<tool>+<transport>://`.
   deps.dev returns bare `git://` for many old npm packages (`debug`, `once`, `inherits`,
   `safe-buffer`, `form-data`…), so 33 of 383 package versions have no source and no
   Scorecard in GUAC and count as *unknown*. The `git://` case is guacsec/guac#3362
   (fix in #3363); `http://` and scp-style URLs are not covered by that fix.
3. **Vulnerability IDs are not alias-merged.** GUAC stores GHSA, PYSEC and GO IDs
   separately: 62 IDs are 47 distinct advisories.
4. **The dependency graph itself survives intact.** Once each SBOM is anchored on its root
   package, every declared edge comes back out of GUAC unchanged, and edges stay
   attributable to their SBOM through `origin`, so roots that share packages don't leak
   edges into each other's trees.

Setup pitfalls worth knowing:

- Syft 1.57 writes CycloneDX **1.7** by default; GUAC v1.1.0 classifies it as UNKNOWN and
  ingests nothing (`0 of N were successful`). Use `-o cyclonedx-json@1.6` until a release
  includes guacsec/guac#3120.
- Scanning a workspace makes the directory the SBOM's root, with no edge to the package
  you care about. Re-anchor `metadata.component` on the root package.
- GUAC logs deps.dev version-lookup failures only at debug level; at info level you see an
  unrelated `failed to add counter ... not found` message instead.

## Limitations

- 24 roots is a convenience sample of popular packages, not a statistical sample.
  Nothing here estimates ecosystem-wide rates.
- PyPI resolution uses `uv lock` with `requires-python >= 3.12` and includes optional
  markers as uv resolves them; npm uses `--package-lock-only`, so dev dependencies of the
  root are excluded but optional peer dependencies may be included.
- Go edges are module-requirement edges from `go mod graph`, not package imports.
- A dependency's Scorecard describes its repository's default branch today, not the
  version in use.
- Only vulnerabilities already public in OSV are reported. Anything new would go
  privately to maintainers, as the BEAR project description requires.
