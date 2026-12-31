import tempfile
import unittest

from datetime import date
from pathlib import Path
from unittest import mock

from gir import analyze, direct, guac, sbom


def comp(purl, ref=None):
    return {"bom-ref": ref or purl + "?package-id=x", "purl": purl, "name": purl.rsplit("/", 1)[1].split("@")[0]}


class AnchorTest(unittest.TestCase):
    def test_root_becomes_metadata_component_and_first_entry(self):
        a, b = comp("pkg:npm/a@1.0.0"), comp("pkg:npm/b@1.0.0")
        bom = {
            "metadata": {"component": {"name": "/tmp/workspace"}},
            "components": [b, a],
            "dependencies": [{"ref": b["bom-ref"], "dependsOn": []}, {"ref": a["bom-ref"], "dependsOn": [b["bom-ref"]]}],
        }
        out = sbom.anchor(bom, "pkg:npm/a@1.0.0")
        self.assertEqual(out["metadata"]["component"]["purl"], "pkg:npm/a@1.0.0")
        self.assertEqual(out["dependencies"][0]["ref"], a["bom-ref"])

    def test_missing_root_raises(self):
        with self.assertRaises(ValueError):
            sbom.anchor({"components": [comp("pkg:npm/b@1.0.0")]}, "pkg:npm/a@1.0.0")


class GoEdgesTest(unittest.TestCase):
    def test_edges_use_selected_versions_only(self):
        cobra, pflag, old = (comp("pkg:golang/github.com/spf13/cobra@v1.9.1"),
                             comp("pkg:golang/github.com/spf13/pflag@v1.0.6"),
                             comp("pkg:golang/github.com/old/dep@v0.1.0"))
        bom = {"components": [cobra, pflag, old]}
        graph = "\n".join([
            "example.com/root github.com/spf13/cobra@v1.9.1",
            "github.com/spf13/cobra@v1.9.1 github.com/spf13/pflag@v1.0.5",  # MVS picked v1.0.6
            "github.com/spf13/cobra@v1.8.0 github.com/old/dep@v0.1.0",      # unselected cobra version
        ])
        selected = {"github.com/spf13/cobra": "v1.9.1", "github.com/spf13/pflag": "v1.0.6",
                    "github.com/old/dep": "v0.1.0"}
        out = sbom.add_go_edges(bom, graph, selected)
        self.assertEqual(out["dependencies"], [{"ref": cobra["bom-ref"], "dependsOn": [pflag["bom-ref"]]}])


class GoPackageTest(unittest.TestCase):
    def test_prefers_module_root(self):
        self.assertEqual(sbom.pick_go_package(["github.com/a/b", "github.com/a/b/x"], "github.com/a/b"), "github.com/a/b")

    def test_skips_internal_and_commands(self):
        pkgs = ["golang.org/x/sys/internal/unsafeheader", "golang.org/x/sys/cmd/tool/sub",
                "golang.org/x/sys/unix", "golang.org/x/sys/cpu"]
        self.assertEqual(sbom.pick_go_package(pkgs, "golang.org/x/sys"), "golang.org/x/sys/cpu")

    def test_nothing_usable(self):
        self.assertIsNone(sbom.pick_go_package(["example.com/m/internal/x"], "example.com/m"))


class TreeTest(unittest.TestCase):
    def test_depth_is_shortest_path_and_scoped_to_origin(self):
        edges = [
            {"origin": "a.json", "from": "r", "to": "x", "type": "DIRECT"},
            {"origin": "a.json", "from": "x", "to": "y", "type": "DIRECT"},
            {"origin": "a.json", "from": "r", "to": "y", "type": "DIRECT"},
            {"origin": "a.json", "from": "r", "to": "z", "type": "INDIRECT"},
            {"origin": "b.json", "from": "y", "to": "leak", "type": "DIRECT"},
        ]
        self.assertEqual(analyze.tree(edges, "a.json", "r"), {"r": 0, "x": 1, "y": 1})


class AliasTest(unittest.TestCase):
    def test_aliases_merge_across_ids(self):
        aliases = {"GHSA-1": ["CVE-1", "GHSA-1"], "PYSEC-1": ["CVE-1", "PYSEC-1"], "GHSA-2": ["GHSA-2"]}
        self.assertEqual(analyze.alias_groups(["GHSA-1", "PYSEC-1", "GHSA-2"], aliases), 2)


class StatusTest(unittest.TestCase):
    def view(self):
        snap = {"sources": {"pkg:npm/low": "gh/low", "pkg:npm/ok@1": "gh/ok", "pkg:npm/vuln@1": "gh/ok"}}
        cards = {"gh/low": {"score": 3.0}, "gh/ok": {"score": 8.0}}
        vulns = {"pkg:npm/vuln@1": ["GHSA-1"], "pkg:npm/ok@1": []}
        return analyze.View(snap, cards, vulns, {})

    def test_status(self):
        v = self.view()
        self.assertEqual(v.status("pkg:npm/low@2"), "weak")      # name-level source link
        self.assertEqual(v.status("pkg:npm/vuln@1"), "weak")     # good score, but an advisory
        self.assertEqual(v.status("pkg:npm/ok@1"), "ok")
        self.assertEqual(v.status("pkg:npm/nolink@1"), "unknown")


class PurlTest(unittest.TestCase):
    def test_purl_key(self):
        self.assertEqual(guac.purl_key("pkg:npm/%40types/node@1.0.0?package-id=1"), "pkg:npm/@types/node@1.0.0")
        self.assertEqual(guac.purl_key("pkg:pypi/Typing_Extensions@4.0"), "pkg:pypi/typing-extensions@4.0")

    def test_package_purl_name_level(self):
        node = {"type": "npm", "namespaces": [{"namespace": "", "names": [{"name": "debug", "versions": []}]}]}
        self.assertIsNone(guac.package_purl(node))
        self.assertEqual(guac.package_purl(node, allow_name=True), "pkg:npm/debug")


if __name__ == "__main__":
    unittest.main()


class ScorecardCasingTest(unittest.TestCase):
    API = direct.SCORECARD_API

    def fetch(self, responses):
        class Fake:
            def get(_, url):
                return responses.get(url)
        return Fake()

    def card(self, score, day):
        return {"score": score, "date": day + "T00:00:00Z", "checks": []}

    def test_404_is_retried_with_githubs_spelling(self):
        fetch = self.fetch({self.API + "github.com/PyCQA/pyflakes": self.card(4.2, "2026-11-30")})
        cards, respelled = direct.scorecards(["github.com/pycqa/pyflakes"], fetch,
                                             lookup=lambda r: "github.com/PyCQA/pyflakes", today=date(2026, 12, 14))
        self.assertEqual(cards["github.com/pycqa/pyflakes"]["score"], 4.2)
        self.assertEqual(respelled, {"github.com/pycqa/pyflakes": "github.com/PyCQA/pyflakes"})

    def test_years_old_lowercase_result_is_replaced(self):
        fetch = self.fetch({self.API + "github.com/pycqa/isort": self.card(4.5, "2022-08-15"),
                            self.API + "github.com/PyCQA/isort": self.card(5.8, "2026-11-30")})
        cards, _ = direct.scorecards(["github.com/pycqa/isort"], fetch,
                                     lookup=lambda r: "github.com/PyCQA/isort", today=date(2026, 12, 14))
        self.assertEqual(cards["github.com/pycqa/isort"], {"score": 5.8, "date": "2026-11-30", "checks": {}})

    def test_recent_result_needs_no_lookup(self):
        fetch = self.fetch({self.API + "github.com/vercel/ms": self.card(5.0, "2026-12-01")})

        def lookup(repo):
            raise AssertionError("looked up " + repo)

        cards, respelled = direct.scorecards(["github.com/vercel/ms"], fetch, lookup=lookup, today=date(2026, 12, 14))
        self.assertEqual(cards["github.com/vercel/ms"]["score"], 5.0)
        self.assertEqual(respelled, {})


class DesignQuestionTest(unittest.TestCase):
    def setUp(self):
        self.snapshot = {"sources": {"pkg:npm/root@1.0.0": "github.com/o/root", "pkg:npm/a@1.0.0": "github.com/o/a",
                                     "pkg:npm/peer@1.0.0": "github.com/o/peer"}}
        cards = {"github.com/o/root": {"score": 7.5, "checks": {}}, "github.com/o/a": {"score": 4.5, "checks": {}},
                 "github.com/o/peer": {"score": 2.0, "checks": {}}}
        self.view = analyze.View(self.snapshot, cards, {}, {})
        self.roots = [{"purl": "pkg:npm/root@1.0.0", "ecosystem": "npm", "origin": "file:///sboms/root.json"}]
        self.trees = {"pkg:npm/root@1.0.0": {"pkg:npm/root@1.0.0": 0, "pkg:npm/a@1.0.0": 1}}

    def test_sensitivity_moves_with_the_weak_cut(self):
        rows = analyze.sensitivity(self.roots, self.trees, self.view, weak_cuts=(4.0, 5.0), well_cuts=(7.0,))
        self.assertEqual([r["with_weak_dep"] for r in rows], [0, 1])

    def test_sbom_gap_counts_components_without_a_path_from_the_root(self):
        bom = {"metadata": {"component": {"bom-ref": "r"}},
               "components": [{"bom-ref": "r", "purl": "pkg:npm/root@1.0.0"},
                              {"bom-ref": "a", "purl": "pkg:npm/a@1.0.0"},
                              {"bom-ref": "p", "purl": "pkg:npm/peer@1.0.0"},
                              {"bom-ref": "w", "purl": "pkg:npm/gir-root@0.0.0"}],
               "dependencies": [{"ref": "w", "dependsOn": ["r", "p"]}, {"ref": "r", "dependsOn": ["a"]}]}
        gaps = analyze.sbom_gaps(self.roots, {"file:///sboms/root.json": bom}, self.trees, self.view)
        self.assertEqual(gaps["roots"], [{"root": "pkg:npm/root@1.0.0", "unlinked": 1, "unlinked_weak": 1}])
        self.assertEqual(gaps["by_ecosystem"]["npm"]["components"], 2)


class NpmEdgesTest(unittest.TestCase):
    def test_optional_and_peer_dependencies_are_linked(self):
        root, estree, fsevents, eslint = (comp("pkg:npm/rollup@4.70.2"), comp("pkg:npm/%40types/estree@1.0.8"),
                                          comp("pkg:npm/fsevents@2.3.3"), comp("pkg:npm/eslint@9.0.0"))
        bom = {"metadata": {"component": root}, "components": [estree, fsevents, eslint],
               "dependencies": [{"ref": root["bom-ref"], "dependsOn": [estree["bom-ref"]]}]}
        lock = {"packages": {
            "": {"dependencies": {"rollup": "4.70.2"}},
            "node_modules/rollup": {"version": "4.70.2", "dependencies": {"@types/estree": "1.0.8"},
                                    "optionalDependencies": {"fsevents": "~2.3.2", "@rollup/rollup-win32-x64-msvc": "4.70.2"},
                                    "peerDependencies": {"eslint": "*"}},
            "node_modules/@types/estree": {"version": "1.0.8"},
            "node_modules/fsevents": {"version": "2.3.3", "optional": True},
            "node_modules/eslint": {"version": "9.0.0", "peer": True},
        }}
        out = sbom.add_npm_edges(bom, lock)
        deps = {d["ref"]: d["dependsOn"] for d in out["dependencies"]}
        self.assertEqual(sorted(deps[root["bom-ref"]]), sorted([estree["bom-ref"], fsevents["bom-ref"], eslint["bom-ref"]]))

    def test_nested_copy_wins_over_hoisted_one(self):
        a, b1, b2 = comp("pkg:npm/a@1.0.0"), comp("pkg:npm/b@1.0.0"), comp("pkg:npm/b@2.0.0")
        bom = {"metadata": {"component": a}, "components": [b1, b2], "dependencies": []}
        lock = {"packages": {"node_modules/a": {"version": "1.0.0", "dependencies": {"b": "^1"}},
                             "node_modules/a/node_modules/b": {"version": "1.0.0"},
                             "node_modules/b": {"version": "2.0.0"}}}
        deps = {d["ref"]: d["dependsOn"] for d in sbom.add_npm_edges(bom, lock)["dependencies"]}
        self.assertEqual(deps[a["bom-ref"]], [b1["bom-ref"]])

    def test_name_matched_links_are_replaced_by_the_resolved_copy(self):
        # gulp: chokidar wants glob-parent ~5.1.2 (hoisted), glob-stream wants ^6.0.2 (nested);
        # Syft links each of them to both copies.
        chokidar, stream = comp("pkg:npm/chokidar@3.6.0"), comp("pkg:npm/glob-stream@8.0.4")
        gp5, gp6, other = comp("pkg:npm/glob-parent@5.1.2"), comp("pkg:npm/glob-parent@6.0.2"), comp("pkg:npm/x@1.0.0")
        both = [gp5["bom-ref"], gp6["bom-ref"]]
        bom = {"metadata": {"component": chokidar}, "components": [stream, gp5, gp6, other],
               "dependencies": [{"ref": chokidar["bom-ref"], "dependsOn": both},
                                {"ref": stream["bom-ref"], "dependsOn": both},
                                {"ref": other["bom-ref"], "dependsOn": [gp5["bom-ref"]]}]}
        lock = {"packages": {
            "node_modules/chokidar": {"version": "3.6.0", "dependencies": {"glob-parent": "~5.1.2"}},
            "node_modules/glob-parent": {"version": "5.1.2"},
            "node_modules/glob-stream": {"version": "8.0.4", "dependencies": {"glob-parent": "^6.0.2"}},
            "node_modules/glob-stream/node_modules/glob-parent": {"version": "6.0.2"},
        }}
        deps = {d["ref"]: d["dependsOn"] for d in sbom.add_npm_edges(bom, lock)["dependencies"]}
        self.assertEqual(deps[chokidar["bom-ref"]], [gp5["bom-ref"]])
        self.assertEqual(deps[stream["bom-ref"]], [gp6["bom-ref"]])
        self.assertEqual(deps[other["bom-ref"]], [gp5["bom-ref"]])  # not in the lockfile: Syft's edge stays

    def test_only_edges_that_exist_just_because_of_a_peer_are_peer_edges(self):
        plugin, eslint, both = comp("pkg:npm/eslint-plugin-x@1.0.0"), comp("pkg:npm/eslint@9.0.0"), comp("pkg:npm/y@1.0.0")
        bom = {"metadata": {"component": plugin}, "components": [eslint, both], "dependencies": []}
        lock = {"packages": {
            "node_modules/eslint-plugin-x": {"version": "1.0.0", "dependencies": {"y": "^1"},
                                             "peerDependencies": {"eslint": ">=9", "y": "^1"}},
            "node_modules/eslint": {"version": "9.0.0", "peer": True},
            "node_modules/y": {"version": "1.0.0"},
        }}
        self.assertEqual(sbom.npm_peer_edges(bom, lock), [["pkg:npm/eslint-plugin-x@1.0.0", "pkg:npm/eslint@9.0.0"]])


class WithoutPeersTest(unittest.TestCase):
    def test_question_2_without_peer_edges(self):
        snap = {"sources": {"pkg:npm/root@1.0.0": "gh/root", "pkg:npm/host@1.0.0": "gh/host",
                            "pkg:npm/weak@1.0.0": "gh/weak"},
                "edges": [{"origin": "o", "from": "pkg:npm/root@1.0.0", "to": "pkg:npm/host@1.0.0", "type": "DIRECT"},
                          {"origin": "o", "from": "pkg:npm/host@1.0.0", "to": "pkg:npm/weak@1.0.0", "type": "DIRECT"}]}
        view = analyze.View(snap, {"gh/root": {"score": 8.0}, "gh/host": {"score": 8.0}, "gh/weak": {"score": 2.0}}, {}, {})
        roots = [{"purl": "pkg:npm/root@1.0.0", "origin": "o"}]
        trees = {"pkg:npm/root@1.0.0": analyze.tree(snap["edges"], "o", "pkg:npm/root@1.0.0")}
        out = analyze.without_peers(roots, snap, trees, {"o": [["pkg:npm/root@1.0.0", "pkg:npm/host@1.0.0"]]},
                                    {"guac": view})
        self.assertEqual(out["peer_only_packages"], 2)
        self.assertEqual(out["q2"]["guac"], {"well_scored": 1, "with_peers": 1, "without_peers": 0,
                                             "changed": ["pkg:npm/root@1.0.0"]})


class ExportTest(unittest.TestCase):
    def test_each_version_is_scored_against_its_own_repo(self):
        def pkg(name):
            return {"type": "npm", "namespaces": [{"namespace": "", "names": [{"name": name, "versions": []}]}]}

        def src(owner, name):
            return {"namespaces": [{"namespace": f"github.com/{owner}", "names": [{"name": name}]}]}

        class Fake:
            def query(self, q):
                if "IsDependency" in q:
                    return {"IsDependency": []}
                if "HasSourceAt" in q:
                    return {"HasSourceAt": [{"package": pkg("glob-parent"), "source": src("gulpjs", "glob-parent")},
                                            {"package": pkg("glob-parent"), "source": src("es128", "glob-parent")}]}
                if "scorecards" in q:
                    card = {"aggregateScore": 5.6, "timeScanned": "2026-08-24T00:00:00Z", "checks": []}
                    return {"scorecards": [{"source": src("gulpjs", "glob-parent"), "scorecard": card}]}
                return {"CertifyVuln": []}

        snap = guac.export(Fake())
        self.assertNotIn("pkg:npm/glob-parent", snap["sources"])
        self.assertEqual(snap["source_alternatives"]["pkg:npm/glob-parent"],
                         ["github.com/es128/glob-parent", "github.com/gulpjs/glob-parent"])

        class Deps:
            def get(self, url):
                repo = "gulpjs/glob-parent" if url.endswith("/versions/6.0.2") else "es128/glob-parent"
                return {"relatedProjects": [{"projectKey": {"id": "github.com/x/issues"}, "relationType": "ISSUE_TRACKER"},
                                            {"projectKey": {"id": f"github.com/{repo}"}, "relationType": "SOURCE_REPO"}]}

        found = guac.version_sources(snap, ["pkg:npm/glob-parent@2.0.0", "pkg:npm/glob-parent@6.0.2", "pkg:npm/other@1.0.0"], Deps())
        self.assertEqual(found, {"pkg:npm/glob-parent@2.0.0": "github.com/es128/glob-parent",
                                 "pkg:npm/glob-parent@6.0.2": "github.com/gulpjs/glob-parent"})
        view = analyze.View(snap, {"github.com/gulpjs/glob-parent": {"score": 5.6}}, {}, {})
        self.assertEqual(view.status("pkg:npm/glob-parent@6.0.2"), "ok")
        self.assertEqual(view.status("pkg:npm/glob-parent@2.0.0"), "unknown")  # its own repo has no Scorecard


class RepoNamesTest(unittest.TestCase):
    def test_renames_are_followed_and_deleted_repos_left_out(self):
        def post(query):
            self.assertIn('repository(owner: "facebook", name: "react")', query)
            return {"data": {"r0": {"nameWithOwner": "react/react"}, "r1": None},
                    "errors": [{"type": "NOT_FOUND", "message": "gone"}]}

        names = direct.github_names(["github.com/facebook/react", "github.com/o/gone", "gitlab.com/o/x"], post)
        self.assertEqual(names, {"github.com/facebook/react": "github.com/react/react"})

    def test_other_lookup_errors_are_raised(self):
        with self.assertRaises(RuntimeError):
            direct.github_names(["github.com/o/x"], lambda q: {"data": {"r0": None}, "errors": [{"type": "FORBIDDEN"}]})

    def test_top_up_run_keeps_spellings_and_as_of_date(self):
        spelled = "github.com/Raynos/for-each"  # the repo has since moved to ljharb/for-each
        urls = {direct.SCORECARD_API + spelled: {"score": 3.4, "date": "2026-12-01", "checks": []},
                direct.SCORECARD_API + "github.com/o/late": {"score": 5.0, "date": "2026-12-28", "checks": []}}
        snap = {"sources": {"pkg:npm/for-each": "github.com/raynos/for-each", "pkg:npm/late": "github.com/o/late"}}
        earlier = {"as_of": "2026-12-14", "scorecard_names": {"github.com/raynos/for-each": spelled}, "scorecards": {}}
        with mock.patch.object(direct.Fetcher, "get", lambda self, url, body=None: urls.get(url)), \
                mock.patch.object(direct, "github_names", lambda repos: {"github.com/raynos/for-each": "github.com/ljharb/for-each"}), \
                tempfile.TemporaryDirectory() as tmp:
            out = direct.collect(snap, [], Path(tmp), earlier)
        self.assertEqual(out["scorecards"]["github.com/raynos/for-each"]["score"], 3.4)
        self.assertEqual(out["as_of"], "2026-12-14")
        self.assertEqual(out["repo_names"], {"github.com/raynos/for-each": "github.com/ljharb/for-each"})

    def test_folder_links_point_at_the_repo(self):
        self.assertEqual(direct.repo_root("github.com/babel/babel/tree/master/packages/babel-core"), "github.com/babel/babel")
        self.assertEqual(direct.repo_root("go.googlesource.com/text"), "go.googlesource.com/text")

    def test_all_names_of_a_repo_share_its_scorecard(self):
        old, new = "github.com/facebook/react", "github.com/react/react"
        snap = {"sources": {"pkg:npm/react": new, "pkg:npm/react-is": old}, "scorecards": {old: {"score": 7.0, "date": "2026-08-24"}}}
        merged, api = analyze.merge_repo_names(snap, {"scorecards": {old: {"score": 7.3, "date": "2026-12-14"}, new: None},
                                                      "repo_names": {old: new}})
        self.assertEqual(set(merged["sources"].values()), {new})
        self.assertEqual(analyze.View(merged, merged["scorecards"], {}, {}).card("pkg:npm/react@19.0.0")["score"], 7.0)
        self.assertEqual(api["scorecards"], {new: {"score": 7.3, "date": "2026-12-14"}})

    def test_newest_scorecard_wins(self):
        cards = {"old": {"score": 1.0, "date": "2026-11-01"}, "new": {"score": 2.0, "date": "2026-01-01"}}
        self.assertEqual(analyze.merge_cards(cards, {"old": "new"})["new"]["score"], 1.0)
