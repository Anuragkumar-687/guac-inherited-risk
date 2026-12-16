import unittest

from datetime import date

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
