import unittest
from unittest.mock import patch

from gir import check_npm


def component(ref, package):
    return {"bom-ref": ref, "purl": f"pkg:npm/{package}?package-id={ref}"}


def row(path, package, *children):
    name, version = package.rsplit("@", 1)
    return {"name": name, "version": version, "location": "node_modules/" + path,
            "to": ["node_modules/" + child for child in children]}


class CheckNpmTest(unittest.TestCase):
    def setUp(self):
        root = component("root", "%40scope/tool@1")
        self.bom = {
            "bomFormat": "CycloneDX",
            "metadata": {"component": root},
            "components": [
                root, component("wrapper", "gir-root@0"), component("a", "chokidar@3.6.0"),
                component("b", "glob-stream@8.0.4"), component("old", "glob-parent@5.1.2"),
                component("new", "glob-parent@6.0.2"), component("os", "fsevents@2.3.3"),
            ],
            "dependencies": [
                {"ref": "wrapper", "dependsOn": ["root"]}, {"ref": "root", "dependsOn": ["a", "b"]},
                {"ref": "a", "dependsOn": ["old", "os"]}, {"ref": "b", "dependsOn": ["new"]},
            ],
        }
        self.rows = [
            row("@scope/tool", "@scope/tool@1", "chokidar", "glob-stream"),
            row("chokidar", "chokidar@3.6.0", "glob-parent"),
            row("glob-stream", "glob-stream@8.0.4", "glob-stream/node_modules/glob-parent"),
            row("glob-parent", "glob-parent@5.1.2"),
            row("glob-stream/node_modules/glob-parent", "glob-parent@6.0.2"),
        ]

    def test_other_platform_is_separate_and_wrapper_is_excluded(self):
        result = check_npm.compare(self.bom, self.rows)
        self.assertTrue(result["matches"])
        self.assertEqual(result["sbom_reachable_edges"], 5)
        self.assertEqual(result["installed_edges"], 4)
        self.assertEqual(result["outside_target_edges"], [("pkg:npm/chokidar@3.6.0", "pkg:npm/fsevents@2.3.3")])

    def test_gulp_both_versions_reachable_but_each_parent_gets_only_one(self):
        self.bom["dependencies"][2]["dependsOn"].append("new")
        self.bom["dependencies"][3]["dependsOn"].append("old")
        result = check_npm.compare(self.bom, self.rows)
        self.assertFalse(result["matches"])
        self.assertEqual(result["missing_edges"], [])
        self.assertEqual(result["extra_edges"], [
            ("pkg:npm/chokidar@3.6.0", "pkg:npm/glob-parent@6.0.2"),
            ("pkg:npm/glob-stream@8.0.4", "pkg:npm/glob-parent@5.1.2"),
        ])

    def test_omitted_target_edge_and_missing_component(self):
        self.rows.append(row("fsevents", "fsevents@2.3.3"))
        self.rows[1]["to"].append("node_modules/fsevents")
        self.bom["dependencies"][2]["dependsOn"].remove("os")
        result = check_npm.compare(self.bom, self.rows)
        self.assertFalse(result["matches"])
        self.assertEqual(result["missing_edges"], [("pkg:npm/chokidar@3.6.0", "pkg:npm/fsevents@2.3.3")])
        self.assertEqual(result["missing_components"], [])
        self.bom["components"].pop()
        self.assertEqual(check_npm.compare(self.bom, self.rows)["missing_components"], ["pkg:npm/fsevents@2.3.3"])

    def test_duplicate_installations_are_ambiguous(self):
        self.rows[-1]["version"] = "5.1.2"
        with self.assertRaisesRegex(ValueError, "multiple installed"):
            check_npm.compare(self.bom, self.rows)

    def test_duplicate_refs_for_one_version_are_ambiguous(self):
        self.bom["components"].append(component("other", "glob-parent@5.1.2"))
        with self.assertRaisesRegex(ValueError, "multiple SBOM"):
            check_npm.compare(self.bom, self.rows)

    def test_wrong_root_version(self):
        self.rows[0]["version"] = "2"
        with self.assertRaisesRegex(ValueError, "installed .*expected"):
            check_npm.compare(self.bom, self.rows)

    def test_targets(self):
        self.assertEqual(check_npm.target_flags("host"), [])
        self.assertEqual(check_npm.target_flags("win32/x64"), ["--os=win32", "--cpu=x64"])
        for bad in ("linux", "linux//glibc", "linux/x64/glibc/extra"):
            with self.assertRaises(ValueError):
                check_npm.target_flags(bad)

    @patch("gir.check_npm.run")
    def test_ci_runs_in_disposable_directory_with_scripts_disabled(self, run):
        def fake_run(cmd, ws):
            self.assertEqual((ws / "package-lock.json").read_bytes(), b"lock")
            self.assertEqual((ws / "package.json").read_bytes(), b"manifest")
            self.assertIn("--ignore-scripts", cmd)
            return "[]"

        run.side_effect = fake_run
        check_npm.install(b"manifest", b"lock", check_npm.target_flags("linux/x64/glibc"))
        ci, query = run.call_args_list
        self.assertEqual(ci.args[0][:2], ["npm", "ci"])
        self.assertEqual(ci.args[0][-3:], ["--os=linux", "--cpu=x64", "--libc=glibc"])
        self.assertEqual(query.args[0][:3], ["npm", "query", "*"])
        self.assertEqual(ci.args[1], query.args[1])
        self.assertFalse(ci.args[1].exists())
