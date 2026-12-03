import copy
import json
from pathlib import Path
import unittest

from check_xgo_release import release_targets, validate_release_receipt


HERE = Path(__file__).parent
REVISION = "12" * 20


class ReleaseReceiptTests(unittest.TestCase):
    def setUp(self):
        baseline = json.loads((HERE / "xgo-workflow-registry-results.json").read_bytes())
        self.baseline = baseline
        done = {"actual_exit": 0, "output_complete": True, "stdout_sha256": "34" * 32}
        artifact = "56" * 32
        self.report = {
            "source_revision": REVISION,
            "module_go": "1.24.0",
            "tests": {name: {**done, "go_version": "go1.24.0"} for name in ("ordinary_tests", "release_tests")},
            "xgo_version": baseline["xgo_launcher"]["version"],
            "xgo_sha256": baseline["xgo_launcher"]["published_checksum"]["sha256"],
            "image_digest": baseline["image_registry"]["amd64_manifest_digest"],
            "builds": [],
        }
        for (package, target), (mode, tags) in release_targets(baseline).items():
            row = {**done, "package": package, "target": target, "buildmode": mode, "build_tags": tags,
                   "go_version": "go1.24.1", "artifact_sha256": artifact}
            if package == "cmd/libznn":
                row["load"] = {**done, "target": target, "artifact_sha256": artifact}
            self.report["builds"].append(row)

    def test_checks_the_complete_release_matrix_and_library_loads(self):
        report = validate_release_receipt(self.baseline, self.report, REVISION)
        self.assertEqual(report, {"status": "RECEIPT_FIELDS_MATCH", "source_revision": REVISION,
                                  "prerequisites": 2, "cross_builds": 10, "shared_library_loads": 5})

    def test_requires_all_release_targets(self):
        self.report["builds"].pop()
        with self.assertRaisesRegex(ValueError, "complete matrix"):
            validate_release_receipt(self.baseline, self.report, REVISION)

    def test_does_not_accept_a_load_of_a_different_artifact(self):
        load = next(row["load"] for row in self.report["builds"] if "load" in row)
        load["artifact_sha256"] = "ab" * 32
        with self.assertRaisesRegex(ValueError, "does not match its build artifact"):
            validate_release_receipt(self.baseline, self.report, REVISION)

    def test_requires_the_gnark_toolchain_floor_for_both_prerequisites(self):
        for name in self.report["tests"]:
            with self.subTest(name=name):
                changed = copy.deepcopy(self.report)
                changed["tests"][name]["go_version"] = "go1.23.9"
                with self.assertRaisesRegex(ValueError, "older Go toolchain"):
                    validate_release_receipt(self.baseline, changed, REVISION)


if __name__ == "__main__":
    unittest.main()
