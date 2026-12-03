"""Check a candidate's reported xgo builds and matching libznn load results."""

import argparse
import json
import re
import sys

from bind_replay import read_regular


SHA256 = re.compile(r"[0-9a-f]{64}")
REVISION = re.compile(r"[0-9a-f]{40}")
VERSION = re.compile(r"(?:go)?(\d+)\.(\d+)(?:\.(\d+))?")
PREREQUISITES = {"ordinary_tests", "release_tests"}


def version_tuple(value):
    match = VERSION.fullmatch(value)
    if match is None:
        raise ValueError("Expected a numeric Go release version")
    return tuple(int(part or 0) for part in match.groups())


def check_finished(row):
    if type(row["actual_exit"]) is not int or row["actual_exit"] != 0 or row["output_complete"] is not True:
        raise ValueError("A required command did not finish successfully")
    if SHA256.fullmatch(row["stdout_sha256"]) is None:
        raise ValueError("A required command log is missing its SHA-256 pin")


def release_targets(baseline):
    return {
        (group["package"], target): (group["buildmode"], group["build_tags"])
        for group in baseline["release_matrix"]
        for target in group["targets"]
    }


def validate_release_receipt(baseline, report, revision):
    if REVISION.fullmatch(revision) is None or report["source_revision"] != revision:
        raise ValueError("The release report differs from the requested candidate commit")
    go_floor = version_tuple(baseline["gnark_profiles_minimum_go"])
    if version_tuple(report["module_go"]) < go_floor:
        raise ValueError("The candidate module does not meet the gnark toolchain floor")
    tests = report["tests"]
    if set(tests) != PREREQUISITES:
        raise ValueError("Expected the ordinary and release prerequisite test reports")
    for command in tests.values():
        check_finished(command)
        if version_tuple(command["go_version"]) < go_floor:
            raise ValueError("A prerequisite test used an older Go toolchain")

    launcher = baseline["xgo_launcher"]
    image = baseline["image_registry"]
    if report["xgo_version"] != launcher["version"] or report["xgo_sha256"] != launcher["published_checksum"]["sha256"]:
        raise ValueError("The report does not pin the expected xgo launcher")
    if report["image_digest"] != image["amd64_manifest_digest"]:
        raise ValueError("The report does not pin the expected amd64 build image")

    expected = release_targets(baseline)
    actual = set()
    libraries = 0
    for row in report["builds"]:
        key = (row["package"], row["target"])
        if key not in expected or key in actual or (row["buildmode"], row["build_tags"]) != expected[key]:
            raise ValueError("A release build is duplicate or differs from its matrix definition")
        actual.add(key)
        check_finished(row)
        if version_tuple(row["go_version"]) != version_tuple(image["toolchain_env"]["GO_VERSION"]):
            raise ValueError("A release build used a different Go toolchain")
        digest = row["artifact_sha256"]
        if SHA256.fullmatch(digest) is None:
            raise ValueError("A release build is missing its artifact SHA-256")
        if row["package"] == "cmd/libznn":
            load = row["load"]
            check_finished(load)
            if load["target"] != row["target"] or load["artifact_sha256"] != digest:
                raise ValueError("A libznn load does not match its build artifact and target")
            libraries += 1
    if actual != set(expected):
        raise ValueError("The release report does not cover the complete matrix")
    return {"status": "RECEIPT_FIELDS_MATCH", "source_revision": revision, "prerequisites": len(tests),
            "cross_builds": len(actual), "shared_library_loads": libraries}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", help="Pinned xgo workflow and registry evidence JSON")
    parser.add_argument("receipt", help="Candidate report containing the command and artifact pins")
    parser.add_argument("source_revision", help="Expected candidate commit")
    args = parser.parse_args()
    try:
        baseline = json.loads(read_regular(args.baseline, 256 << 10))
        receipt = json.loads(read_regular(args.receipt, 256 << 10))
        report = validate_release_receipt(baseline, receipt, args.source_revision)
    except (KeyError, OSError, TypeError, ValueError) as error:
        print(f"Release receipt check failed: {error}" if type(error) is ValueError else "Release receipt is incomplete",
              file=sys.stderr)
        return 1
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
