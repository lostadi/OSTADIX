from __future__ import annotations

import ast
import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "local_ci_posture.py"
SPEC = importlib.util.spec_from_file_location("ostadix_local_ci_posture", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
posture = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = posture
SPEC.loader.exec_module(posture)


class LocalCiPostureTests(unittest.TestCase):
    def test_capture_fixture_pins_match_checkout(self) -> None:
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        script = workflow.split("<<'PYNATIVE54'\n", 1)[1].split("\n          PYNATIVE54", 1)[0]
        assignments = [
            node.value
            for node in ast.parse(textwrap.dedent(script)).body
            if isinstance(node, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "SOURCE_SHA256" for t in node.targets)
        ]
        self.assertEqual(len(assignments), 1)
        pins = ast.literal_eval(assignments[0])
        self.assertIn("tests/test_ocore_debian_source_origin.py", pins)
        for name, expected in pins.items():
            with self.subTest(source=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), expected)

    def run_posture(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["python3", "-B", str(SCRIPT), *arguments],
            cwd=ROOT,
            text=True,
            capture_output=True,
            check=False,
        )

    def copy_baseline_fixture(self, destination: Path) -> None:
        for relative in (
            ".github/dependabot.yml",
            ".github/workflows/ci.yml",
            ".github/workflows/fuzz.yml",
            ".github/workflows/native-runtime-release.yml",
            "CITATION.cff",
            "Cargo.lock",
            "Cargo.toml",
            "Dockerfile",
            "ci/required-jobs.toml",
            "ci/test-suites.toml",
            "ci/workflow-reviews.toml",
            "docs/CI_POSTURE.md",
            "examples/guix-wasm/Dockerfile",
            "scripts/build_source_release.py",
            "src/bin/olangc/browser_guix/Dockerfile",
            "src/bin/olangc/wasm_exit/Dockerfile",
        ):
            source = ROOT / relative
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

        self.copy_workspace_member_manifests(ROOT, destination)

        # Dependabot coverage includes these independent Cargo roots.
        for relative in (
            "fuzz/Cargo.toml",
            "mcp/ostadix_lang_mcp_server/Cargo.toml",
        ):
            source = ROOT / relative
            target = destination / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, target)

    def copy_workspace_member_manifests(
        self, source_root: Path, destination: Path
    ) -> None:
        # Build the fixture independently of the production coverage checker.
        # Local workspace additions and member globs must remain complete when
        # the root manifest is copied into an isolated temporary directory.
        manifest = tomllib.loads(
            (source_root / "Cargo.toml").read_text(encoding="utf-8")
        )
        for pattern in manifest.get("workspace", {}).get("members", ["."]):
            members = (
                [source_root] if pattern == "." else sorted(source_root.glob(pattern))
            )
            self.assertTrue(members, f"workspace member pattern must resolve: {pattern}")
            for member in members:
                source = member if member.name == "Cargo.toml" else member / "Cargo.toml"
                self.assertTrue(
                    source.is_file(), f"workspace member lacks a manifest: {member}"
                )
                target = destination / source.relative_to(source_root)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)

    @staticmethod
    def finding_ids(report: object) -> set[str]:
        return {
            str(record["id"])
            for record in report.ordered_checks()
            if record["status"] == "finding"
        }

    def audit_native_release_fixture(
        self, text: str, *, relative: str | None = None, update_digest: bool = False
    ) -> object:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            relative = relative or posture.NATIVE_RUNTIME_CONTRACT["path"]
            workflow = root / relative
            workflow.parent.mkdir(parents=True)
            workflow.write_text(text, encoding="utf-8")
            report = posture.PostureReport("baseline", False)
            replacement = dict(posture.NATIVE_RUNTIME_CONTRACT)
            if update_digest:
                replacement["workflow_sha256"] = hashlib.sha256(text.encode()).hexdigest()
            with mock.patch.object(posture, "NATIVE_RUNTIME_CONTRACT", replacement):
                posture.audit_workflow_safety(report, root, [workflow])
            return report

    def native_release_source(self) -> str:
        return (ROOT / posture.NATIVE_RUNTIME_CONTRACT["path"]).read_text(encoding="utf-8")

    def test_exact_native_release_contract_adds_evidence_without_bypassing_reviews(self) -> None:
        report = self.audit_native_release_fixture(self.native_release_source())
        self.assertTrue({"baseline.workflows.permissions", "baseline.workflows.self-hosted"}
                        <= self.finding_ids(report))
        recognized = [record for record in report.checks
                      if record["id"] == "baseline.workflows.native-runtime-contract"]
        self.assertEqual(len(recognized), 1)
        self.assertIn("release-published", recognized[0]["message"])

    def test_native_release_contract_does_not_follow_a_copied_workflow_name(self) -> None:
        report = self.audit_native_release_fixture(
            self.native_release_source(), relative=".github/workflows/other-release.yml"
        )
        self.assertTrue({"baseline.workflows.permissions", "baseline.workflows.self-hosted"}
                        <= self.finding_ids(report))
        self.assertFalse(any(record["id"] == "baseline.workflows.native-runtime-contract"
                             for record in report.checks))

    def test_native_release_digest_covers_physical_newline_bytes(self) -> None:
        original = self.native_release_source()
        for newline in ("\r\n", "\r"):
            with self.subTest(newline=repr(newline)):
                report = self.audit_native_release_fixture(original.replace("\n", newline))
                self.assertTrue({"baseline.workflows.permissions", "baseline.workflows.self-hosted"}
                                <= self.finding_ids(report))
                self.assertFalse(any(record["id"] == "baseline.workflows.native-runtime-contract"
                                     for record in report.checks))

    def test_native_release_contract_pins_inherited_environment_and_job_steps(self) -> None:
        original = self.native_release_source()
        mutations = [
            original.replace("jobs:\n", "env:\n  BASH_ENV: /tmp/injected.sh\n\njobs:\n", 1),
            original.replace("['gh', 'release', 'upload'", "['gh', 'release', 'delete'", 1),
        ]
        for mutated in mutations:
            self.assertNotEqual(mutated, original)
            with self.subTest(change=hashlib.sha256(mutated.encode()).hexdigest()):
                report = self.audit_native_release_fixture(mutated)
                self.assertTrue({"baseline.workflows.permissions", "baseline.workflows.self-hosted"}
                                <= self.finding_ids(report))
                self.assertFalse(any(record["id"] == "baseline.workflows.native-runtime-contract"
                                     for record in report.checks))

    def test_digest_update_alone_cannot_widen_native_runner_or_dependency_contract(self) -> None:
        original = self.native_release_source()
        mutations = [
            original.replace("runner: ubuntu-24.04-arm", "runner: self-hosted", 1),
            original.replace("runner: macos-15", "runner: ${{ inputs.runner }}", 1),
            original.replace("target: aarch64-apple-darwin", "target: x86_64-apple-darwin", 1),
            original.replace("needs: installer-contract", "needs: unrelated", 1),
            original.replace("if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository",
                             "if: always()", 1),
            original.replace("            target: aarch64-apple-darwin\n", "            target: aarch64-apple-darwin\n          - runner: self-hosted\n            target: aarch64-unknown-linux-gnu\n", 1),
        ]
        for mutated in mutations:
            self.assertNotEqual(mutated, original)
            with self.subTest(change=hashlib.sha256(mutated.encode()).hexdigest()):
                report = self.audit_native_release_fixture(mutated, update_digest=True)
                self.assertIn("baseline.workflows.self-hosted", self.finding_ids(report))
                self.assertFalse(any(record["id"] == "baseline.workflows.native-runtime-contract"
                                     for record in report.checks))

    def test_digest_update_alone_cannot_widen_publisher_event_permissions_or_needs(self) -> None:
        original = self.native_release_source()
        mutations = [
            original.replace("github.event_name == 'release' && github.event.action == 'published'", "always()", 1),
            original.replace("    needs: native", "    needs: installer-contract", 1),
            original.replace("      actions: read", "      actions: write", 1),
            original.replace("      contents: write", "      contents: write\n      id-token: write", 1),
            original.replace("  contents: read", "  contents: write", 1),
            original.replace("types: [published]", "types: [published, edited]", 1),
            original.replace("  workflow_dispatch:\n", "  push:\n  workflow_dispatch:\n", 1),
        ]
        for mutated in mutations:
            self.assertNotEqual(mutated, original)
            with self.subTest(change=hashlib.sha256(mutated.encode()).hexdigest()):
                report = self.audit_native_release_fixture(mutated, update_digest=True)
                self.assertIn("baseline.workflows.permissions", self.finding_ids(report))
                self.assertFalse(any(record["id"] == "baseline.workflows.native-runtime-contract"
                                     for record in report.checks))


    def test_another_job_cannot_borrow_the_native_release_write_contract(self) -> None:
        original = self.native_release_source()
        mutated = original.replace("  publish:\n", "  unrelated:\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n    steps:\n      - run: echo unrelated\n\n  publish:\n", 1)
        report = self.audit_native_release_fixture(mutated, update_digest=True)
        self.assertIn("baseline.workflows.permissions", self.finding_ids(report))
        self.assertTrue(any(record["id"] == "baseline.workflows.native-runtime-contract"
                            for record in report.checks))

    def test_checked_in_baseline_passes(self) -> None:
        result = self.run_posture("--profile", "baseline", "--format", "text")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(
            "local-ci-posture: status=pass profile=baseline",
            result.stdout,
        )
        self.assertNotIn("FINDING", result.stdout)
        self.assertNotIn("MISSING", result.stdout)

    def test_copied_baseline_fixture_has_a_complete_workspace(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            report = posture.audit_repository(fixture)

        self.assertEqual(report.exit_code(), 0, report.document())

    def test_workspace_fixture_copies_literal_and_glob_member_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            destination = Path(temporary) / "fixture"
            source.mkdir()
            (source / "Cargo.toml").write_text(
                '[workspace]\nmembers = [".", "new-member", "generated/*"]\n',
                encoding="utf-8",
            )
            expected = {Path("Cargo.toml")}
            for relative, name in (
                ("new-member", "new-member"),
                ("generated/first", "first"),
                ("generated/second", "second"),
            ):
                member = source / relative
                member.mkdir(parents=True)
                (member / "Cargo.toml").write_text(
                    f'[package]\nname = "{name}"\nversion = "0.1.0"\n',
                    encoding="utf-8",
                )
                expected.add(Path(relative) / "Cargo.toml")
            self.copy_workspace_member_manifests(source, destination)
            self.assertEqual(
                {path.relative_to(destination) for path in destination.rglob("Cargo.toml")},
                expected,
            )
            for relative in expected:
                self.assertEqual(
                    (source / relative).read_bytes(),
                    (destination / relative).read_bytes(),
                )

    def test_json_report_is_deterministic_and_versioned(self) -> None:
        first = self.run_posture("--profile", "baseline", "--format", "json")
        second = self.run_posture("--profile", "baseline", "--format", "json")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertEqual(first.stdout, second.stdout)
        document = json.loads(first.stdout)
        self.assertEqual(document["schema"], "ostadix.local-ci-posture/v1")
        self.assertEqual(document["status"], "pass")
        self.assertEqual(document["exit_code"], 0)
        ordering = [
            (
                record["id"],
                record.get("path", ""),
                record.get("line", 0),
                record["message"],
            )
            for record in document["checks"]
        ]
        self.assertEqual(ordering, sorted(ordering))

    def test_baseline_reports_unpinned_action_risky_trigger_write_and_runner(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            workflow = fixture / ".github/workflows/ci.yml"
            text = workflow.read_text(encoding="utf-8")
            text = text.replace(
                "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1",
                "actions/checkout@v7",
                1,
            )
            text = text.replace("  pull_request:\n", "  pull_request_target:\n", 1)
            text = text.replace("  contents: read\n", "  contents: write\n", 1)
            text = text.replace("runs-on: ubuntu-latest", "runs-on: self-hosted", 1)
            workflow.write_text(text, encoding="utf-8")

            report = posture.audit_repository(fixture)

        self.assertEqual(report.exit_code(), 1)
        self.assertTrue(
            {
                "baseline.actions.full-sha",
                "baseline.workflows.risky-triggers",
                "baseline.workflows.permissions",
                "baseline.workflows.self-hosted",
            }.issubset(self.finding_ids(report))
        )

    def test_inline_mapping_risky_trigger_is_a_finding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            workflow = fixture / ".github/workflows/fuzz.yml"
            text = workflow.read_text(encoding="utf-8")
            start = text.index("on:\n")
            end = text.index("\n\n", start)
            text = text[:start] + "on: {pull_request_target: {}, push: {}}" + text[end:]
            workflow.write_text(text, encoding="utf-8")

            report = posture.audit_repository(fixture)

        self.assertEqual(report.exit_code(), 1)
        self.assertIn(
            "baseline.workflows.risky-triggers",
            self.finding_ids(report),
        )

    def test_inline_write_permission_is_a_finding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            workflow = fixture / ".github/workflows/ci.yml"
            text = workflow.read_text(encoding="utf-8")
            text = text.replace(
                "permissions:\n  contents: read\n",
                "permissions: {contents: write, actions: read}\n",
                1,
            )
            workflow.write_text(text, encoding="utf-8")

            report = posture.audit_repository(fixture)

        self.assertEqual(report.exit_code(), 1)
        self.assertIn("baseline.workflows.permissions", self.finding_ids(report))

    def test_release_workflow_reviews_report_exact_source_and_finding_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            report = posture.audit_repository(fixture)
        reviewed = [record for record in report.checks if "review" in record]
        self.assertEqual(len(reviewed), 2)
        for record in reviewed:
            self.assertEqual(record["status"], "pass")
            self.assertEqual(record["path"], ".github/workflows/native-runtime-release.yml")
            self.assertEqual(record["line"], record["review"]["line"])
            self.assertEqual(record["id"], record["review"]["finding_id"])
            self.assertIn(record["review"]["sha256"], record["message"])
            self.assertIn(record["review"]["reason"], record["message"])

    def test_changed_reviewed_workflow_retains_original_findings(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            workflow = fixture / ".github/workflows/native-runtime-release.yml"
            workflow.write_bytes(workflow.read_bytes() + b"\n# requires another review\n")
            report = posture.audit_repository(fixture)
        self.assertTrue({
            "baseline.workflows.reviews",
            "baseline.workflows.permissions",
            "baseline.workflows.self-hosted",
        }.issubset(self.finding_ids(report)))

    def test_malformed_or_missing_review_never_suppresses_findings(self) -> None:
        variants = [
            None,
            "schema = [malformed TOML",
            'schema = "ostadix.workflow-reviews/v2"\nreviews = []\n',
        ]
        original = (ROOT / "ci/workflow-reviews.toml").read_text()
        variants += [
            original.replace('job = "publish"', 'job = "other"'),
            original.replace("line = 99", "line = true"),
            original.replace('finding_id = "baseline.workflows.permissions"',
                             'finding_id = "baseline.workflows.risky-triggers"'),
            original.replace('reason = "Only the release-published', 'unknown = "Only the release-published'),
        ]
        for value in variants:
            with self.subTest(value=value), tempfile.TemporaryDirectory() as temporary:
                fixture = Path(temporary)
                self.copy_baseline_fixture(fixture)
                path = fixture / "ci/workflow-reviews.toml"
                if value is None:
                    path.unlink()
                else:
                    path.write_text(value)
                report = posture.audit_repository(fixture)
                self.assertTrue({
                    "baseline.workflows.reviews",
                    "baseline.workflows.permissions",
                    "baseline.workflows.self-hosted",
                }.issubset(self.finding_ids(report)))
                self.assertFalse(any("review" in record for record in report.checks))

    def test_unknown_runner_is_rejected_even_after_review_hash_is_refreshed(self) -> None:
        for runner in ("self-hosted", "unknown-hosted-label", "${{ inputs.runner }}"):
            with self.subTest(runner=runner), tempfile.TemporaryDirectory() as temporary:
                fixture = Path(temporary)
                self.copy_baseline_fixture(fixture)
                workflow = fixture / ".github/workflows/native-runtime-release.yml"
                workflow.write_text(workflow.read_text().replace("runner: macos-15", f"runner: {runner}"))
                reviews = fixture / "ci/workflow-reviews.toml"
                before = hashlib.sha256((ROOT / ".github/workflows/native-runtime-release.yml").read_bytes()).hexdigest()
                after = hashlib.sha256(workflow.read_bytes()).hexdigest()
                reviews.write_text(reviews.read_text().replace(before, after))
                report = posture.audit_repository(fixture)
                self.assertIn("baseline.workflows.self-hosted", self.finding_ids(report))
                self.assertIn("baseline.workflows.reviews", self.finding_ids(report))

    def test_publisher_review_requires_the_release_gate_after_hash_refresh(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            workflow = fixture / ".github/workflows/native-runtime-release.yml"
            before = hashlib.sha256(workflow.read_bytes()).hexdigest()
            workflow.write_text(workflow.read_text().replace(
                "if: github.event_name == 'release' && github.event.action == 'published'",
                "if: always()",
            ) + "\n      #    if: github.event_name == 'release' && github.event.action == 'published'\n")
            after = hashlib.sha256(workflow.read_bytes()).hexdigest()
            reviews = fixture / "ci/workflow-reviews.toml"
            reviews.write_text(reviews.read_text().replace(before, after))
            report = posture.audit_repository(fixture)
        self.assertIn("baseline.workflows.permissions", self.finding_ids(report))
        self.assertIn("baseline.workflows.reviews", self.finding_ids(report))

    def test_review_does_not_cover_new_writes_or_another_workflow(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            workflow = fixture / ".github/workflows/native-runtime-release.yml"
            before = hashlib.sha256(workflow.read_bytes()).hexdigest()
            workflow.write_text(workflow.read_text().replace("      actions: read", "      actions: write"))
            after = hashlib.sha256(workflow.read_bytes()).hexdigest()
            reviews = fixture / "ci/workflow-reviews.toml"
            reviews.write_text(reviews.read_text().replace(before, after))
            another = fixture / ".github/workflows/another.yml"
            another.write_text("on: push\npermissions: {contents: write}\njobs:\n  other:\n    runs-on: ${{ inputs.runner }}\n")
            report = posture.audit_repository(fixture)
        findings = [record for record in report.checks if record["status"] == "finding"]
        self.assertTrue(any(record["path"] == ".github/workflows/native-runtime-release.yml"
                            and "actions: write" in record["message"] for record in findings))
        self.assertTrue(any(record["path"] == ".github/workflows/another.yml"
                            and record["id"] == "baseline.workflows.permissions" for record in findings))
        self.assertTrue(any(record["path"] == ".github/workflows/another.yml"
                            and record["id"] == "baseline.workflows.self-hosted" for record in findings))

    def test_required_aggregate_drift_is_a_finding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            workflow = fixture / ".github/workflows/ci.yml"
            text = workflow.read_text(encoding="utf-8")
            text = text.replace("      - docker\n", "", 1)
            workflow.write_text(text, encoding="utf-8")

            report = posture.audit_repository(fixture)

        self.assertEqual(report.exit_code(), 1)
        self.assertIn("baseline.required-aggregate", self.finding_ids(report))

    def test_dependabot_must_cover_every_independent_cargo_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            dependabot = fixture / ".github/dependabot.yml"
            text = dependabot.read_text(encoding="utf-8")
            text = text.replace(
                "  - package-ecosystem: cargo\n"
                "    directory: /fuzz\n"
                "    schedule:\n"
                "      interval: weekly\n"
                "    open-pull-requests-limit: 3\n",
                "",
            )
            dependabot.write_text(text, encoding="utf-8")

            report = posture.audit_repository(fixture)

        findings = [
            record
            for record in report.ordered_checks()
            if record["id"] == "baseline.dependabot.coverage"
            and record["status"] == "finding"
        ]
        self.assertTrue(any("cargo at /fuzz" in record["message"] for record in findings))

    def test_dependabot_must_cover_nested_wasm_dockerfiles(self) -> None:
        for directory in (
            "examples/guix-wasm",
            "src/bin/olangc/browser_guix",
            "src/bin/olangc/wasm_exit",
        ):
            with self.subTest(directory=directory), tempfile.TemporaryDirectory() as temporary:
                fixture = Path(temporary)
                self.copy_baseline_fixture(fixture)
                dockerfile = Path(directory) / "Dockerfile"
                self.assertEqual(
                    (fixture / dockerfile).read_bytes(), (ROOT / dockerfile).read_bytes()
                )
                dependabot = fixture / ".github/dependabot.yml"
                text = dependabot.read_text(encoding="utf-8")
                entry = (
                    "  - package-ecosystem: docker\n"
                    f"    directory: /{directory}\n"
                    "    schedule:\n"
                    "      interval: weekly\n"
                    "    open-pull-requests-limit: 3\n"
                )
                self.assertEqual(text.count(entry), 1)
                dependabot.write_text(text.replace(entry, "", 1), encoding="utf-8")

                report = posture.audit_repository(fixture)
                findings = [
                    record["message"]
                    for record in report.ordered_checks()
                    if record["id"] == "baseline.dependabot.coverage"
                    and record["status"] == "finding"
                ]
                self.assertEqual(report.exit_code(), 1)
                self.assertEqual(
                    findings, [f"missing Dependabot update for docker at /{directory}"]
                )

    def test_root_dependabot_entry_covers_declared_workspace_member(self) -> None:
        self.assertEqual(
            posture._manifest_directories(ROOT)
            & {
                ("cargo", "/"),
                ("cargo", "/crates/ostadix-api"),
                ("cargo", "/fuzz"),
                ("cargo", "/mcp/ostadix_lang_mcp_server"),
            },
            {
                ("cargo", "/"),
                ("cargo", "/fuzz"),
                ("cargo", "/mcp/ostadix_lang_mcp_server"),
            },
        )

    def test_malformed_workspace_members_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            manifest = fixture / "Cargo.toml"
            text = manifest.read_text(encoding="utf-8")
            text, replacements = re.subn(
                r"(?ms)^\[workspace\]\s*\n.*?(?=^\[|\Z)",
                '[workspace]\nmembers = "crates/ostadix-api"\n\n',
                text,
                count=1,
            )
            self.assertEqual(replacements, 1)
            manifest.write_text(text, encoding="utf-8")

            report = posture.audit_repository(fixture)

        findings = [
            record
            for record in report.ordered_checks()
            if record["id"] == "baseline.dependabot.coverage"
            and record["status"] == "finding"
        ]
        self.assertTrue(
            any("cargo at /crates/ostadix-api" in record["message"] for record in findings)
        )

    def test_excluded_cargo_roots_remain_independent(self) -> None:
        covered = posture._root_workspace_member_manifests(ROOT)
        self.assertIsNotNone(covered)
        assert covered is not None
        self.assertNotIn(ROOT / "fuzz/Cargo.toml", covered)
        self.assertNotIn(
            ROOT / "mcp/ostadix_lang_mcp_server/Cargo.toml", covered
        )
        for relative in (
            "fuzz/Cargo.toml",
            "mcp/ostadix_lang_mcp_server/Cargo.toml",
        ):
            manifest = tomllib.loads((ROOT / relative).read_text(encoding="utf-8"))
            self.assertEqual(manifest["workspace"]["members"], ["."])

    def test_full_profile_returns_two_when_tools_or_policy_are_missing(self) -> None:
        report = posture.audit_repository(
            ROOT,
            profile="full",
            which=lambda _tool: None,
        )
        self.assertEqual(report.exit_code(), 2)
        missing_ids = {
            str(record["id"])
            for record in report.ordered_checks()
            if record["status"] == "missing"
        }
        self.assertEqual(
            {f"full.tool.{tool}" for tool in posture.FULL_TOOLS}
            | {"full.config.cargo-deny"},
            missing_ids,
        )

    def test_full_profile_runs_available_tools_before_returning_two(self) -> None:
        calls: list[list[str]] = []

        def runner(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(command))
            if Path(command[0]).name == "git":
                return subprocess.CompletedProcess(command, 0, stdout="", stderr="")
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            report = posture.audit_repository(
                fixture,
                profile="full",
                runner=runner,
                which=lambda tool: "/tools/actionlint" if tool == "actionlint" else None,
            )

        self.assertEqual(report.exit_code(), 2)
        self.assertTrue(
            any(Path(command[0]).name == "actionlint" for command in calls)
        )

    def test_full_profile_uses_direct_tools_and_isolates_cargo_deny(self) -> None:
        calls: list[tuple[list[str], dict[str, object]]] = []

        def runner(command: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append((list(command), kwargs))
            if Path(command[0]).name == "git" and command[1:3] == ["status", "--porcelain=v1"]:
                return subprocess.CompletedProcess(command, 0, stdout=" M fixture\n", stderr="")
            if Path(command[0]).name == "cargo-deny":
                analyzer_root = Path(str(kwargs["cwd"]))
                self.assertFalse((analyzer_root / ".git").exists())
                self.assertFalse((analyzer_root / "target").exists())
            return subprocess.CompletedProcess(command, 0, stdout="[]\n", stderr="")

        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            (fixture / "deny.toml").write_text("[advisories]\n", encoding="utf-8")
            # Full profile requires readable Git metadata. The runner supplies
            # the status response; this marker also models a repository root.
            (fixture / ".git").mkdir()
            (fixture / "target").mkdir()
            (fixture / "target" / "must-not-be-mirrored").write_text(
                "build output\n", encoding="utf-8"
            )
            report = posture.audit_repository(
                fixture,
                profile="full",
                runner=runner,
                which=lambda tool: f"/tools/{tool}",
            )

        self.assertEqual(report.exit_code(), 0, report.document())
        commands = [command for command, _ in calls]
        self.assertTrue(any(Path(command[0]).name == "cargo-audit" for command in commands))
        self.assertTrue(any(Path(command[0]).name == "cargo-deny" for command in commands))
        self.assertFalse(any(Path(command[0]).name == "cargo" for command in commands))
        self.assertTrue(
            all("shell" not in kwargs or kwargs["shell"] is False for _, kwargs in calls)
        )
        audit_commands = [
            command for command in commands if Path(command[0]).name == "cargo-audit"
        ]
        self.assertTrue(all("--no-fetch" in command for command in audit_commands))
        self.assertTrue(all("--no-yanked" in command for command in audit_commands))
        deny_commands = [
            command for command in commands if Path(command[0]).name == "cargo-deny"
        ]
        self.assertTrue(all("--offline" in command for command in deny_commands))
        self.assertTrue(all("--locked" in command for command in deny_commands))
        zizmor_commands = [
            command for command in commands if Path(command[0]).name == "zizmor"
        ]
        self.assertTrue(all("--offline" in command for command in zizmor_commands))
        self.assertTrue(all("json-v1" in command for command in zizmor_commands))
        gitleaks_commands = [
            command for command in commands if Path(command[0]).name == "gitleaks"
        ]
        self.assertTrue(all("--redact" in command for command in gitleaks_commands))
        deny_calls = [
            kwargs
            for command, kwargs in calls
            if Path(command[0]).name == "cargo-deny"
        ]
        self.assertTrue(deny_calls)
        self.assertTrue(
            all(Path(str(kwargs["cwd"])) != fixture for kwargs in deny_calls)
        )
        actionlint_commands = [
            command for command in commands if Path(command[0]).name == "actionlint"
        ]
        self.assertTrue(all("-no-color" not in command for command in actionlint_commands))

    def test_github_mode_uses_only_get_and_accepts_required_effective_rules(self) -> None:
        calls: list[list[str]] = []

        def runner(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(command))
            endpoint = command[-1]
            if endpoint == "repos/lostadi/Ostadix-lang":
                payload: object = {"default_branch": "master"}
            elif endpoint.endswith("actions/permissions/workflow"):
                payload: object = {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                }
            elif "/rules/branches/" in endpoint:
                payload = [
                    {"type": "pull_request"},
                    {
                        "type": "required_status_checks",
                        "parameters": {
                            "required_status_checks": [{"context": "Required CI"}]
                        },
                    },
                ]
            elif endpoint.endswith("branches/master/protection"):
                payload = {}
            else:
                return subprocess.CompletedProcess(command, 1, stdout="", stderr="unexpected")
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=json.dumps(payload),
                stderr="",
            )

        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            with mock.patch.dict(
                os.environ,
                {
                    "GITHUB_REPOSITORY": "lostadi/Ostadix-lang",
                },
                clear=True,
            ):
                report = posture.audit_repository(
                    fixture,
                    include_github=True,
                    runner=runner,
                    which=lambda tool: "/tools/gh" if tool == "gh" else None,
                )

        self.assertEqual(report.exit_code(), 0, report.document())
        gh_calls = [command for command in calls if Path(command[0]).name == "gh"]
        self.assertEqual(len(gh_calls), 4)
        self.assertTrue(all(command[1:4] == ["api", "--method", "GET"] for command in gh_calls))

    def test_github_mode_accepts_legacy_branch_protection(self) -> None:
        calls: list[list[str]] = []

        def runner(command: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            calls.append(list(command))
            endpoint = command[-1]
            if endpoint == "repos/lostadi/Ostadix-lang":
                payload: object = {"default_branch": "feature/protection"}
            elif endpoint.endswith("actions/permissions/workflow"):
                payload = {
                    "default_workflow_permissions": "read",
                    "can_approve_pull_request_reviews": False,
                }
            elif "/rules/branches/" in endpoint:
                payload = []
            elif endpoint.endswith("branches/feature%2Fprotection/protection"):
                payload = {
                    "required_pull_request_reviews": {
                        "required_approving_review_count": 1
                    },
                    "required_status_checks": {
                        "contexts": ["Required CI"],
                        "checks": [],
                    },
                }
            else:
                return subprocess.CompletedProcess(
                    command, 1, stdout="", stderr="unexpected"
                )
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=json.dumps(payload),
                stderr="",
            )

        with tempfile.TemporaryDirectory() as temporary:
            fixture = Path(temporary)
            self.copy_baseline_fixture(fixture)
            with mock.patch.dict(
                os.environ,
                {"GITHUB_REPOSITORY": "lostadi/Ostadix-lang"},
                clear=True,
            ):
                report = posture.audit_repository(
                    fixture,
                    include_github=True,
                    runner=runner,
                    which=lambda tool: "/tools/gh" if tool == "gh" else None,
                )

        self.assertEqual(report.exit_code(), 0, report.document())
        gh_calls = [command for command in calls if Path(command[0]).name == "gh"]
        self.assertTrue(
            any("feature%2Fprotection" in command[-1] for command in gh_calls)
        )


if __name__ == "__main__":
    unittest.main()
