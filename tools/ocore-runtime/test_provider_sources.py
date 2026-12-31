import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


spec = importlib.util.spec_from_file_location("provider_sources", Path(__file__).with_name("provider_sources.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class ProviderSourceTests(unittest.TestCase):
    @staticmethod
    def checksum(path):
        return f" {hashlib.sha256(path.read_bytes()).hexdigest()} {path.stat().st_size} {path.name}\n"

    def fixture(self, root):
        provider = root / "libcandidate.a"
        # Ordinary ar, with two distinct same-named members and odd-byte padding.
        content = bytearray(b"!<arch>\n")
        claims = []
        for index, body in enumerate((b"first member", b"second member")):
            content.extend(f"{'same.o/':<16}{0:<12}{0:<6}{0:<6}{'100644':<8}{len(body):<10}`\n".encode())
            content.extend(body)
            if len(body) % 2:
                content.extend(b"\n")
            claims.append({"index": index, "member": "same.o", "sha256": hashlib.sha256(body).hexdigest(),
                           "bytes": len(body)})
        provider.write_bytes(content)
        a = {k: v for k, v in module.artifact(provider).items() if k != "stable_during_read"}
        occurrences = [{"original": a, "snapshot": a, "invocation_id": invocation, "archive_member": claims[index]}
                       for invocation, index in [("first", 0), ("second", 1), ("third", 0)]]
        report = root / "capture.json"
        report.write_text(json.dumps({"schema": "ocore-runtime-capture-v1", "native_linkage": {"unowned_native_providers": occurrences}}))
        catalog = root / "packages.json"
        catalog.write_text(json.dumps({"schema": "ocore-native-provider-package-candidates-v1", "packages": [
            {"binary_package": "candidate-dev", "binary_version": "9", "source_package": "candidate",
             "source_version": "8", "providers": [{**a, "ownership": "installed-package-database-claim"}]}]}))
        archive = root / "candidate_8.orig.tar.xz"
        archive.write_bytes(b"original source archive")
        package = root / "candidate_8.debian.tar.xz"
        package.write_bytes(b"packaging and patches")
        descriptor = root / "candidate_8.dsc"
        rows = self.checksum(archive) + self.checksum(package)
        descriptor.write_text("Format: 3.0 (quilt)\nSource: candidate\nVersion: 8\nChecksums-Sha256:\n" + rows)
        metadata = root / "Sources"
        metadata.write_text("Package: candidate\nVersion: 8\nDirectory: pool/main/c/candidate\n"
                            "Format: 3.0 (quilt)\nChecksums-Sha256:\n" + self.checksum(descriptor) + rows)
        return provider, report, catalog, metadata, archive

    def test_missing_occurrence_lists_are_not_empty_observations(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            hosted = root / "loader.json"
            hosted.write_text(json.dumps({"schema": "ocore-hosted-native-provider-observation-v1"}))
            with self.assertRaisesRegex(ValueError, "occurrence list"):
                module.inventory([report], catalog, [metadata], root, observation_paths=[hosted])
            for linkage in [None, {}, {"unowned_native_providers": {}}]:
                report.write_text(json.dumps({"schema": "ocore-runtime-capture-v1", "native_linkage": linkage}))
                with self.assertRaisesRegex(ValueError, "native linkage|occurrence list"):
                    module.inventory([report], catalog, [metadata], root)

    def test_null_occurrence_retains_position_and_empty_inventory_gap(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            report.write_text(json.dumps({"schema": "ocore-runtime-capture-v1",
                                          "native_linkage": {"unowned_native_providers": [None]}}))
            result = module.inventory([report], catalog, [metadata], root)
            self.assertEqual([gap["kind"] for gap in result["gaps"]],
                             ["unidentified_provider", "no_identified_providers"])
            self.assertEqual(result["gaps"][0]["pointer"], "/native_linkage/unowned_native_providers/0")

    def test_incomplete_package_identity_cannot_be_a_candidate(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            data = json.loads(catalog.read_text())
            valid, = data["packages"]
            for key in ("binary_package", "binary_version", "source_package", "source_version"):
                with self.subTest(key=key):
                    invalid = {k: v for k, v in valid.items() if k != key}
                    data["packages"] = [invalid, valid]
                    catalog.write_text(json.dumps(data))
                    result = module.inventory([report], catalog, [metadata], root)
                    self.assertEqual(result["gaps"], [{"kind": "malformed_package_candidate", "package_index": 0}])
                    claim, = result["providers"][0]["package_candidates"]
                    self.assertEqual(claim["pointer"], "/packages/1")

    def test_preserves_every_occurrence_duplicate_member_name_and_cold_member(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            result = module.inventory([report], catalog, [metadata], root)
            self.assertEqual(result["provider_occurrences"], 3)
            self.assertEqual(len(result["providers"]), 1)
            self.assertEqual([x["index"] for x in result["providers"][0]["archive_members"]], [0, 1])
            self.assertEqual([x["invocation_id"] for x in result["providers"][0]["occurrences"]], ["first", "second", "third"])
            self.assertTrue(result["source_packages"][0]["metadata_candidates"][0]["archives"][0]["available_and_sha256_verified"])
            for key in ["complete", "source_provider_ownership_complete", "dependency_closure_complete",
                        "ocore_lowering_complete", "native_execution_qualified", "runtime_complete"]:
                self.assertFalse(result[key])
            self.assertFalse(result["providers"][0]["package_candidates"][0]["source_ownership_admitted"])

    def test_member_matches_actual_archive_range_and_reused_index(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider, report, catalog, metadata, _ = self.fixture(root)
            result = module.inventory([report], catalog, [metadata], root)
            self.assertEqual(result["gaps"], [])
            rows = result["providers"][0]["occurrences"]
            self.assertTrue(all(row["archive_member_matches_recorded"] for row in rows))
            self.assertEqual([row["archive_member_data_offset"] for row in rows], [68, 140, 68])
            self.assertEqual(provider.read_bytes()[140:153], b"second member")
            captured = json.loads(report.read_text())
            middle = captured["native_linkage"]["unowned_native_providers"][1]
            original = middle["archive_member"]
            for invalid in (None, dict(original, index=True), dict(original, index=0),
                            dict(original, index=-1), dict(original, index=2),
                            dict(original, member="other.o"), dict(original, sha256="1" * 64),
                            dict(original, bytes=13.0)):
                with self.subTest(invalid=invalid):
                    middle["archive_member"] = invalid
                    report.write_text(json.dumps(captured))
                    result = module.inventory([report], catalog, [metadata], root)
                    gap, = result["gaps"]
                    self.assertEqual(gap["kind"], "archive_member_unverified")
                    self.assertEqual(gap["occurrence_indices"], [1])
                    rows = result["providers"][0]["occurrences"]
                    self.assertEqual([row["archive_member_matches_recorded"] for row in rows], [True, False, True])
                    self.assertNotIn("archive_member_data_offset", rows[1])

    def test_descriptor_binds_source_package_version_and_ordered_archive_pins(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, archive = self.fixture(root)
            descriptor = root / "candidate_8.dsc"
            package = root / "candidate_8.debian.tar.xz"
            original = descriptor.read_text()
            index = metadata.read_text()
            dsc_row = self.checksum(descriptor)
            result = module.inventory([report], catalog, [metadata], root)
            candidate = result["source_packages"][0]["metadata_candidates"][0]
            inputs = candidate["debian_source_inputs"]
            self.assertEqual((inputs["package"], inputs["version"]), ("candidate", "8"))
            self.assertEqual(inputs["dsc"]["file"], descriptor.name)
            self.assertEqual([a["file"] for a in inputs["archives"]], [archive.name, package.name])
            self.assertNotIn("authentication", inputs)
            for value in [original.replace("Source: candidate", "Source: other"),
                          original.replace("Version: 8", "Version: 9"),
                          original.replace("3.0 (quilt)", "1.0"),
                          original.replace(self.checksum(package), ""),
                          original.replace(self.checksum(archive), self.checksum(package)),
                          original.replace(self.checksum(archive) + self.checksum(package),
                                           self.checksum(package) + self.checksum(archive))]:
                with self.subTest(value=value):
                    descriptor.write_text(value)
                    # Pin even the altered dsc in the index. Its contents must still agree.
                    metadata.write_text(index.replace(dsc_row, self.checksum(descriptor)))
                    result = module.inventory([report], catalog, [metadata], root)
                    gap, = result["gaps"]
                    self.assertEqual(gap["kind"], "debian_source_inputs_unverified")
                    candidate = result["source_packages"][0]["metadata_candidates"][0]
                    self.assertNotIn("debian_source_inputs", candidate)

    def test_missing_descriptor_and_symlink_are_not_source_inputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, archive = self.fixture(root)
            descriptor = root / "candidate_8.dsc"
            index = metadata.read_text()
            metadata.write_text(index.replace(self.checksum(descriptor), ""))
            result = module.inventory([report], catalog, [metadata], root)
            self.assertEqual(result["gaps"][0]["kind"], "debian_source_inputs_unverified")
            metadata.write_text(index)
            copy = archive.rename(root / "copy")
            archive.symlink_to(copy)
            result = module.inventory([report], catalog, [metadata], root)
            self.assertEqual(result["gaps"][0]["kind"], "source_archive_unavailable_or_mismatched")
            self.assertNotIn("debian_source_inputs", result["source_packages"][0]["metadata_candidates"][0])

    def test_exact_source_version_does_not_substitute_latest(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            metadata.write_text(metadata.read_text().replace("Version: 8", "Version: 9"))
            result = module.inventory([report], catalog, [metadata], root)
            self.assertIn("exact_source_version_metadata_missing", [x["kind"] for x in result["gaps"]])
            self.assertEqual(result["source_packages"][0]["version"], "8")

    def test_snapshot_cannot_rebind_an_original_to_other_matching_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, archive = self.fixture(root)
            capture = json.loads(report.read_text())
            for row in capture["native_linkage"]["unowned_native_providers"]:
                row["snapshot"] = module.artifact(archive)
            report.write_text(json.dumps(capture))
            result = module.inventory([report], catalog, [metadata], root)
            entry = result["providers"][0]
            self.assertFalse(entry["provider_bytes_match_recorded"])
            self.assertIn("differs from original", entry["observation_error"])
            self.assertEqual(result["gaps"][0]["observation_indices"], [0])

    def test_checks_each_distinct_copy_once_and_keeps_late_failures(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider, report, catalog, metadata, _ = self.fixture(root)
            copy = root / "other-copy"
            copy.write_bytes(provider.read_bytes())
            other = root / "later.json"
            capture = json.loads(report.read_text())
            for row in capture["native_linkage"]["unowned_native_providers"]:
                row["snapshot"]["path"] = str(copy)
            other.write_text(json.dumps(capture))
            with patch.object(module, "artifact", wraps=module.artifact) as read:
                result = module.inventory([report, other], catalog, [metadata], root)
            self.assertEqual(sum(c.args == (copy,) for c in read.call_args_list), 1)
            self.assertEqual(result["gaps"], [])
            self.assertEqual([row["observation_index"] for row in result["providers"][0]["occurrences"]],
                             [0, 0, 0, 1, 1, 1])
            for missing in (False, True):
                if missing:
                    copy.unlink()
                else:
                    copy.write_bytes(b"different bytes")
                result = module.inventory([report, other], catalog, [metadata], root)
                self.assertEqual(result["provider_occurrences"], 6)
                self.assertFalse(result["providers"][0]["provider_bytes_match_recorded"])
                self.assertEqual(result["gaps"][0]["observation_indices"], [1])

    def test_damaged_live_provider_cannot_hide_behind_capture_snapshot(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider, report, catalog, metadata, _ = self.fixture(root)
            snapshot = root / "snapshot"
            snapshot.write_bytes(provider.read_bytes())
            capture = json.loads(report.read_text())
            rows = capture["native_linkage"]["unowned_native_providers"]
            for row in rows:
                row["snapshot"]["path"] = str(snapshot)
            report.write_text(json.dumps(capture))
            provider.write_bytes(b"changed since capture")
            hosted = root / "hosted.json"
            hosted.write_text(json.dumps({"schema": "ocore-hosted-native-provider-observation-v1",
                                          "providers": [{"original": rows[0]["original"]}]}))
            result = module.inventory([report], catalog, [metadata], root, observation_paths=[hosted])
            self.assertEqual([o["matches"] for o in result["providers"][0]["observations"]], [True, False])
            self.assertEqual(result["gaps"][0]["kind"], "provider_bytes_unverified")

    def test_invalid_pin_types_are_not_original_or_snapshot_identities(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            capture = json.loads(report.read_text())
            rows = capture["native_linkage"]["unowned_native_providers"]
            rows[0]["original"]["bytes"] = True
            rows[1]["snapshot"] = None
            rows[2]["snapshot"]["path"] = ["unexpected"]
            report.write_text(json.dumps(capture))
            result = module.inventory([report], catalog, [metadata], root)
            self.assertEqual(result["provider_occurrences"], 2)
            self.assertEqual(result["gaps"][0]["kind"], "unidentified_provider")
            self.assertEqual(result["gaps"][1]["observation_indices"], [0, 1])

    def test_unowned_root_retains_identity_and_reason_separately_from_packages(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            capture = json.loads(report.read_text())
            rows = capture["native_linkage"]["unowned_native_providers"]
            rows.append({"root": rows[0]["original"], "reason": "missing producer"})
            report.write_text(json.dumps(capture))
            result = module.inventory([report], catalog, [metadata], root)
            self.assertEqual(result["provider_occurrences"], 3)
            gap, = result["gaps"]
            self.assertEqual(gap["kind"], "unowned_capture_root")
            self.assertEqual(gap["root"], rows[0]["original"])
            self.assertEqual(gap["reason"], "missing producer")
            self.assertTrue(gap["pointer"].endswith("/3"))

    def test_source_archive_tamper_is_visible(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, archive = self.fixture(root)
            archive.write_bytes(b"changed source")
            result = module.inventory([report], catalog, [metadata], root)
            self.assertIn("source_archive_unavailable_or_mismatched", [x["kind"] for x in result["gaps"]])

    def test_package_claim_cannot_rebind_provider_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            c = json.loads(catalog.read_text());c["packages"][0]["providers"][0]["sha256"] = "f" * 64
            catalog.write_text(json.dumps(c))
            result = module.inventory([report], catalog, [metadata], root)
            self.assertFalse(result["providers"][0]["package_candidates"])
            self.assertIn("package_provider_hash_mismatch", [x["kind"] for x in result["gaps"]])

    def test_original_report_and_catalog_are_not_mutated(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            _, report, catalog, metadata, _ = self.fixture(root)
            original = [p.read_bytes() for p in [report, catalog, metadata]]
            module.inventory([report], catalog, [metadata], root)
            self.assertEqual(original, [p.read_bytes() for p in [report, catalog, metadata]])

    def test_archive_path_escape_is_rejected_without_reading_it(self):
        with self.assertRaisesRegex(ValueError, "single filename"):
            module.source_archives({"Checksums-Sha256": "f" * 64 + " 4 ../outside"})

    def test_hosted_loader_observation_stays_distinct_from_linker_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider, report, catalog, metadata, _ = self.fixture(root)
            observation = root / "hosted-loader.json"
            original = {k: v for k, v in module.artifact(provider).items() if k != "stable_during_read"}
            observation.write_text(json.dumps({"schema": "ocore-hosted-native-provider-observation-v1",
                                               "providers": [{"original": original}]}))
            result = module.inventory([report], catalog, [metadata], root,
                                      observation_paths=[observation])
            self.assertEqual(result["provider_occurrences"], 4)
            self.assertEqual(result["providers"][0]["occurrences"][-1]["input_kind"], "hosted-loader-observation")
            self.assertFalse(result["dependency_closure_complete"])


if __name__ == "__main__":
    unittest.main()
