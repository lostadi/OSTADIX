from __future__ import annotations

import unittest
from unittest.mock import Mock, patch
import subprocess
from pathlib import Path
import os
import tempfile

from scripts.check_commit_authors import (
    CommitMetadata,
    LEGACY_POLICY_BASELINE,
    ROOT,
    cargo_author_values,
    cff_project_author_violations,
    commit_violations,
    contains_forbidden_identity,
    owned_cargo_author_violations,
    policy_boundary,
    project_metadata_violations,
    revision_spec,
    select_scan_base,
)


LEE_IDENTITY = "Lee Daghlar Ostadi <34668360+lostadi@users.noreply.github.com>"
GITHUB_IDENTITY = "GitHub <noreply@github.com>"


def commit(**overrides: str) -> CommitMetadata:
    values = {
        "oid": "a" * 40,
        "author_name": "Lee Daghlar Ostadi",
        "author_email": "ostadi.lee@gmail.com",
        "committer_name": "Lee Daghlar Ostadi",
        "committer_email": "ostadi.lee@gmail.com",
        "message": "Document the example tool as a supported development tool",
    }
    values.update(overrides)
    return CommitMetadata(**values)


class AuthorCheckTests(unittest.TestCase):
    def test_tooling_mentions_pass(self) -> None:
        self.assertEqual(commit_violations(commit()), [])

    def test_tool_author_and_committer_identities_are_rejected(self) -> None:
        violations = commit_violations(
            commit(
                author_name="Example Tool",
                committer_name="Example Tool",
            )
        )
        self.assertEqual(
            {(item.field, item.value) for item in violations},
            {
                ("author name", "Example Tool"),
                ("committer name", "Example Tool"),
            },
        )

    def test_only_exact_lee_name_is_allowed_for_both_git_identities(self) -> None:
        for field in ("author_name", "committer_name"):
            for name in ("lostadi", "Lee Ostadi", "Another Person", "AI Assistant"):
                with self.subTest(field=field, name=name):
                    self.assertTrue(commit_violations(commit(**{field: name})))
        self.assertEqual(
            commit_violations(commit(author_email="lee@example.invalid")), []
        )

    def test_extra_author_identity_trailers_remain_rejected(self) -> None:
        for key in (
            "Co-Authored-By", "Author", "Authored-By", "Co-Author", "CoAuthored-By",
            "Coauthor", "Coauthor-By", "Co-Authored", "CoAuthors", "Authors",
            "Authors-By", "Co-Authors-By",
        ):
            with self.subTest(key=key):
                self.assertTrue(commit_violations(commit(
                    message=f"Change\n\n{key}: Another Person <person@example.invalid>\n"
                )))

    def test_message_body_prose_is_not_an_identity_trailer(self) -> None:
        for credit in (
            "Generated with Codex", "This commit was written by AI Assistant",
            "🤖 Generated with Claude Code", "Code reviewed by Gemini",
            "Implemented with the help of an LLM",
            "🤖 Generated with [Claude Code](https://example.invalid)",
            "AI-assisted commit", "LLM-generated",
        ):
            with self.subTest(credit=credit):
                self.assertEqual(commit_violations(commit(message=f"Change\n\n{credit}")), [])

    def test_non_identity_trailer_keys_are_permitted(self) -> None:
        for key in (
            "Assisted-By", "Generated-By", "Reviewed-By", "Tested-By",
            "Pair-Programmed-By", "Credits", "Codex-Session-Id", "Agent-Transcript",
            "Contributed-By", "Contributor", "Signed-Off-By",
        ):
            with self.subTest(key=key):
                self.assertEqual(commit_violations(commit(
                    message=f"Change\n\n{key}: Example development provenance\n"
                )), [])

    def test_factual_ai_tool_descriptions_remain_allowed(self) -> None:
        for message in (
            "Document AI-generated output detection",
            "Add Gemini integration and Codex CLI examples",
            "Preserve Gemini assistance and repair explicit Ostadix execution",
        ):
            with self.subTest(message=message):
                self.assertEqual(commit_violations(commit(message=message)), [])

    def test_contribution_credit_cannot_change_git_publication_identity(self) -> None:
        violations = commit_violations(
            commit(
                message=(
                    "Implement feature\n\n"
                    "Co-Authored-By: Example Tool <tool@example.invalid>\n"
                    "Contributor: Example Helper <helper@example.invalid>\n"
                )
            )
        )
        self.assertEqual(len(violations), 1)
        self.assertEqual(violations[0].field, "co-authored-by trailer")

    def test_project_author_metadata_is_clean(self) -> None:
        self.assertEqual(project_metadata_violations(), [])

    def test_owned_cargo_metadata_requires_the_allowed_author_only(self) -> None:
        for authors in (["Another Person"], ["Lee Daghlar Ostadi", "Another Person"], []):
            with self.subTest(authors=authors):
                manifest = {"package": {"authors": authors}}
                self.assertTrue(owned_cargo_author_violations("Cargo.toml", manifest))
                self.assertEqual(owned_cargo_author_violations("vendor/Cargo.toml", manifest), [])
        self.assertEqual(owned_cargo_author_violations(
            "crates/ostadix-api/Cargo.toml",
            {"package": {"authors": ["Lee Daghlar Ostadi <lee@example.invalid>"]}},
        ), [])

    def test_cff_software_and_preferred_citation_have_only_lee(self) -> None:
        text = (
            'authors:\n  - family-names: Ostadi\n    given-names: Lee Daghlar\n'
            '    orcid: "https://orcid.org/0009-0001-6380-9558"\n'
            'preferred-citation:\n  authors:\n    - family-names: Ostadi\n'
            '      given-names: Lee Daghlar\n'
        )
        self.assertEqual(cff_project_author_violations(text), [])
        for invalid in (
            text.replace("Lee Daghlar", "Someone Else", 1),
            text.replace("9558", "1234"),
            text.replace("preferred-citation:", "  - name: Another Person\npreferred-citation:"),
            text.replace("      given-names: Lee Daghlar", "      given-names: Someone Else"),
            'authors: [{name: "Lee Daghlar Ostadi"}, {name: "Another Person"}]\n',
            "title: Missing authors\n",
        ):
            with self.subTest(invalid=invalid):
                self.assertTrue(cff_project_author_violations(invalid))

    def test_public_session_provenance_links_are_not_scrubbed(self) -> None:
        violations = commit_violations(
            commit(message="Fix runtime\n\nAgent-Logs-Url: https://example.invalid/session\n")
        )
        self.assertEqual(violations, [])

    def test_copilot_identity_is_rejected_but_tool_documentation_is_allowed(self) -> None:
        self.assertTrue(contains_forbidden_identity("GitHub Copilot <copilot@github.com>"))
        self.assertTrue(contains_forbidden_identity("copilot[bot]"))
        self.assertEqual(commit_violations(commit(message="Document Copilot integration")), [])

    def test_revision_spec_uses_policy_boundary_for_missing_or_zero_base(self) -> None:
        self.assertEqual(
            revision_spec(None, "HEAD", fallback_base=LEGACY_POLICY_BASELINE),
            f"{LEGACY_POLICY_BASELINE}..HEAD",
        )
        self.assertEqual(
            revision_spec(
                "0" * 40,
                "abc123",
                fallback_base=LEGACY_POLICY_BASELINE,
            ),
            f"{LEGACY_POLICY_BASELINE}..abc123",
        )
        self.assertEqual(
            revision_spec("base", "head", fallback_base="fallback"),
            "base..head",
        )

    @patch("scripts.check_commit_authors.subprocess.run")
    def test_policy_boundary_tracks_rewritten_introduction(
        self, run: Mock
    ) -> None:
        introduction = "1" * 40
        parent = "2" * 40
        run.side_effect = (
            # additions of the original name, its removals, additions of the
            # current name, then the introduction's parent.
            subprocess.CompletedProcess([], 0, f"{introduction}\n", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, "", ""),
            subprocess.CompletedProcess([], 0, f"{parent}\n", ""),
        )
        self.assertEqual(policy_boundary("rewritten-head"), (introduction, parent))

    def test_checked_in_legacy_baseline_is_policy_introduction_parent(self) -> None:
        policy_commit, parent = policy_boundary("HEAD")
        self.assertIsNotNone(policy_commit)
        self.assertEqual(parent, LEGACY_POLICY_BASELINE)
        resolved = subprocess.run(
            [
                "git",
                "-C",
                str(ROOT),
                "cat-file",
                "-e",
                f"{LEGACY_POLICY_BASELINE}^{{commit}}",
            ],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        self.assertEqual(resolved.returncode, 0)

    def test_missing_or_unrelated_push_base_uses_policy_boundary(self) -> None:
        fallback = "f" * 40
        self.assertEqual(
            select_scan_base(None, fallback, base_is_ancestor=False), fallback
        )
        self.assertEqual(
            select_scan_base("0" * 40, fallback, base_is_ancestor=False), fallback
        )
        self.assertEqual(
            select_scan_base("old-lineage", fallback, base_is_ancestor=False),
            fallback,
        )
        self.assertEqual(
            select_scan_base("current-base", fallback, base_is_ancestor=True),
            "current-base",
        )

    def test_workspace_inherited_author_identity_is_inspected(self) -> None:
        manifest = {
            "package": {"authors": {"workspace": True}},
            "workspace": {"package": {"authors": ["OpenAI Codex"]}},
        }
        self.assertEqual(
            cargo_author_values(manifest),
            [("workspace.package.authors", "OpenAI Codex")],
        )

    def test_identity_matching_is_narrow(self) -> None:
        self.assertTrue(contains_forbidden_identity("OpenAI Codex"))
        self.assertTrue(contains_forbidden_identity("claude-code@example.invalid"))
        self.assertTrue(contains_forbidden_identity("Assistant <noreply@anthropic.com>"))
        self.assertFalse(
            contains_forbidden_identity("Claude Shannon <claude@example.invalid>")
        )
        self.assertFalse(contains_forbidden_identity("Alice <alice@openai.com>"))
        self.assertFalse(contains_forbidden_identity("codec validation"))


class AuthorCheckPrePushTests(unittest.TestCase):
    """Exercise the real hook against disposable Git history, never a remote."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="ostadix-author-check-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.env = dict(os.environ)
        self.env.update({
            "GIT_AUTHOR_NAME": "Lee Daghlar Ostadi",
            "GIT_AUTHOR_EMAIL": "lee@example.invalid",
            "GIT_COMMITTER_NAME": "Lee Daghlar Ostadi",
            "GIT_COMMITTER_EMAIL": "lee@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        self.git("init", "-q", "-b", "main")
        self.base = self.make_commit("Legacy baseline", author="Legacy Author")
        for name in ("NOTICE", "ORIGIN.md", "crates/ostadix-api/NOTICE", "SPEC.md", "ostadix-lang-info.md"):
            self.write(name, "Lee Daghlar Ostadi\n")
        self.write("README.md", "# Project\n\n## Citation and authorship\nLee Daghlar Ostadi\n")
        self.write(".github/CODEOWNERS", "* @lostadi\n")
        self.write("Cargo.toml", '[package]\nname = "fixture"\nversion = "0.1.0"\nauthors = ["Lee Daghlar Ostadi"]\n')
        for name in ("scripts/check_commit_authors.py", ".githooks/pre-push"):
            self.write(name, (ROOT / name).read_text())
        (self.repo / ".githooks/pre-push").chmod(0o755)
        self.policy = self.make_commit("Introduce author check")

    def write(self, name: str, text: str) -> None:
        path = self.repo / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def git(
        self, *args: str, env: dict[str, str] | None = None, check: bool = True
    ) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.repo, env=env or self.env,
            check=check, capture_output=True, text=True,
        ).stdout.strip()

    def make_commit(self, message: str, author: str = "Lee Daghlar Ostadi") -> str:
        self.git("add", ".")
        env = dict(self.env, GIT_AUTHOR_NAME=author)
        self.git("-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q", "-m", message, env=env)
        return self.git("rev-parse", "HEAD")

    def push_check(self, head: str, base: str | None = None) -> subprocess.CompletedProcess[str]:
        return self.run_hook(f"refs/heads/candidate {head} refs/heads/published {base or '0' * 40}\n")

    def run_hook(self, protocol: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.repo / ".githooks/pre-push"), "origin", "unused.invalid"],
            cwd=self.repo, env=self.env, input=protocol, capture_output=True, text=True,
        )

    def test_new_branch_accepts_policy_history_without_rewriting_legacy_baseline(self) -> None:
        result = self.push_check(self.policy)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("author check: pass", result.stdout)

    def test_outgoing_branch_is_checked_when_checked_out_head_is_clean(self) -> None:
        bad = self.make_commit("Candidate change", author="Someone Else")
        self.git("checkout", "--detach", self.policy)
        result = self.push_check(bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("author name: Someone Else", result.stderr)

    def test_interior_new_commit_cannot_hide_behind_clean_tip(self) -> None:
        self.make_commit("Candidate change", author="Someone Else")
        tip = self.make_commit("Clean tip")
        result = self.push_check(tip, self.policy)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Someone Else", result.stderr)

    def test_outgoing_metadata_uses_exact_tip_instead_of_working_tree(self) -> None:
        self.write("NOTICE", "Author: Codex\n")
        bad = self.make_commit("Update authorship")
        self.git("checkout", "--detach", self.policy)
        result = self.push_check(bad)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("NOTICE", result.stderr)
        self.write("NOTICE", "Author: Codex\n")
        result = self.push_check(self.policy)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_missing_remote_object_scans_policy_history(self) -> None:
        bad = self.make_commit("Bad candidate", author="Someone Else")
        result = self.push_check(bad, "f" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Someone Else", result.stderr)

    def test_legacy_tip_without_policy_is_rejected(self) -> None:
        result = self.push_check(self.base)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not contain", result.stderr)

    def test_deletions_and_empty_push_publish_nothing(self) -> None:
        for protocol in ("", f"(delete) {'0' * 40} refs/heads/old {self.base}\n"):
            result = self.run_hook(protocol)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_malformed_protocol_and_noncommit_object_fail(self) -> None:
        for protocol in ("bad input\n", f"HEAD not-an-oid refs/heads/main {'0' * 40}\n"):
            result = self.run_hook(protocol)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("invalid pre-push", result.stderr)
        blob = self.git("rev-parse", "HEAD:README.md")
        self.assertNotEqual(self.push_check(blob).returncode, 0)

    def make_merge(
        self,
        author: str = LEE_IDENTITY,
        committer: str = GITHUB_IDENTITY,
        side_author: str = "Lee Daghlar Ostadi",
    ) -> str:
        # a side branch and a main-line commit give the merge two real parents.
        self.git("checkout", "-q", "-b", "side")
        self.make_commit("Side change", author=side_author)
        self.git("checkout", "-q", "main")
        self.make_commit("Main change")
        self.git(
            "-c", "commit.gpgsign=false", "merge", "-q", "--no-ff",
            "-m", "Merge side", "side", env=self.identity_env(author, committer),
        )
        return self.git("rev-parse", "HEAD")

    def identity_env(self, author: str, committer: str) -> dict[str, str]:
        author_name, author_email = author[:-1].split(" <")
        committer_name, committer_email = committer[:-1].split(" <")
        return dict(
            self.env,
            GIT_AUTHOR_NAME=author_name,
            GIT_AUTHOR_EMAIL=author_email,
            GIT_COMMITTER_NAME=committer_name,
            GIT_COMMITTER_EMAIL=committer_email,
        )

    def both_checks(self, head: str) -> list[subprocess.CompletedProcess[str]]:
        # ci uses --base/--head while the hook reads stdin; both must agree.
        range_check = subprocess.run(
            [
                "python3", str(self.repo / "scripts/check_commit_authors.py"),
                "--base", self.policy, "--head", head,
            ],
            cwd=self.repo, env=self.env, capture_output=True, text=True,
        )
        return [self.push_check(head, self.policy), range_check]

    def test_github_committed_merge_authored_by_lee_passes(self) -> None:
        head = self.make_merge()
        for result in self.both_checks(head):
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("author check: pass", result.stdout)

    def test_historical_personal_email_github_merge_passes_both_checks(self) -> None:
        head = self.make_merge(author="Lee Daghlar Ostadi <ostadi.lee@gmail.com>")
        for result in self.both_checks(head):
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("author check: pass", result.stdout)

    def test_personal_email_cannot_authorize_single_parent_github_commit(self) -> None:
        self.git(
            "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q",
            "-m", "Web edit", env=self.identity_env(
                "Lee Daghlar Ostadi <ostadi.lee@gmail.com>", GITHUB_IDENTITY
            ),
        )
        for result in self.both_checks(self.git("rev-parse", "HEAD")):
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("committer name: GitHub", result.stderr)

    def test_single_parent_commit_with_github_committer_fails(self) -> None:
        self.git(
            "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q",
            "-m", "Web edit", env=self.identity_env(LEE_IDENTITY, GITHUB_IDENTITY),
        )
        head = self.git("rev-parse", "HEAD")
        for result in self.both_checks(head):
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("committer name: GitHub", result.stderr)

    def test_github_committed_merge_authored_by_someone_else_fails(self) -> None:
        for author in (
            "Someone Else <34668360+lostadi@users.noreply.github.com>",
            "Lee Daghlar Ostadi <lee@example.invalid>",
        ):
            with self.subTest(author=author):
                self.git("checkout", "-q", "main")
                self.git("reset", "-q", "--hard", self.policy)
                self.git("branch", "-q", "-D", "side", check=False)
                head = self.make_merge(author=author)
                for result in self.both_checks(head):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("committer name: GitHub", result.stderr)

    def test_github_merge_cannot_hide_foreign_commit_on_second_parent(self) -> None:
        # the exception covers the merge only, never the history it brings in.
        head = self.make_merge(side_author="Someone Else")
        for result in self.both_checks(head):
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("author name: Someone Else", result.stderr)
            self.assertNotIn("committer name: GitHub", result.stderr)

    def test_normal_lee_commit_passes(self) -> None:
        self.git(
            "-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q",
            "-m", "Ordinary change", env=self.identity_env(LEE_IDENTITY, LEE_IDENTITY),
        )
        head = self.git("rev-parse", "HEAD")
        for result in self.both_checks(head):
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_release_event_checks_the_actual_tag_like_a_new_push(self) -> None:
        def event(tag: str, head: str = self.policy) -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                ["python3", "scripts/check_commit_authors.py", "--ref-type", "tag",
                 "--event-ref", f"refs/tags/{tag}", "--head", head, "--base", head],
                cwd=self.repo, env=self.env, capture_output=True, text=True,
            )

        tag = ("-c", "tag.gpgsign=false", "tag")
        self.git(*tag, "-a", "good", "-m", "Release")
        self.assertEqual(event("good").returncode, 0)
        good_oid = self.git("rev-parse", "refs/tags/good")
        self.assertEqual(event("good", good_oid).returncode, 0)
        self.assertIn("event commit", event("good", self.base).stderr)
        self.git(*tag, "lightweight")
        self.assertIn("must be annotated", event("lightweight").stderr)
        self.assertNotEqual(event("missing").returncode, 0)
        self.git(*tag, "-a", "bad", "-m", "Release",
                 env=dict(self.env, GIT_COMMITTER_NAME="Other Tagger"))
        bad_oid = self.git("rev-parse", "refs/tags/bad")
        self.assertIn("tag object", event("good", bad_oid).stderr)
        self.git(*tag, "-a", "nested", "bad", "-m", "Release")
        self.git(*tag, "-a", "credit", "-m", "Release\n\nCo-Authored-By: Other")
        for name, issue in (("bad", "Other Tagger"), ("nested", "Other Tagger"),
                            ("credit", "co-authored-by trailer")):
            with self.subTest(name=name):
                result = event(name)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(issue, result.stderr)
                self.assertEqual(result.stderr, self.push_check(
                    self.git("rev-parse", f"refs/tags/{name}")
                ).stderr)
        self.make_commit("Interior", author="Someone Else")
        tip = self.make_commit("Valid tip")
        self.git(*tag, "-a", "history", "-m", "Release")
        self.assertIn("Someone Else", event("history", tip).stderr)

    def test_annotated_tag_message_and_tagger_are_checked(self) -> None:
        env = dict(self.env, GIT_COMMITTER_NAME="Other Tagger")
        self.git("-c", "tag.gpgsign=false", "tag", "-a", "bad", "-m", "Release", env=env)
        result = self.push_check(self.git("rev-parse", "refs/tags/bad"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Other Tagger", result.stderr)
        self.git("-c", "tag.gpgsign=false", "tag", "-a", "outer", "bad", "-m", "Release")
        result = self.push_check(self.git("rev-parse", "refs/tags/outer"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Other Tagger", result.stderr)
        self.git("-c", "tag.gpgsign=false", "tag", "-a", "credit", "-m", "Release\n\nGenerated with AI")
        result = self.push_check(self.git("rev-parse", "refs/tags/credit"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("author check: pass", result.stdout)


if __name__ == "__main__":
    unittest.main()


class AuthorCheckRenameBoundaryTests(unittest.TestCase):
    """The introduction boundary must survive the check's rename."""

    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory(prefix="ostadix-author-rename-")
        self.addCleanup(self.temp.cleanup)
        self.repo = Path(self.temp.name)
        self.env = dict(os.environ)
        self.env.update({
            "GIT_AUTHOR_NAME": "Lee Daghlar Ostadi",
            "GIT_AUTHOR_EMAIL": "lee@example.invalid",
            "GIT_COMMITTER_NAME": "Lee Daghlar Ostadi",
            "GIT_COMMITTER_EMAIL": "lee@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": os.devnull,
        })
        self.git("init", "-q", "-b", "main")
        self.base = self.commit("Legacy baseline")
        script = (ROOT / "scripts/check_commit_authors.py").read_text()
        (self.repo / "scripts").mkdir()
        (self.repo / "scripts/check_attribution.py").write_text(script)
        self.introduction = self.commit("Introduce author check")
        self.git("mv", "scripts/check_attribution.py", "scripts/check_commit_authors.py")
        self.renamed = self.commit("Rename author check")

    def git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args], cwd=self.repo, env=self.env,
            check=True, capture_output=True, text=True,
        ).stdout.strip()

    def commit(self, message: str) -> str:
        self.git("add", "-A")
        self.git("-c", "commit.gpgsign=false", "commit", "--allow-empty", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def boundary(self, head: str):
        import scripts.check_commit_authors as check
        with patch.object(check, "ROOT", self.repo):
            return check.policy_boundary(head)

    def test_heads_before_and_after_the_rename_find_the_same_introduction(self) -> None:
        expected = (self.introduction, self.base)
        self.assertEqual(self.boundary(self.introduction), expected)
        self.assertEqual(self.boundary(self.renamed), expected)

    def test_a_rewritten_rename_still_finds_the_introduction(self) -> None:
        # rename detection would miss a rename that also rewrote the file.
        (self.repo / "scripts/check_commit_authors.py").write_text("# rewritten\n")
        head = self.commit("Rewrite author check")
        self.assertEqual(self.boundary(head), (self.introduction, self.base))

    def test_independent_renames_on_merged_branches_preserve_the_boundary(self) -> None:
        self.git("checkout", "-q", "-b", "side", self.introduction)
        self.git("mv", "scripts/check_attribution.py", "scripts/check_commit_authors.py")
        script = self.repo / "scripts/check_commit_authors.py"
        script.write_text(script.read_text() + "\n# Independent branch update.\n")
        side = self.commit("Rename and update author check on side branch")
        self.git("checkout", "-q", "main")
        self.git(
            "-c", "commit.gpgsign=false", "merge", "--no-ff", "-q",
            "-m", "Merge independent author-check rename", side,
        )
        # Path simplification can hide the old-name deletion from one side
        # while retaining both new-name additions. Audit the complete DAG.
        self.assertEqual(self.boundary("HEAD"), (self.introduction, self.base))

    def test_adding_the_new_name_beside_the_old_one_is_rejected(self) -> None:
        self.git("checkout", "-q", "--detach", self.introduction)
        (self.repo / "scripts/check_commit_authors.py").write_text("# second check\n")
        head = self.commit("Add a second author check")
        with self.assertRaises(RuntimeError):
            self.boundary(head)
