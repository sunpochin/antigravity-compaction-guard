"""Read-only workspace git-state drift detection and non-blocking delivery cues."""

import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from child_runtime import child_environment, split_shell_command

ROOT = Path(__file__).resolve().parents[1]
SCRIPTS = ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS))
import anchor  # noqa: E402
import delivery  # noqa: E402
import policy  # noqa: E402


def draft(value):
    return "\n\n".join(f"## {i}. Section {i}\n{value} {i}" for i in range(1, 6))


def run_git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=True,
    ).stdout.strip()


class WorkspaceDriftTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="cg-drift-")
        self.addCleanup(temp.cleanup)
        home = Path(temp.name).resolve()
        self.root = home / "private"
        self.ws = home / "repo"
        self.ws.mkdir()
        self.plain = home / "plain"
        self.plain.mkdir()
        self.other = home / "other"
        self.other.mkdir()
        self.origin = 1700000000
        env = mock.patch.dict(
            os.environ,
            {
                **child_environment(home),
                "COMPACTION_GUARD_ANCHOR_ROOT": str(self.root),
            },
            clear=True,
        )
        env.start()
        self.addCleanup(env.stop)

        run_git(self.ws, "init", "-b", "main")
        run_git(self.ws, "config", "user.email", "test@example.com")
        run_git(self.ws, "config", "user.name", "Compaction Guard Test")
        (self.ws / "README.md").write_text("v1\n", encoding="utf-8")
        run_git(self.ws, "add", "README.md")
        run_git(self.ws, "commit", "-m", "initial")
        self.c1 = run_git(self.ws, "rev-parse", "--short", "HEAD")

        self.saved = anchor.write_anchor(
            str(self.ws), draft("pinned work"), now_epoch=self.origin
        )
        self.digest = self.saved["digest"]

    def bind(self, cid, digest=None, ws_path=None, ws_id=None):
        anchor.write_binding(
            cid,
            {
                "workspace_path": str(ws_path or self.ws),
                "workspace_id": ws_id or self.saved["workspace_id"],
                "task": "default",
                "digest": digest or self.digest,
                "anchor_rev": 1,
            },
        )

    def test_git_uses_no_optional_locks(self):
        with mock.patch("subprocess.run") as mocked:
            mocked.return_value = subprocess.CompletedProcess(
                args=[], returncode=0, stdout="abc1234\n", stderr=""
            )
            out = anchor._git(str(self.ws), "rev-parse", "--short", "HEAD")
        self.assertEqual(out, "abc1234")
        cmd = mocked.call_args[0][0]
        self.assertEqual(cmd[:4], ["git", "--no-optional-locks", "-C", str(self.ws)])

    def test_clean_match_reports_no_drift_and_no_offer_prefix(self):
        drift = anchor.inspect_workspace_drift(str(self.ws), self.c1, "main")
        self.assertFalse(drift["drifted"])
        self.assertEqual(drift["reasons"], [])
        self.assertEqual(drift["current_branch"], "main")
        self.assertTrue(
            drift["current_commit"].startswith(self.c1)
            or self.c1.startswith(drift["current_commit"])
        )

        self.bind("clean-cid")
        offered = delivery.offer(
            {
                "conversationId": "clean-cid",
                "workspacePaths": [str(self.ws)],
                "nowEpoch": self.origin + 1,
            },
            session_start=True,
            pol=policy.load_policy(),
        )
        msg = offered["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertNotIn("[Workspace drift:", msg)

        read = delivery.read_scoped_reference(self.digest, str(self.ws), "clean-cid")
        self.assertTrue(read["ok"])
        self.assertFalse(read["workspace_drift"])
        self.assertFalse(read["drift_details"]["drifted"])

    def test_commit_advance_marks_commit_changed_and_preserves_offer_command_line(self):
        (self.ws / "README.md").write_text("v2\n", encoding="utf-8")
        run_git(self.ws, "add", "README.md")
        run_git(self.ws, "commit", "-m", "advance")
        c2 = run_git(self.ws, "rev-parse", "--short", "HEAD")

        drift = anchor.inspect_workspace_drift(str(self.ws), self.c1, "main")
        self.assertTrue(drift["drifted"])
        self.assertEqual(drift["reasons"], ["commit_changed"])
        self.assertEqual(drift["current_commit"], c2)

        self.bind("commit-cid")
        offered = delivery.offer(
            {
                "conversationId": "commit-cid",
                "workspacePaths": [str(self.ws)],
                "nowEpoch": self.origin + 2,
            },
            session_start=True,
            pol=policy.load_policy(),
        )
        msg = offered["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertTrue(msg.startswith(f"[Workspace drift: pinned main@{self.c1}, now main@{c2}] "))
        cmd = split_shell_command(msg.splitlines()[-1])
        self.assertIn("read-ref", cmd)
        self.assertIn(self.digest, cmd)

        read = delivery.read_scoped_reference(self.digest, str(self.ws), "commit-cid")
        self.assertTrue(read["workspace_drift"])
        self.assertEqual(read["drift_details"]["reasons"], ["commit_changed"])

    def test_branch_switch_and_detached_head(self):
        run_git(self.ws, "checkout", "-b", "feat/drift-test")
        (self.ws / "README.md").write_text("v3\n", encoding="utf-8")
        run_git(self.ws, "add", "README.md")
        run_git(self.ws, "commit", "-m", "branch work")
        c3 = run_git(self.ws, "rev-parse", "--short", "HEAD")

        drift = anchor.inspect_workspace_drift(str(self.ws), self.c1, "main")
        self.assertTrue(drift["drifted"])
        self.assertEqual(drift["reasons"], ["commit_changed", "branch_changed"])
        self.assertEqual(drift["current_branch"], "feat/drift-test")

        self.bind("branch-cid")
        offered = delivery.offer(
            {
                "conversationId": "branch-cid",
                "workspacePaths": [str(self.ws)],
                "nowEpoch": self.origin + 3,
            },
            session_start=True,
            pol=policy.load_policy(),
        )
        msg = offered["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertTrue(
            msg.startswith(f"[Workspace drift: pinned main@{self.c1}, now feat/drift-test@{c3}] ")
        )
        self.assertIn("read-ref", msg.splitlines()[-1])

        # Detach HEAD at c3.
        run_git(self.ws, "checkout", "--detach", "HEAD")
        detached = anchor.inspect_workspace_drift(str(self.ws), self.c1, "main")
        self.assertTrue(detached["drifted"])
        self.assertEqual(detached["reasons"], ["commit_changed", "detached_head"])

        self.bind("detached-cid")
        offered_det = delivery.offer(
            {
                "conversationId": "detached-cid",
                "workspacePaths": [str(self.ws)],
                "nowEpoch": self.origin + 4,
            },
            session_start=True,
            pol=policy.load_policy(),
        )
        msg_det = offered_det["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertTrue(
            msg_det.startswith(f"[Workspace drift: pinned main@{self.c1}, now detached@{c3}] ")
        )
        self.assertIn("read-ref", msg_det.splitlines()[-1])

    def test_non_git_workspace_fast_path_makes_zero_git_calls(self):
        plain_saved = anchor.write_anchor(
            str(self.plain), draft("plain dir"), now_epoch=self.origin
        )
        self.bind(
            "plain-cid",
            digest=plain_saved["digest"],
            ws_path=self.plain,
            ws_id=plain_saved["workspace_id"],
        )
        with mock.patch.object(
            anchor, "_git", side_effect=AssertionError("git subprocess called")
        ):
            drift = anchor.inspect_workspace_drift(str(self.plain), "", "")
            self.assertFalse(drift["drifted"])
            offered = delivery.offer(
                {
                    "conversationId": "plain-cid",
                    "workspacePaths": [str(self.plain)],
                    "nowEpoch": self.origin + 5,
                },
                session_start=True,
                pol=policy.load_policy(),
            )
            self.assertTrue(offered["injectSteps"])
            read = delivery.read_scoped_reference(
                plain_saved["digest"], str(self.plain), "plain-cid"
            )
            self.assertTrue(read["ok"])
            self.assertFalse(read["workspace_drift"])

    def test_missing_git_repo_fails_safe_and_cross_workspace_omits_drift(self):
        drift = anchor.inspect_workspace_drift(str(self.plain), self.c1, "main")
        self.assertFalse(drift["drifted"])
        self.assertEqual(drift["reasons"], [])
        self.assertEqual(drift["current_commit"], "")
        self.assertEqual(drift["current_branch"], "")

        ref, receipt = delivery.prepare_scoped_reference(
            self.digest, str(self.other), allow_cross_workspace=True
        )
        self.assertIsNone(receipt)
        self.assertTrue(ref["ok"])
        self.assertFalse(ref["workspace_drift"])
        self.assertIsNone(ref["drift_details"])

    def test_offer_drops_drift_prefix_when_budget_is_tight_without_dropping_receipt(self):
        (self.ws / "README.md").write_text("v4\n", encoding="utf-8")
        run_git(self.ws, "add", "README.md")
        run_git(self.ws, "commit", "-m", "tight budget")
        self.bind("tight-cid")
        base_text = delivery.reference_text(self.digest, str(self.ws), "tight-cid")
        pol = dict(policy.load_policy(), anchor_inject_max_chars=len(base_text) + 5)
        offered = delivery.offer(
            {
                "conversationId": "tight-cid",
                "workspacePaths": [str(self.ws)],
                "nowEpoch": self.origin + 6,
            },
            session_start=True,
            pol=pol,
        )
        msg = offered["injectSteps"][0]["systemMessage"]["systemMessage"]
        self.assertEqual(msg, base_text)


if __name__ == "__main__":
    unittest.main()
