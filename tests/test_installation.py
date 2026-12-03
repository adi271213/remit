"""Execute the copy-ready fetch step against real local Git pull refs."""
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import yaml

ROOT = Path(__file__).resolve().parents[1]


class InstallationFetch(unittest.TestCase):
    def test_template_limits_trigger_paths_and_fetched_history(self):
        text = (ROOT / "examples/github-action-template.yml").read_text()
        self.assertIn("      - '.github/**'", text)
        self.assertIn("      - '**/action.y*ml'", text)
        self.assertIn("          fetch-depth: 1", text)
        self.assertIn("git fetch --depth=1 --no-tags", text)
        self.assertNotIn("fetch-depth: 0", text)

    def test_shallow_fetch_deepens_until_the_action_finds_the_merge_base(self):
        """A depth-1 checkout of a base branch that moved on since the PR branched: the step
        deepens both sides only until the merge base is local, and the Action compares from it
        rather than from the base branch tip. Past the last deepening it warns and falls back."""
        def git(repo, *args):
            return subprocess.check_output(["git", "-C", str(repo), *args], text=True,
                                           stderr=subprocess.DEVNULL).strip()

        def commits(repo, prefix, count):
            subprocess.run(["bash", "-c", f'for i in $(seq {count}); do git commit -q --allow-empty -m "{prefix}-$i"; done'],
                           cwd=repo, check=True)
            return git(repo, "rev-parse", "HEAD")

        for moved, found in ((0, True), (60, True), (700, False)):
            with self.subTest(base_moved_by=moved), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                origin, checkout = root / "origin", root / "checkout"
                origin.mkdir()
                checkout.mkdir()
                git(origin, "init", "-q", "-b", "main")
                for key, value in (("user.name", "Install fixture"), ("user.email", "fixture@example.invalid"),
                                   ("commit.gpgsign", "false"), ("uploadpack.allowAnySHA1InWant", "true")):
                    git(origin, "config", key, value)
                fork = commits(origin, "history", 300)
                git(origin, "checkout", "-q", "-b", "feature")
                head = commits(origin, "feature", 3)
                git(origin, "update-ref", "refs/pull/1/head", head)
                git(origin, "checkout", "-q", "main")
                base = commits(origin, "main", moved) if moved else fork
                # What actions/checkout does with fetch-depth: 1 and the base SHA.
                git(checkout, "init", "-q", "-b", "main")
                git(checkout, "remote", "add", "origin", f"file://{origin}")
                git(checkout, "fetch", "-q", "--depth=1", "--no-tags", "origin", base)
                git(checkout, "checkout", "-q", "--detach", "FETCH_HEAD")

                workflow = yaml.safe_load((ROOT / "examples/github-action-template.yml").read_text())
                step = next(s for s in workflow["jobs"]["privilege-review"]["steps"]
                            if s["name"] == "Fetch proposed head as data")
                env = {**os.environ, "PR_NUMBER": "1", "EXPECTED_HEAD": head, "BASE_SHA": base,
                       "GIT_TERMINAL_PROMPT": "0"}
                result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
                                        cwd=checkout, env=env, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("::warning::" in result.stdout, not found, result.stdout)
                self.assertEqual(git(checkout, "rev-parse", "refs/remotes/origin/privilege-head"), head)
                self.assertEqual(git(checkout, "rev-parse", "HEAD"), base, "the base stays checked out")
                self.assertTrue(Path(checkout, ".git/shallow").exists(), "history is fetched only as deep as needed")
                fetched = int(git(checkout, "rev-list", "--count", "--all"))
                self.assertLess(fetched, 300 + 3 + moved)

                event, report = root / "event.json", root / "report.json"
                event.write_text(json.dumps({"pull_request": {"base": {"sha": base}, "head": {"sha": head}}}))
                entry = subprocess.run([os.sys.executable, str(ROOT / "scripts/action_entry.py")], cwd=root,
                                       env={**os.environ, "GITHUB_EVENT_PATH": str(event),
                                            "PRIVILEGE_REPOSITORY": str(checkout), "PRIVILEGE_REPORT": str(report),
                                            "GITHUB_STEP_SUMMARY": "", "PRIVILEGE_BASE": "", "PRIVILEGE_HEAD": ""},
                                       capture_output=True, text=True, timeout=60)
                self.assertEqual(entry.returncode, 0, entry.stderr)
                self.assertEqual(json.loads(report.read_text())["base"], fork if found else base,
                                 "the Action compares from the merge base when it is in the fetched history")

    def invoke(self, *, expected=None, number="1", publish_ref=True):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            origin, checkout = root / "origin", root / "checkout"
            origin.mkdir()
            checkout.mkdir()

            def git(repo, *args):
                return subprocess.check_output(["git", "-C", str(repo), *args], text=True,
                                               stderr=subprocess.DEVNULL).strip()

            git(origin, "init", "-q", "-b", "main")
            git(origin, "config", "user.name", "Install fixture")
            git(origin, "config", "user.email", "fixture@example.invalid")
            git(origin, "config", "commit.gpgsign", "false")
            (origin / "proposed.py").write_text("raise RuntimeError('proposed code')\n")
            git(origin, "add", ".")
            git(origin, "commit", "-qm", "fixture")
            sha = git(origin, "rev-parse", "HEAD")
            if publish_ref:
                git(origin, "update-ref", "refs/pull/1/head", sha)
            git(checkout, "init", "-q", "-b", "main")
            git(checkout, "remote", "add", "origin", str(origin))
            workflow = yaml.safe_load((ROOT / "examples/github-action-template.yml").read_text())
            step = next(s for s in workflow["jobs"]["privilege-review"]["steps"]
                        if s["name"] == "Fetch proposed head as data")
            env = {**os.environ, "PR_NUMBER": number, "EXPECTED_HEAD": expected or sha, "BASE_SHA": sha,
                   "GIT_TERMINAL_PROMPT": "0"}
            result = subprocess.run(["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", step["run"]],
                                    cwd=checkout, env=env, capture_output=True, text=True, timeout=15)
            self.assertFalse((checkout / "proposed.py").exists())
            head = subprocess.run(["git", "-C", str(checkout), "rev-parse", "--verify", "HEAD"],
                                  capture_output=True)
            self.assertNotEqual(head.returncode, 0, "Fetching must not check out the PR head")
            return result, sha, git(checkout, "status", "--porcelain")

    def test_matching_head_succeeds_without_checkout(self):
        result, _, status = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(status, "")

    def test_moving_head_fails_with_retry_diagnostic(self):
        result, _, _ = self.invoke(expected="f" * 40)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match this event", result.stdout)
        self.assertIn("keep this equality check", result.stdout)

    def test_invalid_event_input_fails_before_fetch(self):
        for kwargs in ({"number": "--upload-pack=bad"}, {"expected": "not-a-sha"}):
            with self.subTest(kwargs=kwargs):
                result, _, _ = self.invoke(**kwargs)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("is invalid", result.stdout)
                self.assertNotIn("From ", result.stderr)

    def test_missing_pull_ref_fails_with_fetch_diagnostic(self):
        result, _, _ = self.invoke(publish_ref=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Could not fetch the public PR head", result.stdout)
        self.assertNotIn("does not match this event", result.stdout)
