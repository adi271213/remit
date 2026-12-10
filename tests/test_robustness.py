"""Linear-time scanning of repository-controlled text, and helpers without other coverage."""
from pathlib import Path
import random
import re
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit import flows  # noqa: E402
from remit.scan import compare  # noqa: E402
from remit.sources import Snapshot, merge_base  # noqa: E402



def reference_expressions(text: str) -> list[tuple[int, int]]:
    """(start, end) of each ${{ ... }}, read one character at a time: a }} inside a quoted
    string ('a}}b', '' escaping a quote) does not close an expression, and an expression that is
    never closed ends the search."""
    spans, start = [], 0
    while (start := text.find("${{", start)) != -1:
        i, quoted = start + 3, False
        while i < len(text):
            if text[i] == "'":
                if quoted and text[i:i + 2] == "''":
                    i += 2
                    continue
                quoted = not quoted
            elif not quoted and text[i:i + 2] == "}}":
                break
            i += 1
        else:
            return spans
        spans.append((start, i + 2))
        start = i + 2
    return spans


# The patterns the linear scanners replaced; they define the expected results.
FILE_WRITE = re.compile(r"""([A-Za-z_][\w-]*)=(.*?)["']?\s*>>\s*["']?\$\{?(GITHUB_OUTPUT|GITHUB_ENV)\}?""")
PR_API = re.compile(r"\bgh\s+pr\s+view\b|\bgh\s+api\b[^\n]*\bpulls\b|api\.github\.com/repos/[^\s'\"]*/pulls",
                    re.IGNORECASE)
ATOMS = ["${{", "}}", "{", "}", "$", "a", "Z", "_", "-", "9", "é", "=", " ", "\t", " ", '"', "'", ">>", ">",
         "\n", "GITHUB_OUTPUT", "GITHUB_ENV", "$GITHUB_ENV", "${GITHUB_OUTPUT}", "x=1", "echo ", "gh", "api", "gh api ",
         "gh pr view", "pulls", "PULLS", "/pulls", "api.github.com/repos/", "o/r", "/", ";", "\r"]


class LinearScanners(unittest.TestCase):
    def test_same_results_as_the_patterns_they_replace(self):
        rng = random.Random(2026)
        for _ in range(20000):
            text = "".join(rng.choice(ATOMS) for _ in range(rng.randint(0, 25)))
            with self.subTest(text=text):
                spans = reference_expressions(text)
                self.assertEqual(flows.expressions(text), [text[a + 3:b - 2] for a, b in spans])
                kept = [text[b:a] for (_, b), (a, _) in zip([(0, 0)] + spans, spans + [(len(text), 0)])]
                self.assertEqual(flows.without_expressions(text), "".join(kept))
                self.assertEqual(flows.pull_request_lookup(text), bool(PR_API.search(text)))
                for line in text.splitlines():
                    self.assertEqual(flows.file_writes(line), FILE_WRITE.findall(line))

    def test_hostile_long_lines_stay_fast(self):
        # Each of these took minutes with the backtracking patterns.
        n = 400_000
        shapes = ["x" * n, "a=" * (n // 2), "${{ " * (n // 4), "git checkout " + "gh api " * (n // 7),
                  "git fetch " + "gh\napi " * (n // 8), ("x=" + " " * 50 + ">> ") * (n // 55)]
        for text in shapes:
            job = {"runs-on": "ubuntu-latest",
                   "steps": [{"id": "s", "run": text}, {"run": "git checkout $A", "env": {"A": text}}]}
            head = {".github/workflows/w.yml": repr({"on": "pull_request_target", "jobs": {"a": job}})}
            start = time.process_time()
            compare(Snapshot("b", {}), Snapshot("h", head))
            self.assertLess(time.process_time() - start, 15, text[:20])

    def test_a_long_run_artifacts_request_stays_fast(self):
        # A run made of many ${{ }} that never reaches /artifacts: each one doubled the time.
        line = "curl https://api.github.com/actions/runs/" + "${{}}" * 40 + " -o list.json"
        job = {"runs-on": "ubuntu-latest", "env": {"RUN_ID": "${{ github.event.workflow_run.id }}"},
               "steps": [{"run": line}]}
        head = {".github/workflows/w.yml": repr({"on": {"workflow_run": {"workflows": ["Build"]}}, "jobs": {"a": job}})}
        start = time.process_time()
        compare(Snapshot("b", {}), Snapshot("h", head))
        self.assertLess(time.process_time() - start, 5)


class MergeBase(unittest.TestCase):
    def test_the_fork_point_of_two_branches(self):
        with tempfile.TemporaryDirectory() as temp:
            def git(*args):
                return subprocess.check_output(["git", "-C", temp, *args], text=True, stderr=subprocess.DEVNULL).strip()
            git("init", "-q", "-b", "main")
            git("config", "user.name", "Fixture")
            git("config", "user.email", "fixture@example.invalid")
            git("config", "commit.gpgsign", "false")
            git("commit", "-q", "--allow-empty", "-m", "fork point")
            fork = git("rev-parse", "HEAD")
            git("checkout", "-q", "-b", "feature")
            git("commit", "-q", "--allow-empty", "-m", "feature work")
            head = git("rev-parse", "HEAD")
            git("checkout", "-q", "main")
            git("commit", "-q", "--allow-empty", "-m", "base moved on")
            base = git("rev-parse", "HEAD")
            self.assertEqual(merge_base(temp, base, head), fork)
            self.assertIsNone(merge_base(temp, base, "0" * 40))


if __name__ == "__main__":
    unittest.main()
