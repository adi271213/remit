"""Regressions for audit findings that `remit scan` can currently miss."""
import contextlib
import io
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.cli import main

WF = ".github/workflows/ci.yml"


def write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


def scan(base, head, prepare=None):
    with tempfile.TemporaryDirectory() as temp:
        base_root, head_root = Path(temp, "base"), Path(temp, "head")
        write(base_root, {WF: base})
        write(head_root, {WF: head})
        if prepare:
            prepare(base_root, head_root)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(["scan", "--dirs", str(base_root), str(head_root)])
        return json.loads(output.getvalue())


def rules(report):
    return [finding["rule"] for finding in report["findings"]]


RELEASE_BASE = """name: Release
on: push
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - run: make dist
"""
RELEASE_HEAD = """name: Release
on: [push, pull_request_target]
permissions: {}
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: write
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - run: make dist
      - uses: someone/release-action@v1
        with:
          token: ${{ secrets.RELEASE_TOKEN }}
"""
EXPECTED_RELEASE_FINDINGS = ["WF003", "WF001", "WF001", "WF004", "WF009"]


class InputErrorsKeepKnownFindings(unittest.TestCase):
    def test_symlinked_workflow_does_not_wipe_findings_from_readable_workflows(self):
        def symlink(_base, head):
            os.symlink("release.yml", head / ".github/workflows/docs.yml")

        report = scan(RELEASE_BASE, RELEASE_HEAD, symlink)
        self.assertEqual(report["analysis"], "error", report)
        self.assertEqual(rules(report), EXPECTED_RELEASE_FINDINGS, report)

    def test_non_utf8_workflow_does_not_wipe_findings_from_readable_workflows(self):
        def non_utf8(_base, head):
            (head / ".github/workflows/docs.yml").write_bytes(b"\xff")

        report = scan(RELEASE_BASE, RELEASE_HEAD, non_utf8)
        self.assertEqual(report["analysis"], "error", report)
        self.assertEqual(rules(report), EXPECTED_RELEASE_FINDINGS, report)


PRIVILEGED = """on: pull_request_target
permissions: {contents: write}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: echo base
"""


class PullRequestContentBypasses(unittest.TestCase):
    def assert_wf010_or_incomplete(self, report):
        self.assertTrue("WF010" in rules(report) or report["analysis"] == "incomplete", report)

    def test_shell_local_variable_carrying_head_sha_is_detected(self):
        head = PRIVILEGED.replace(
            "      - run: echo base\n",
            """      - run: |
          REF="${{ github.event.pull_request.head.sha }}"
          git fetch origin "$REF"
          git checkout "$REF"
""",
        )
        self.assert_wf010_or_incomplete(scan(PRIVILEGED, head))

    def test_bracket_notation_for_head_sha_is_detected(self):
        head = PRIVILEGED.replace(
            "      - run: echo base\n",
            """      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event['pull_request']['head']['sha'] }}
""",
        )
        self.assert_wf010_or_incomplete(scan(PRIVILEGED, head))

    def test_workflow_run_pull_request_head_sha_is_detected(self):
        base = PRIVILEGED.replace(
            "on: pull_request_target",
            """on:
  workflow_run:
    workflows: [ci]
    types: [completed]""",
        )
        head = base.replace(
            "      - run: echo base\n",
            """      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.workflow_run.pull_requests[0].head.sha }}
""",
        )
        self.assert_wf010_or_incomplete(scan(base, head))

    def test_git_pull_of_head_ref_is_detected(self):
        head = PRIVILEGED.replace(
            "      - run: echo base\n",
            "      - run: git pull origin ${{ github.head_ref }}\n",
        )
        self.assert_wf010_or_incomplete(scan(PRIVILEGED, head))


class GateWeakening(unittest.TestCase):
    def test_replacing_labeled_gate_with_automatic_pull_request_events_is_reported(self):
        base = """on:
  pull_request_target:
    types: [labeled]
permissions: {contents: write}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - run: make test
"""
        head = base.replace("types: [labeled]", "types: [opened, synchronize]")
        report = scan(base, head)
        self.assertTrue(report["findings"], report)


PRIVILEGED_WITH_SECRET = """on: push
permissions: {}
jobs:
  publish:
    permissions: {contents: write}
    runs-on: ubuntu-latest
    env:
      TOKEN: ${{ secrets.RELEASE_TOKEN }}
    steps:
      - run: make dist
"""


class ThirdPartyContainers(unittest.TestCase):
    def assert_wf009(self, head):
        report = scan(PRIVILEGED_WITH_SECRET, head)
        self.assertIn("WF009", rules(report), report)

    def test_job_container_is_third_party_code(self):
        head = PRIVILEGED_WITH_SECRET.replace(
            "    runs-on: ubuntu-latest\n",
            "    runs-on: ubuntu-latest\n    container: ghcr.io/randomperson/builder:latest\n",
        )
        self.assert_wf009(head)

    def test_service_container_is_third_party_code(self):
        head = PRIVILEGED_WITH_SECRET.replace(
            "    runs-on: ubuntu-latest\n",
            """    runs-on: ubuntu-latest
    services:
      database:
        image: ghcr.io/randomperson/database:latest
""",
        )
        self.assert_wf009(head)

    def test_docker_action_is_third_party_code(self):
        head = PRIVILEGED_WITH_SECRET.replace(
            "      - run: make dist\n",
            "      - run: make dist\n      - uses: docker://ghcr.io/randomperson/tool:latest\n",
        )
        self.assert_wf009(head)


class RenamedJobs(unittest.TestCase):
    def test_renamed_job_losing_explicit_permissions_reports_wf002(self):
        base = """on: push
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
  deploy:
    permissions: {contents: read}
    runs-on: ubuntu-latest
    steps:
      - run: deploy
"""
        head = base.replace("  deploy:\n    permissions: {contents: read}\n", "  deploy-prod:\n")
        report = scan(base, head)
        self.assertIn("WF002", rules(report), report)


if __name__ == "__main__":
    unittest.main()
