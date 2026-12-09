"""Regressions from scanning a third round of pull_request_target migration pull requests.

Two findings misdescribed a migration that was done the recommended way: a workflow_run job
that only reads an artifact was told to run pull request code under pull_request, and a job
that forks could always start was said to have stopped keeping them out. Each fix has
neighbours that must still be reported, and the artifact advice is checked by following it.
"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.sarif import sarif
from remit.scan import compare
from remit.sources import Snapshot

WF = ".github/workflows/comment.yml"
ACTION = ".github/actions/fetch/action.yml"
JOB = ("on:\n  workflow_run:\n    workflows: [Build]\n    types: [completed]\npermissions: {}\njobs:\n"
       "  comment:\n    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n    steps:\n")
RUN_ID = "run-id: ${{ github.event.workflow_run.id }}\n"
TEMP = "${{ runner.temp }}/artifact"
DATA_ADVICE = "download it outside the workspace (for example `path: ${{ runner.temp }}/artifact`)"
APART = "The download lands apart from the job's code"
NOT_TO_DO = ("Make sure nothing runs or sources it, hands it to a program that might, or writes a value read from it "
             "to `$GITHUB_ENV`, `$GITHUB_PATH` or a step output that a later script expands with `${{ }}`.")
KEEP_OUT = "Keep it, and anything unpacked or copied from it, outside the workspace (for example under `$RUNNER_TEMP`)."
IN_WORKSPACE = "With no `path:`, the action puts the artifact in the workspace."
NOT_PLACED = "Remit could not tell that this download lands apart from the job's code."
OLD_ADVICE = "Run pull request code under the pull_request trigger instead."


def download(path=None, action="actions/download-artifact@v5"):
    return (f"      - uses: {action}\n        with:\n          name: report\n"
            + (f"          path: {path}\n" if path else "") + "          " + RUN_ID
            + "          github-token: ${{ github.token }}\n")


def saved_zip():
    """The steps of the widely copied hand-off: a script saves the artifact as pr.zip in the workspace."""
    return ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
            "            const artifacts = await github.rest.actions.listWorkflowRunArtifacts({\n"
            "              owner: context.repo.owner, repo: context.repo.repo,\n"
            "              run_id: ${{ github.event.workflow_run.id }},\n            });\n"
            "            const match = artifacts.data.artifacts.filter((a) => a.name == 'pr')[0];\n"
            "            const download = await github.rest.actions.downloadArtifact({\n"
            "              owner: context.repo.owner, repo: context.repo.repo,\n"
            "              artifact_id: match.id, archive_format: 'zip',\n            });\n"
            "            const fs = require('fs');\n"
            "            fs.writeFileSync('${{ github.workspace }}/pr.zip', Buffer.from(download.data));\n")


def comment_from(number_file):
    """A script step that reads the pull request number from a file, given as a JavaScript expression."""
    return ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
            "            const fs = require('fs');\n"
            f"            const issue_number = Number(fs.readFileSync({number_file}));\n"
            "            await github.rest.issues.createComment({ owner: context.repo.owner, repo: context.repo.repo,\n"
            "              issue_number, body: 'ok' });\n")


def wf010(steps, others=None):
    """The WF010 findings for a new workflow_run workflow whose job has these steps."""
    others = dict(others or {})

    def exists(path):
        return any(name == path or name.startswith(path.rstrip("/") + "/") for name in (WF, *others))
    head = Snapshot("head", {WF: JOB + steps}, read=others.get, present=exists)
    return [f for f in compare(Snapshot("base", {}), head)["findings"] if f["rule"] == "WF010"]


def only(steps, others=None):
    found = wf010(steps, others)
    assert len(found) == 1, found
    return found[0]


class ArtifactHandOffAdvice(unittest.TestCase):
    """WF010 for a downloaded artifact says how to keep it as data. The job is the privileged
    half of a split, so "run pull request code under pull_request" is not advice it can use."""

    def test_an_artifact_unpacked_in_the_workspace_is_told_where_to_put_it(self):
        found = only(download() + "      - run: head -n1 pr-number\n")
        message = found["message"]
        self.assertIn("A script (line 17) runs after it: if that step, or a tool it calls, runs or loads a file "
                      "from the artifact, pull request code runs with those permissions", message)
        self.assertIn("Actions cache", message)
        self.assertIn(DATA_ADVICE + " and read it from there as data.", message)
        self.assertTrue(message.endswith("Anything that has to run pull request files belongs under the "
                                         "pull_request trigger."))
        for old in (OLD_ADVICE, "which can execute pull request files", APART):
            self.assertNotIn(old, message)
        self.assertEqual(found["severity"], "high")

    def test_following_the_advice_is_quiet(self):
        # The fix the message names, applied: the same job, reading the artifact from $RUNNER_TEMP.
        self.assertEqual(wf010(download(TEMP) + '      - run: head -n1 "$RUNNER_TEMP/artifact/pr-number"\n'), [])
        comment = ("      - uses: thollander/actions-comment-pull-request@v3\n        with:\n"
                   f"          file-path: {TEMP}/comment.md\n")
        self.assertEqual(wf010(download(TEMP) + comment), [])

    def test_an_artifact_kept_apart_is_not_told_to_move_it(self):
        found = only(download(TEMP) + '      - run: bash "$RUNNER_TEMP/artifact/run.sh"\n')
        self.assertIn("A script (line 18) runs after it: if that step, or a tool it calls, runs or loads",
                      found["message"])
        self.assertIn(APART + ", so it stays data while everything after it only reads it", found["message"])
        for other in (DATA_ADVICE, OLD_ADVICE):
            self.assertNotIn(other, found["message"])
        self.assertEqual(found["severity"], "high")

    def test_an_archive_unpacked_in_the_workspace_is_told_where_to_unpack_it(self):
        # An archive has to be unpacked to be read, so the advice is where, not whether.
        found = only(saved_zip() + "      - run: unzip pr.zip\n" + comment_from("'./NR'"))
        self.assertIn("A script (line 26) runs after it", found["message"])
        self.assertIn(APART + ", so it stays data while everything after it only reads it. " + NOT_TO_DO + " "
                      + KEEP_OUT, found["message"])
        for other in ("extracts or copies out of it", DATA_ADVICE, OLD_ADVICE):
            self.assertNotIn(other, found["message"])
        self.assertEqual(found["severity"], "high")
        # The advice, followed: the same archive unpacked under $RUNNER_TEMP and read from there.
        unpack = '      - run: unzip pr.zip -d "$RUNNER_TEMP/pr"\n'
        self.assertEqual(wf010(saved_zip() + unpack + comment_from("`${process.env.RUNNER_TEMP}/pr/NR`")), [])
        self.assertEqual(wf010(saved_zip() + unpack + '      - run: cat "$RUNNER_TEMP/pr/NR"\n'), [])
        # What was unpacked is still the artifact: running it from there is reported.
        ran = only(saved_zip() + unpack + '      - run: bash "$RUNNER_TEMP/pr/run.sh"\n')
        self.assertIn(KEEP_OUT, ran["message"])

    def test_the_advice_for_an_artifact_kept_apart_names_what_is_reported(self):
        number = '      - id: nr\n        run: echo "number=$(cat "$RUNNER_TEMP/artifact/NR")" >> "$GITHUB_OUTPUT"\n'
        reported = {
            "running it": '      - run: bash "$RUNNER_TEMP/artifact/run.sh"\n',
            "sourcing it": '      - run: source "$RUNNER_TEMP/artifact/env.sh"\n',
            "handing it to a program": '      - run: npx some-tool "$RUNNER_TEMP/artifact/report.json"\n',
            "a value written to $GITHUB_ENV": '      - run: echo "NUMBER=$(cat "$RUNNER_TEMP/artifact/NR")" >> "$GITHUB_ENV"\n',
            "a value written to $GITHUB_PATH": '      - run: cat "$RUNNER_TEMP/artifact/bin" >> "$GITHUB_PATH"\n',
            "an output a later script expands": number
            + "      - run: gh pr comment ${{ steps.nr.outputs.number }} --body ok\n",
            "a copy into the workspace": '      - run: cp "$RUNNER_TEMP/artifact/report.md" .\n',
        }
        for case, steps in reported.items():
            with self.subTest(reported=case):
                message = only(download(TEMP) + steps)["message"]
                self.assertIn(NOT_TO_DO + " " + KEEP_OUT, message)
        quiet = {
            "an output given to an action": number + "      - uses: peter-evans/create-or-update-comment@v4\n"
            "        with:\n          issue-number: ${{ steps.nr.outputs.number }}\n          body: ok\n",
            "an output passed through env": number + '      - run: gh pr comment "$NUMBER" --body ok\n'
            "        env:\n          NUMBER: ${{ steps.nr.outputs.number }}\n",
            "a copy to another directory under $RUNNER_TEMP": '      - run: cp -r "$RUNNER_TEMP/artifact" "$RUNNER_TEMP/kept"\n'
            '      - run: cat "$RUNNER_TEMP/kept/NR"\n',
        }
        for case, steps in quiet.items():
            with self.subTest(quiet=case):
                self.assertEqual(wf010(download(TEMP) + steps), [])

    def test_a_download_in_a_new_workspace_directory_is_told_to_leave_the_workspace(self):
        # A new directory is apart from the job's code, but a tool run over the workspace finds it.
        found = only(download("pr-artifact") + "      - run: npm test\n")
        self.assertIn(APART, found["message"])
        self.assertIn(KEEP_OUT, found["message"])
        self.assertEqual(wf010(download(TEMP) + "      - run: npm test\n"), [])

    def test_without_a_later_script_it_still_names_the_fix(self):
        found = only(download() + "      - uses: owner/render@v1\n")
        self.assertIn("Remit saw no later script or local action that runs it", found["message"])
        self.assertTrue(found["message"].endswith(DATA_ADVICE + " and read it from there as data."))
        for claim in ("pull request code runs", "Actions cache"):
            self.assertNotIn(claim, found["message"])
        self.assertNotIn("runBy", found["after"])
        handed = only(download(TEMP) + "      - uses: owner/render@v1\n        with:\n"
                      f"          file: {TEMP}/report.md\n")
        self.assertIn(APART, handed["message"])
        self.assertNotIn(DATA_ADVICE, handed["message"])

    def test_the_example_fits_how_the_artifact_is_downloaded(self):
        other_action = only(download(action="dawidd6/action-download-artifact@v6") + "      - run: cat report.md\n")
        self.assertIn(DATA_ADVICE, other_action["message"])
        script = ('      - run: gh run download "${{ github.event.workflow_run.id }}" --name report\n'
                  "        env:\n          GH_TOKEN: ${{ github.token }}\n      - run: cat report.md\n")
        self.assertIn(NOT_PLACED + " If the job only reads the artifact, download it outside the workspace "
                      "(for example a directory under `$RUNNER_TEMP`)", only(script)["message"])
        self.assertNotIn("path:", only(script)["message"])

    def test_only_a_download_left_on_its_default_is_said_to_be_in_the_workspace(self):
        for action in ("actions/download-artifact@v5", "dawidd6/action-download-artifact@v6"):
            with self.subTest(action=action):
                message = only(download(action=action) + "      - run: head -n1 pr-number\n")["message"]
                self.assertIn(IN_WORKSPACE + " If the job only reads the artifact, " + DATA_ADVICE, message)
                self.assertNotIn(NOT_PLACED, message)

    def test_a_path_that_cannot_be_read_is_not_said_to_be_in_the_workspace(self):
        # Each of these may already be outside the workspace: the finding says what Remit knows.
        made = "      - id: tmp\n        run: echo \"dir=$(mktemp -d)\" >> \"$GITHUB_OUTPUT\"\n"
        read = "      - run: head -n1 \"$DIR/pr-number\"\n        env:\n          DIR: ${{ steps.tmp.outputs.dir }}\n"
        cases = {
            "an earlier step's output": made + download("${{ steps.tmp.outputs.dir }}") + read,
            "a path an expression builds": download("${{ format('{0}/artifact', runner.temp) }}")
            + '      - run: head -n1 "$RUNNER_TEMP/artifact/pr-number"\n',
            "a directory tools read on their own": download(".github/data") + "      - run: head -n1 .github/data/pr-number\n",
        }
        for case, steps in cases.items():
            with self.subTest(case=case):
                message = only(steps)["message"]
                self.assertIn(NOT_PLACED + " If the job only reads the artifact, " + DATA_ADVICE, message)
                self.assertNotIn(IN_WORKSPACE, message)
        # The path from the example is one it can read.
        self.assertEqual(wf010(download(TEMP) + '      - run: head -n1 "$RUNNER_TEMP/artifact/pr-number"\n'), [])

    def test_a_download_inside_a_composite_action_is_judged_with_the_job_around_it(self):
        action = ("name: Fetch\nruns:\n  using: composite\n  steps:\n    - uses: actions/download-artifact@v5\n"
                  "      with:\n        name: report\nPATH        " + RUN_ID)
        call = "      - uses: ./.github/actions/fetch\n"
        in_workspace = only(call + "      - run: cat report.md\n", {ACTION: action.replace("PATH", "")})
        self.assertIn(IN_WORKSPACE + " If the job only reads the artifact, " + DATA_ADVICE, in_workspace["message"])
        apart = action.replace("PATH", f"        path: {TEMP}\n")
        run = only(call + '      - run: bash "$RUNNER_TEMP/artifact/run.sh"\n', {ACTION: apart})
        self.assertIn(APART, run["message"])
        self.assertNotIn(DATA_ADVICE, run["message"])
        self.assertEqual(wf010(call + '      - run: cat "$RUNNER_TEMP/artifact/report.md"\n', {ACTION: apart}), [])

    def test_a_checkout_keeps_its_wording(self):
        checkout = ("      - uses: actions/checkout@v4\n        with:\n"
                    "          ref: ${{ github.event.workflow_run.head_sha }}\n      - run: make\n")
        message = only(checkout)["message"]
        self.assertIn("A script (line 15) runs after it, which can execute pull request files", message)
        self.assertTrue(message.endswith(OLD_ADVICE))
        self.assertNotIn("artifact", message)

    def test_the_finding_is_the_same_finding(self):
        # Only the message changed: the recorded evidence, and so the code scanning alert, did not.
        found = only(download() + "      - run: head -n1 pr-number\n")
        self.assertEqual(found["after"], {"kind": "artifact", "ref": "actions/download-artifact",
                                          "triggers": ["workflow_run"], "privileges": ["pull-requests: write"],
                                          "runBy": "a script (line 17)"})
        moved = only("      - run: echo start\n" + download() + "      - run: head -n1 pr-number\n")

        def fingerprint(finding):
            report = {"findings": [finding], "diagnostics": [], "analysis": "complete", "base": None, "head": None}
            return sarif(report)["runs"][0]["results"][0]["partialFingerprints"]
        self.assertEqual(fingerprint(found), fingerprint(moved))


INTAKE = ".github/workflows/intake.yml"
TARGET = "  pull_request_target:\n    types: [opened]\n"
RUN = "  workflow_run:\n    workflows: [PR event]\n    types: [completed]\n"
PUSH = "  push:\n    branches: [main]\n"
SAME_REPO = "github.event.pull_request.head.repo.full_name == github.repository"
ON_TARGET = "github.event_name == 'pull_request_target'"
STEPS = ("    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n    steps:\n"
         "      - run: gh pr edit \"$N\" --add-label triage\n        env:\n          N: ${{ github.event.number }}\n"
         "          GH_TOKEN: ${{ github.token }}\n")


LABEL = "contains(github.event.pull_request.labels.*.name, 'ok')"
COMMENT = "  issue_comment:\n    types: [created]\n"
MEMBER = ("github.event_name == 'issue_comment' && "
          "contains(fromJSON('[\"OWNER\", \"MEMBER\"]'), github.event.comment.author_association)")
ENVIRONMENT = "    environment: review\n"
# A needed job whose output looks like a permission check: named in findings, never trusted.
CHECK = "needs.permission-gate.outputs.allowed == 'true'"
CHECKED = "    needs: permission-gate\n"
GATE_JOB = ("  permission-gate:\n    runs-on: ubuntu-latest\n    outputs:\n"
            "      allowed: ${{ steps.check.outputs.allowed }}\n    steps:\n"
            "      - id: check\n        run: echo \"allowed=true\" >> \"$GITHUB_OUTPUT\"\n")


def intake(triggers, condition="", keys="", jobs=""):
    return ("on:\n" + triggers + "permissions: {}\njobs:\n" + jobs + "  intake:\n"
            + (f"    if: {condition}\n" if condition else "") + keys + STEPS)


def lost_fork_check(before, after):
    """The job-level WF003 messages for a change to the intake workflow."""
    report = compare(Snapshot("base", {INTAKE: before}), Snapshot("head", {INTAKE: after}))
    return [f["message"] for f in report["findings"] if f["rule"] == "WF003" and f["job"]]


class JobsThatForksCouldAlreadyStart(unittest.TestCase):
    """A condition that only picked one of the workflow's triggers kept no forks out when the
    trigger it picked ran the job for every fork. Moving that job to workflow_run opens nothing,
    unless the job waited for a person there and no longer does."""

    def test_a_job_moved_off_pull_request_target_is_quiet(self):
        # A label the job must not have lets every other pull request through: it is no gate.
        label = "!contains(github.event.pull_request.labels.*.name, 'triage')"
        for before, after in ((f"{ON_TARGET} && {label}", "needs.find.outputs.numbers != '[]'"),
                              (f"{ON_TARGET} && {label}", "github.event.workflow_run.conclusion == 'success'"),
                              (ON_TARGET, "")):
            with self.subTest(before=before, after=after):
                self.assertEqual(lost_fork_check(intake(TARGET + RUN, before), intake(RUN, after)), [])
        # The same for a job any commenter could start.
        self.assertEqual(lost_fork_check(intake(COMMENT + RUN, "github.event_name == 'issue_comment'"),
                                         intake(RUN)), [])

    def test_a_job_that_still_waits_for_a_person_is_quiet(self):
        cases = {
            "the same environment": (intake(TARGET + RUN, ON_TARGET, ENVIRONMENT), intake(RUN, "", ENVIRONMENT)),
            "an environment in place of the label": (intake(TARGET + RUN, f"{ON_TARGET} && {LABEL}"),
                                                     intake(RUN, "", ENVIRONMENT)),
            "the same check in a needed job": (intake(TARGET + RUN, f"{ON_TARGET} && {CHECK}", CHECKED, GATE_JOB),
                                               intake(RUN, CHECK, CHECKED, GATE_JOB)),
        }
        for case, (before, after) in cases.items():
            with self.subTest(case=case):
                self.assertEqual(lost_fork_check(before, after), [])

    def test_a_job_that_waited_for_a_person_is_still_reported(self):
        # Forks could start it, but only once someone let them. After the move anyone can, and
        # the finding says what was lost: forks as such were never kept out.
        labeled = "  pull_request_target:\n    types: [labeled]\n"
        cases = {
            "a label": (intake(TARGET + RUN, f"{ON_TARGET} && {LABEL}"), intake(RUN)),
            "a label, with another condition after": (
                intake(TARGET + RUN, f"{ON_TARGET} && {LABEL}"),
                intake(RUN, "github.event.workflow_run.conclusion == 'success'")),
            "a label event": (intake(labeled + RUN, ON_TARGET), intake(RUN)),
            "environment approval": (intake(TARGET + RUN, ON_TARGET, ENVIRONMENT), intake(RUN)),
            "a comment command": (intake(COMMENT + RUN, MEMBER), intake(RUN)),
            "job permission-gate's allowed output (a check Remit can't verify)": (
                intake(TARGET + RUN, f"{ON_TARGET} && {CHECK}", CHECKED, GATE_JOB),
                intake(RUN, "", CHECKED, GATE_JOB)),
        }
        for case, (before, after) in cases.items():
            with self.subTest(case=case):
                found = lost_fork_check(before, after)
                self.assertEqual(len(found), 1)
                gate = "a label" if case.startswith("a label") else case
                self.assertIn(f"Job intake runs on workflow_run and no longer waits for {gate}: its condition", found[0])
                self.assertIn("Anyone who can open a pull request can now start it", found[0])
                self.assertNotIn("keeps out pull requests from forks", found[0])

    def test_a_lost_gate_keeps_the_evidence_it_had(self):
        # Only the sentence changed: the recorded condition, and so the alert's fingerprint, did not.
        before = intake(TARGET + RUN, f"{ON_TARGET} && {LABEL}")
        report = compare(Snapshot("base", {INTAKE: before}), Snapshot("head", {INTAKE: intake(RUN)}))
        found = [f for f in report["findings"] if f["rule"] == "WF003" and f["job"]]
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["before"], {"if": f"{ON_TARGET} && {LABEL}"})
        self.assertEqual(found[0]["after"], {"trigger": ["workflow_run"], "if": None})

    def test_a_fork_check_beside_a_label_is_reported_as_a_fork_check(self):
        found = lost_fork_check(intake(TARGET + RUN, f"{ON_TARGET} && {SAME_REPO} && {LABEL}"), intake(RUN))
        self.assertEqual(len(found), 1)
        self.assertIn("no longer keeps out pull requests from forks", found[0])

    def test_the_trigger_can_be_picked_by_a_needed_job(self):
        def workflow(triggers, condition):
            return ("on:\n" + triggers + "permissions: {}\njobs:\n  pick:\n" + condition
                    + "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n  intake:\n    needs: pick\n" + STEPS)
        self.assertEqual(lost_fork_check(workflow(TARGET + RUN, f"    if: {ON_TARGET}\n"), workflow(RUN, "")), [])

    def test_a_job_that_kept_forks_out_of_its_own_trigger_is_still_reported(self):
        # pull_request_target ran it for this repository's pull requests only; workflow_run runs it for all.
        found = lost_fork_check(intake(TARGET + RUN, f"{ON_TARGET} && {SAME_REPO}"), intake(RUN))
        self.assertEqual(len(found), 1)
        self.assertIn("no longer keeps out pull requests from forks", found[0])
        self.assertIn("Anyone who can open a pull request can now start it", found[0])

    def test_a_job_no_pull_request_could_start_is_still_reported(self):
        # Beside a push trigger the same kind of condition did keep every pull request out.
        found = lost_fork_check(intake(PUSH + RUN, "github.event_name == 'push'"), intake(PUSH + RUN))
        self.assertEqual(len(found), 1)
        self.assertIn("no longer keeps out pull requests from forks: its condition `github.event_name == 'push'` "
                      "was removed", found[0])

    def test_a_fork_check_removed_in_place_is_still_reported(self):
        for triggers in ("  pull_request:\n    types: [opened]\n", TARGET):
            with self.subTest(triggers=triggers):
                found = lost_fork_check(intake(triggers, SAME_REPO), intake(TARGET))
                self.assertEqual(len(found), 1)
                self.assertIn("no longer keeps out pull requests from forks", found[0])

    def test_a_fork_check_beside_an_open_trigger_is_still_reported(self):
        # Comments from anyone always started it; the fork check was on its pull_request_target runs.
        both = "  issue_comment:\n" + TARGET
        found = lost_fork_check(intake(both, f"github.event_name == 'issue_comment' || {SAME_REPO}"), intake(TARGET))
        self.assertEqual(len(found), 1)
        self.assertIn("runs on pull_request_target and no longer keeps out pull requests from forks", found[0])


if __name__ == "__main__":
    unittest.main()
