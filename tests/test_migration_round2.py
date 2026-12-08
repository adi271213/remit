"""Regressions from scanning a second round of pull_request_target migration pull requests.

Each fix has a neighbour that must still be reported, so a fix cannot pass by going quiet.
"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.conditions import Symbol, blocking_outputs, possible_values
from remit.report import markdown, severity_label
from remit.scan import compare
from remit.sources import Snapshot

WF = ".github/workflows/ci.yml"
SHA = "0123456789abcdef0123456789abcdef01234567"


def scan(base, head):
    base = base if isinstance(base, dict) else {WF: base}
    head = head if isinstance(head, dict) else {WF: head}
    return compare(Snapshot("base", base), Snapshot("head", head))


def rules(report):
    return [f["rule"] for f in report["findings"]]


def only(report, rule):
    found = [f for f in report["findings"] if f["rule"] == rule]
    assert len(found) == 1, report["findings"]
    return found[0]


class RepositoryProjectsScope(unittest.TestCase):
    def test_repository_projects_is_a_known_scope(self):
        base = "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n"
        head = base.replace("permissions: {}", "permissions: {repository-projects: write}")
        report = scan(base, head)
        self.assertEqual(report["analysis"], "complete", report["diagnostics"])
        self.assertEqual(rules(report), ["WF001"])


class PinnedThirdPartyAction(unittest.TestCase):
    BASE = ("on: push\npermissions: {contents: write}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - run: make\n")

    def message(self, ref):
        return only(scan(self.BASE, self.BASE + f"      - uses: someone/tool@{ref}\n"), "WF009")["message"]

    def test_a_sha_pinned_action_is_not_told_to_pin(self):
        message = self.message(SHA)
        self.assertTrue(message.endswith("Review the action."), message)
        self.assertNotIn("pin it", message)

    def test_a_tag_is_still_told_to_pin(self):
        self.assertIn("pin it to a full commit SHA", self.message("v1"))


class UnsafeCheckoutOfAnOutput(unittest.TestCase):
    """A checkout whose ref is another job's output, with allow-unsafe-pr-checkout set."""

    def workflow(self, ref, unsafe=True):
        option = "          allow-unsafe-pr-checkout: true\n" if unsafe else ""
        return ("on: pull_request_target\npermissions: {}\njobs:\n"
                "  pre:\n    runs-on: ubuntu-latest\n    outputs:\n      sha: ${{ steps.s.outputs.sha }}\n"
                "    steps:\n      - id: s\n        run: echo sha=x >> $GITHUB_OUTPUT\n"
                "  build:\n    needs: pre\n    runs-on: ubuntu-latest\n    permissions: {contents: read}\n"
                "    steps:\n      - uses: actions/checkout@v4\n        with:\n"
                f"          ref: {ref}\n{option}      - run: make\n")

    BASE = "on: pull_request_target\npermissions: {}\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n"

    def test_an_output_ref_with_the_opt_out_is_pull_request_content(self):
        report = scan(self.BASE, self.workflow("${{ needs.pre.outputs.sha }}"))
        finding = only(report, "WF010")
        self.assertEqual((finding["job"], finding["severity"]), ("build", "high"))
        self.assertEqual(finding["after"]["allowUnsafePrCheckout"], "true")

    def test_without_the_opt_out_an_output_ref_stays_unknown(self):
        self.assertNotIn("WF010", rules(scan(self.BASE, self.workflow("${{ needs.pre.outputs.sha }}", False))))

    def test_the_base_commit_with_the_opt_out_is_not_pull_request_content(self):
        self.assertNotIn("WF010", rules(scan(self.BASE, self.workflow("${{ github.sha }}"))))

    def test_an_env_variable_follows_what_it_holds(self):
        def with_env(value):
            return self.workflow("${{ env.REF }}").replace(
                "    permissions: {contents: read}\n", f"    permissions: {{contents: read}}\n    env:\n      REF: {value}\n")
        self.assertNotIn("WF010", rules(scan(self.BASE, with_env("${{ github.sha }}"))))
        self.assertIn("WF010", rules(scan(self.BASE, with_env("${{ needs.pre.outputs.sha }}"))))


class GateFromANeededJob(unittest.TestCase):
    """A job that waits for another job's output, which a reusable workflow or script computes."""

    BASE = ("on: pull_request_target\npermissions: {}\njobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - run: echo\n")

    def workflow(self, needed, condition):
        return ("on: pull_request_target\npermissions: {}\njobs:\n" + needed
                + f"  test:\n    needs: {needed.split(':')[0].strip()}\n    if: {condition}\n"
                  "    runs-on: ubuntu-latest\n    permissions: {contents: read}\n    steps:\n"
                  "      - uses: actions/checkout@v4\n        with:\n"
                  "          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make test\n")

    REUSABLE = "  pr-gate:\n    uses: ./.github/workflows/check-approval.yml\n"
    SCRIPTED = ("  preflight:\n    runs-on: ubuntu-latest\n    outputs:\n      ok: ${{ steps.check.outputs.ok }}\n"
                "    steps:\n      - id: check\n        name: Check the author is a maintainer\n"
                "        run: echo ok=true >> $GITHUB_OUTPUT\n")
    PATHS = ("  changes:\n    runs-on: ubuntu-latest\n    outputs:\n      docs: ${{ steps.f.outputs.docs }}\n"
             "    steps:\n      - id: f\n        uses: dorny/paths-filter@v3\n")

    def test_a_reusable_approval_workflow_output_is_a_gate_not_verified(self):
        report = scan(self.BASE, self.workflow(self.REUSABLE, "needs.pr-gate.outputs.opted-in != 'false'"))
        finding = only(report, "WF010")
        self.assertEqual(finding["severity"], "medium")
        self.assertEqual(finding["after"]["unverifiedGate"], "job pr-gate's opted-in output (a check Remit can't verify)")
        self.assertIn("Confirm that check passes only once a maintainer has approved this exact commit",
                      finding["message"])
        self.assertEqual(severity_label(finding), "Medium, gate not verified")
        self.assertIn("Medium, gate not verified: Job test", markdown(report))

    def test_a_scripted_check_named_for_maintainers_is_a_gate_not_verified(self):
        finding = only(scan(self.BASE, self.workflow(self.SCRIPTED, "needs.preflight.outputs.ok == 'true'")), "WF010")
        self.assertEqual(finding["severity"], "medium")

    def test_a_paths_filter_is_not_a_gate(self):
        finding = only(scan(self.BASE, self.workflow(self.PATHS, "needs.changes.outputs.docs == 'true'")), "WF010")
        self.assertEqual(finding["severity"], "high")
        self.assertNotIn("unverifiedGate", finding["after"])

    def test_words_inside_other_words_are_not_gates(self):
        preview = ("  preview:\n    runs-on: ubuntu-latest\n    outputs:\n      url: ${{ steps.p.outputs.url }}\n"
                   "    steps:\n      - id: p\n        name: Aggregate the preview\n        run: echo url=x >> $GITHUB_OUTPUT\n")
        finding = only(scan(self.BASE, self.workflow(preview, "needs.preview.outputs.url != ''")), "WF010")
        self.assertEqual(finding["severity"], "high")

    def test_a_camel_case_permission_lookup_is_a_gate(self):
        check = ("  who:\n    runs-on: ubuntu-latest\n    outputs:\n      ok: ${{ steps.c.outputs.ok }}\n"
                 "    steps:\n      - id: c\n        uses: actions/github-script@v7\n        with:\n"
                 "          script: core.setOutput('ok', await getCollaboratorPermissionLevel())\n")
        finding = only(scan(self.BASE, self.workflow(check, "needs.who.outputs.ok == 'true'")), "WF010")
        self.assertEqual(finding["severity"], "medium")

    def test_an_output_that_cannot_stop_the_job_is_not_a_gate(self):
        condition = "always() || needs.pr-gate.outputs.opted-in == 'true'"
        self.assertEqual(only(scan(self.BASE, self.workflow(self.REUSABLE, condition)), "WF010")["severity"], "high")

    def test_a_mutable_ref_behind_the_check_is_told_to_pin(self):
        workflow = self.workflow(self.REUSABLE, "needs.pr-gate.outputs.opted-in == 'true'").replace(
            "github.event.pull_request.head.sha", "github.event.pull_request.head.ref")
        finding = only(scan(self.BASE, workflow), "WF010")
        self.assertEqual(finding["severity"], "medium")
        self.assertIn("The reference can move after the check.", finding["message"])

    def test_removing_the_check_is_reported_as_a_lost_gate(self):
        gated = self.workflow(self.REUSABLE, "needs.pr-gate.outputs.opted-in == 'true'")
        ungated = gated.replace("    if: needs.pr-gate.outputs.opted-in == 'true'\n", "")
        finding = only(scan(gated, ungated), "WF010")
        self.assertEqual(finding["severity"], "high")
        self.assertIn("no longer waits for job pr-gate's opted-in output", finding["message"])

    def test_blocking_outputs(self):
        triggers = {"pull_request_target"}
        self.assertEqual(blocking_outputs("needs.a.outputs.ok == 'true' && needs.b.outputs.x != ''", triggers),
                         [("a", "ok"), ("b", "x")])
        self.assertEqual(blocking_outputs("success() || needs.a.outputs.ok == 'true'", triggers), [])
        self.assertEqual(blocking_outputs("needs.a.outputs.ok == 'true'", set()), [])


class DownloadedArtifactNeighbours(unittest.TestCase):
    """workflow_run jobs that download a pull request's artifact, then run other things."""

    def workflow(self, path, *runs):
        steps = "".join("      - run: |\n" + "".join(f"          {line}\n" for line in run.splitlines())
                        for run in runs)
        return ("on:\n  workflow_run:\n    workflows: [build]\n    types: [completed]\npermissions: {}\njobs:\n"
                "  publish:\n    runs-on: ubuntu-latest\n    permissions: {pull-requests: write}\n    steps:\n"
                "      - uses: actions/download-artifact@v4\n        with:\n          name: pr\n"
                f"          path: {path}\n          run-id: ${{{{ github.event.workflow_run.id }}}}\n"
                "          github-token: ${{ github.token }}\n" + steps)

    BASE = ("on:\n  workflow_run:\n    workflows: [build]\n    types: [completed]\npermissions: {}\njobs:\n"
            "  publish:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo\n")

    def wf010(self, path, *runs):
        return "WF010" in rules(scan(self.BASE, self.workflow(path, *runs)))

    def test_a_global_install_by_name_does_not_run_the_artifact(self):
        self.assertFalse(self.wf010("artifact", 'version="$(python3 tools/cli_version.py)"\n'
                                    'npm install --global --ignore-scripts "some-cli@${version}"',
                                    "cat artifact/report.txt"))
        self.assertFalse(self.wf010("artifact", "npm install --global some-cli@2.1.0\ncat artifact/report.txt"))
        self.assertFalse(self.wf010("artifact", "pip install ruff==0.6.1\ncargo install cargo-deny --locked"))

    def test_installs_that_read_the_workspace_still_count(self):
        self.assertTrue(self.wf010("artifact", "npm install"))
        self.assertTrue(self.wf010("artifact", "npm install --global ./artifact"))
        self.assertTrue(self.wf010("artifact", "pip install -r artifact/requirements.txt"))
        self.assertTrue(self.wf010("artifact", "npm install --global some-cli@file:./artifact"))

    def test_an_install_named_by_the_artifact_still_counts(self):
        self.assertTrue(self.wf010("artifact", 'npm install --global "$(cat artifact/name)"'))
        self.assertTrue(self.wf010("artifact", 'version="$(cat artifact/version)"\n'
                                   'npm install --global "some-cli@${version}"'))

    def test_a_sibling_under_runner_temp_is_not_the_artifact(self):
        self.assertFalse(self.wf010("${{ runner.temp }}/pr-event",
                                    'python3 -m venv "$RUNNER_TEMP/tool-venv"\n'
                                    '"$RUNNER_TEMP/tool-venv/bin/pip" install tool==1.0',
                                    'jq . "$RUNNER_TEMP/pr-event/event.json"'))

    def test_the_artifact_under_runner_temp_still_counts(self):
        self.assertTrue(self.wf010("${{ runner.temp }}/pr-event", 'bash "$RUNNER_TEMP/pr-event/run.sh"'))
        self.assertTrue(self.wf010("${{ runner.temp }}/pr-event",
                                   'python3 -m venv "$RUNNER_TEMP/pr-event/venv"'))
        self.assertTrue(self.wf010("${{ runner.temp }}/pr-event",
                                   'cd "$RUNNER_TEMP"\npython3 -c "import os; os.environ[\'RUNNER_TEMP\']"'))


class RunnerExpressions(unittest.TestCase):
    FORKS_OUT = ("startsWith(github.event_name, 'pull_request') && "
                 "github.event.pull_request.head.repo.full_name != github.repository && 'ubuntu-24.04' || ")

    def workflow(self, runs_on, on="pull_request_target", jobs=("a",)):
        return f"on: {on}\npermissions: {{}}\njobs:\n" + "".join(
            f"  {name}:\n    runs-on: {runs_on}\n    steps:\n      - run: make\n" for name in jobs)

    def selector(self, middle=""):
        return ("${{ github.repository_owner != 'acme' && 'ubuntu-24.04' || " + middle
                + "github.run_attempt == 1 && 'acme-jit' || 'acme-large' }}")

    def test_keeping_forks_on_hosted_runners_is_not_a_runner_change(self):
        jobs = ("a", "b", "c")
        report = scan(self.workflow(self.selector(), jobs=jobs), self.workflow(self.selector(self.FORKS_OUT), jobs=jobs))
        self.assertEqual((report["analysis"], rules(report)), ("complete", []), report["diagnostics"])

    def test_a_new_label_is_reported(self):
        head = self.selector().replace("'acme-large'", "'acme-gpu'")
        finding = only(scan(self.workflow(self.selector()), self.workflow(head)), "WF005")
        self.assertIn("can now pick acme-gpu", finding["message"])
        self.assertEqual(finding["after"]["labels"], ["acme-gpu", "acme-jit", "ubuntu-24.04"])

    def test_forks_newly_reaching_a_custom_runner_are_reported(self):
        base = "${{ github.event.pull_request.head.repo.full_name == github.repository && 'acme-jit' || 'ubuntu-latest' }}"
        head = "${{ github.event_name == 'pull_request' && 'acme-jit' || 'ubuntu-latest' }}"
        finding = only(scan(self.workflow(base, "pull_request"), self.workflow(head, "pull_request")), "WF005")
        self.assertIn("A fork's pull request can now run this job on acme-jit", finding["message"])
        self.assertEqual((finding["before"]["forks"], finding["after"]["forks"]), (["ubuntu-latest"], ["acme-jit"]))

    def test_a_variable_runner_is_named_and_incomplete(self):
        report = scan(self.workflow("ubuntu-latest"), self.workflow("${{ vars.RUNNER || 'ubuntu-latest' }}"))
        self.assertEqual(report["analysis"], "incomplete")
        self.assertIn("can now pick ${{ vars.runner }}", only(report, "WF005")["message"])

    def test_an_unchanged_variable_is_compared_as_the_same_value(self):
        base = "${{ github.repository_owner == 'acme' && vars.RUNNER || 'ubuntu-latest' }}"
        head = "${{ github.repository_owner == 'acme' && github.event_name != 'pull_request_target' && vars.RUNNER || 'ubuntu-latest' }}"
        report = scan(self.workflow(base), self.workflow(head))
        self.assertEqual((report["analysis"], rules(report)), ("complete", []), report["diagnostics"])

    def test_possible_values(self):
        self.assertEqual(possible_values("${{ x == 1 && 'a' || 'b' }}"), {"a", "b"})
        self.assertEqual(possible_values("${{ vars.r || 'b' }}"), {Symbol("vars.r"), "b"})
        self.assertIsNone(possible_values("${{ format('{0}', inputs.r) }}"))


class RepeatedRunnerChanges(unittest.TestCase):
    def test_one_runner_change_in_many_jobs_is_one_finding(self):
        def workflow(runs_on):
            return "on: push\npermissions: {}\njobs:\n" + "".join(
                f"  {name}:\n    runs-on: {runs_on}\n    steps:\n      - run: make\n" for name in ("a", "b", "c"))
        finding = only(scan(workflow("ubuntu-latest"), workflow("[self-hosted, linux]")), "WF005")
        self.assertEqual([entry["job"] for entry in finding["jobs"]], ["a", "b", "c"])
        self.assertTrue(finding["message"].startswith("Jobs a, b and c: Runner selection changed"), finding["message"])

    def test_different_changes_stay_apart(self):
        base = "on: push\npermissions: {}\njobs:\n" + "".join(
            f"  {name}:\n    runs-on: ubuntu-latest\n    steps:\n      - run: make\n" for name in ("a", "b"))
        head = base.replace("runs-on: ubuntu-latest", "runs-on: self-hosted", 1)
        head = head.replace("  b:\n    runs-on: ubuntu-latest", "  b:\n    runs-on: gpu")
        self.assertEqual(rules(scan(base, head)), ["WF005", "WF005"])


if __name__ == "__main__":
    unittest.main()
