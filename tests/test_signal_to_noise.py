"""Signal and noise in WF010/WF011: severity tiers, one finding per job, SHA labels given to
reporters, and actions/checkout's allow-unsafe-pr-checkout opt-out.

Each change separates or explains findings; none of them removes one that an untrusted pull
request author can reach.
"""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.cli import main
from remit.report import markdown
from remit.sarif import _fingerprint, sarif
from remit.scan import audit
from remit.sources import Snapshot

WF = ".github/workflows/target.yml"
HEAD_SHA = "${{ github.event.pull_request.head.sha }}"


def report(text):
    return audit(Snapshot("test", {WF: text}))


def scan(base, head):
    with tempfile.TemporaryDirectory() as temp:
        for side, text in (("base", base), ("head", head)):
            path = Path(temp, side, WF)
            path.parent.mkdir(parents=True)
            path.write_text(text)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(["scan", "--dirs", str(Path(temp, "base")), str(Path(temp, "head"))])
        return json.loads(output.getvalue())


def target(steps, *, job_extra="", on="pull_request_target", name="build"):
    return (f"on: {on}\npermissions: {{contents: write}}\njobs:\n  {name}:\n{job_extra}"
            f"    runs-on: ubuntu-latest\n    steps:\n{steps}")


def checkout(ref=HEAD_SHA, extra=""):
    return f"      - uses: actions/checkout@v4\n        with:\n          ref: {ref}\n{extra}"


RUN = "      - run: npm ci && npm test\n"
LABEL = "    if: contains(github.event.pull_request.labels.*.name, 'safe to test')\n"
ENVIRONMENT = "    environment: external\n"
WORKFLOW_RUN = "on:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\n"


class SeverityTiers(unittest.TestCase):
    """Item 1: gated + immutable is low hardening; ungated is high and comes first."""

    def test_ungated_pull_request_checkout_is_high(self):
        found = report(target(checkout() + RUN))["findings"]
        self.assertEqual([("WF010", "high")], [(f["rule"], f["severity"]) for f in found])
        self.assertNotIn("gate", found[0]["after"])

    def test_label_or_environment_gate_with_immutable_sha_is_low(self):
        for extra in (LABEL, ENVIRONMENT):
            with self.subTest(gate=extra.strip()):
                found = report(target(checkout() + RUN, job_extra=extra))["findings"]
                self.assertEqual([("WF010", "low")], [(f["rule"], f["severity"]) for f in found])
                self.assertTrue(found[0]["message"].startswith("Gated: job build"), found[0]["message"])
                self.assertIn(found[0]["after"]["gate"], ("a label", "environment approval"))

    def test_comment_gate_with_checked_commenter_is_low(self):
        text = ("on: issue_comment\npermissions: {contents: write}\njobs:\n  build:\n"
                "    if: github.event.comment.author_association == 'MEMBER'\n"
                "    runs-on: ubuntu-latest\n    steps:\n"
                + checkout("refs/pull/${{ github.event.issue.number }}/merge") + RUN)
        # refs/pull/N/merge is mutable: a gated mutable ref is WF011, never low.
        self.assertEqual([("WF011", "medium")], [(f["rule"], f["severity"]) for f in report(text)["findings"]])

    def test_comment_text_check_is_not_a_gate(self):
        text = ("on: issue_comment\npermissions: {contents: write}\njobs:\n  build:\n"
                "    if: contains(github.event.comment.body, '/ok-to-test')\n"
                "    runs-on: ubuntu-latest\n    steps:\n" + checkout() + RUN)
        self.assertEqual(["high"], [f["severity"] for f in report(text)["findings"]])

    def test_negated_label_check_is_not_a_gate(self):
        extra = "    if: \"!contains(github.event.pull_request.labels.*.name, 'unsafe')\"\n"
        self.assertEqual(["high"], [f["severity"] for f in report(target(checkout() + RUN, job_extra=extra))["findings"]])

    def test_gated_mutable_ref_stays_wf011(self):
        found = report(target(checkout("${{ github.event.pull_request.head.ref }}") + RUN, job_extra=LABEL))
        self.assertEqual([("WF011", "medium")], [(f["rule"], f["severity"]) for f in found["findings"]])

    def test_removed_gate_is_high_on_a_diff(self):
        base = target(checkout() + RUN, job_extra=LABEL)
        found = [f for f in scan(base, target(checkout() + RUN))["findings"] if f["rule"] == "WF010"]
        self.assertEqual(["high"], [f["severity"] for f in found])
        self.assertEqual("a label", found[0]["after"]["gateRemoved"])

    def test_audit_lists_high_before_low_and_sarif_levels_follow(self):
        text = ("on: pull_request_target\npermissions: {contents: write}\njobs:\n"
                "  approved:\n" + ENVIRONMENT + "    runs-on: x\n    steps:\n" + checkout() + RUN
                + "  open:\n    runs-on: x\n    steps:\n" + checkout() + RUN)
        result = report(text)
        self.assertEqual([("open", "high"), ("approved", "low")],
                         [(f["job"], f["severity"]) for f in result["findings"]])
        levels = [(r["properties"]["job"], r["level"], r["properties"]["severity"]) for r in sarif(result)["runs"][0]["results"]]
        self.assertEqual([("open", "error", "high"), ("approved", "note", "low")], levels)
        text_report = markdown(result)
        self.assertIn("Severity: 1 high, ungated, 1 low, gated hardening", text_report)
        self.assertLess(text_report.index("| High, ungated: Job open"),
                        text_report.index("| Low, gated hardening: Gated: job approved"))

    def test_other_rules_have_no_severity_and_stay_warnings(self):
        base = target("      - run: echo hi\n", on="push")
        head = base.replace("echo hi", "echo ${{ secrets.TOKEN }}")
        result = scan(base, head)
        self.assertTrue(result["findings"])
        self.assertTrue(all("severity" not in f for f in result["findings"]))
        self.assertTrue(all(r["level"] == "warning" for r in sarif(result)["runs"][0]["results"]))

    def test_gate_does_not_change_the_wf010_fingerprint(self):
        found = report(target(checkout() + RUN, job_extra=ENVIRONMENT))["findings"][0]
        without = {**found, "after": {k: v for k, v in found["after"].items() if k != "gate"}}
        self.assertEqual(_fingerprint(found), _fingerprint(without))


class OneFindingPerJob(unittest.TestCase):
    """Item 2: a job that brings content in twice gets one WF010 listing both sources."""

    FETCH = ("      - run: |\n          git fetch origin " + HEAD_SHA + "\n          git checkout " + HEAD_SHA
             + "\n          make\n")

    def test_checkout_and_script_fetch_merge(self):
        found = report(target(checkout() + self.FETCH))["findings"]
        self.assertEqual(1, len(found), found)
        self.assertEqual("checkout", found[0]["after"]["kind"])
        also = found[0]["after"]["alsoBringsIn"]
        self.assertEqual(["script"], [item["kind"] for item in also])
        self.assertIn("also brings in pull request content elsewhere", found[0]["message"])
        self.assertIn(f"line {also[0]['line']}", found[0]["message"])

    def test_separate_jobs_stay_separate(self):
        text = ("on: pull_request_target\npermissions: {contents: write}\njobs:\n"
                "  one:\n    runs-on: x\n    steps:\n" + checkout() + RUN
                + "  two:\n    runs-on: x\n    steps:\n" + checkout() + RUN)
        self.assertEqual(["one", "two"], sorted(f["job"] for f in report(text)["findings"]))

    def test_wf011_is_not_merged_into_wf010(self):
        steps = checkout() + checkout("${{ github.event.pull_request.head.ref }}", "          path: other\n") + RUN
        rules = sorted(f["rule"] for f in report(target(steps, job_extra=LABEL))["findings"])
        self.assertEqual(["WF010", "WF011"], rules)

    def test_high_source_leads_a_merged_finding(self):
        # The gate is the job's, so both sources share a tier; the first by line leads.
        found = report(target(self.FETCH + checkout()))["findings"]
        self.assertEqual(1, len(found))
        self.assertEqual("script", found[0]["after"]["kind"])
        self.assertEqual("high", found[0]["severity"])

    def test_alsobringsin_does_not_change_the_fingerprint(self):
        found = report(target(checkout() + self.FETCH))["findings"][0]
        alone = {**found, "after": {k: v for k, v in found["after"].items() if k != "alsoBringsIn"}}
        self.assertEqual(_fingerprint(found), _fingerprint(alone))

    def test_new_second_source_on_a_diff_is_reported_alone(self):
        base = target(checkout() + RUN)
        found = [f for f in scan(base, target(checkout() + self.FETCH))["findings"] if f["rule"] == "WF010"]
        self.assertEqual(["script"], [f["after"]["kind"] for f in found])
        self.assertNotIn("alsoBringsIn", found[0]["after"])


class ShaLabelsForReporters(unittest.TestCase):
    """Item 3: a commit SHA given to a reporter's label input is not incomplete; anything that can
    select or run code still is."""

    def job(self, step):
        return WORKFLOW_RUN + "permissions: {checks: write}\njobs:\n  report:\n    runs-on: x\n    steps:\n" + step

    def action(self, uses, key, value="${{ github.event.workflow_run.head_sha }}"):
        return f"      - uses: {uses}\n        with:\n          {key}: {value}\n"

    def test_reporter_commit_labels_are_complete(self):
        for uses, key in (("mikepenz/action-junit-report@v4", "commit"),
                          ("codecov/codecov-action@v3", "override_commit"),
                          ("EnricoMi/publish-unit-test-result-action@v2", "commit")):
            with self.subTest(uses=uses):
                result = report(self.job(self.action(uses, key)))
                self.assertEqual(("complete", []), (result["analysis"], result["diagnostics"]))
        result = report(self.job(self.action("some/reporter@v1", "commit", HEAD_SHA)))
        self.assertEqual("complete", result["analysis"])

    def test_code_selecting_inputs_stay_incomplete(self):
        for key in ("ref", "sha", "head-sha", "head_sha", "branch", "revision", "repository", "script", "args",
                    "run", "command", "path", "pr-ref", "patch"):
            with self.subTest(key=key):
                self.assertEqual("incomplete", report(self.job(self.action("some/reporter@v1", key)))["analysis"])

    def test_code_fetching_actions_stay_incomplete(self):
        for uses in ("someone/checkout-pr@v1", "someone/git-tool@v2", "someone/fetch-it@v1",
                     "someone/download-pr@v1", "someone/auto-merge@v1"):
            with self.subTest(uses=uses):
                self.assertEqual("incomplete", report(self.job(self.action(uses, "commit")))["analysis"])

    def test_mutable_refs_and_mixed_values_stay_incomplete(self):
        for value in ("${{ github.event.workflow_run.head_branch }}", "${{ github.event.pull_request.head.ref }}",
                      "sha-${{ github.event.workflow_run.head_sha }}",
                      "${{ github.event.workflow_run.head_sha }} && make"):
            with self.subTest(value=value):
                self.assertEqual("incomplete", report(self.job(self.action("some/reporter@v1", "commit", value)))["analysis"])

    def test_whole_event_stays_incomplete(self):
        result = report(self.job(self.action("some/reporter@v1", "commit", "${{ toJSON(github.event) }}")))
        self.assertEqual("incomplete", result["analysis"])

    def test_sha_in_a_run_step_still_fetches(self):
        step = "      - run: git fetch origin ${{ github.event.workflow_run.head_sha }} && git checkout FETCH_HEAD && make\n"
        self.assertEqual(["WF010"], [f["rule"] for f in report(self.job(step))["findings"]])


class AllowUnsafePrCheckout(unittest.TestCase):
    """Item 4: the checkout's opt-out of fork protection is named in the finding."""

    def test_audit_names_the_opt_out(self):
        found = report(target(checkout(extra="          allow-unsafe-pr-checkout: true\n") + RUN))["findings"]
        self.assertEqual("true", found[0]["after"]["allowUnsafePrCheckout"])
        self.assertIn("allow-unsafe-pr-checkout: true", found[0]["message"])
        self.assertEqual("high", found[0]["severity"])

    def test_expression_value_is_named(self):
        extra = "          allow-unsafe-pr-checkout: ${{ github.event_name == 'pull_request_target' }}\n"
        found = report(target(checkout(extra=extra) + RUN))["findings"]
        self.assertEqual("expression", found[0]["after"]["allowUnsafePrCheckout"])

    def test_workflow_run_and_wf011_name_it(self):
        text = (WORKFLOW_RUN + "permissions: {contents: write}\njobs:\n  b:\n    runs-on: x\n    steps:\n"
                + checkout("${{ github.event.workflow_run.head_sha }}", "          allow-unsafe-pr-checkout: true\n")
                + RUN)
        self.assertEqual("true", report(text)["findings"][0]["after"]["allowUnsafePrCheckout"])
        gated = target(checkout("${{ github.event.pull_request.head.ref }}",
                                "          allow-unsafe-pr-checkout: true\n") + RUN, job_extra=LABEL)
        found = report(gated)["findings"]
        self.assertEqual("WF011", found[0]["rule"])
        self.assertIn("allow-unsafe-pr-checkout: true", found[0]["message"])

    def test_adding_it_to_an_existing_checkout_is_reported_on_a_diff(self):
        base = target(checkout() + RUN)
        head = target(checkout(extra="          allow-unsafe-pr-checkout: true\n") + RUN)
        found = [f for f in scan(base, head)["findings"] if f["rule"] == "WF010"]
        self.assertEqual(1, len(found), found)
        self.assertIn("now sets allow-unsafe-pr-checkout: true", found[0]["message"])

    def test_adding_it_to_a_gated_existing_checkout_is_reported(self):
        base = target(checkout() + RUN, job_extra=LABEL)
        head = target(checkout(extra="          allow-unsafe-pr-checkout: true\n") + RUN, job_extra=LABEL)
        found = [f for f in scan(base, head)["findings"] if f["rule"] == "WF010"]
        self.assertEqual([("low", "true")], [(f["severity"], f["after"]["allowUnsafePrCheckout"]) for f in found])

    def test_unchanged_opt_out_is_quiet_on_a_diff(self):
        text = target(checkout(extra="          allow-unsafe-pr-checkout: true\n") + RUN)
        self.assertEqual([], [f for f in scan(text, text + "      - run: echo done\n")["findings"]
                              if f["rule"] == "WF010"])

    def test_false_and_absent_are_not_named(self):
        for extra in ("", "          allow-unsafe-pr-checkout: false\n"):
            with self.subTest(extra=extra):
                found = report(target(checkout(extra=extra) + RUN))["findings"]
                self.assertNotIn("allowUnsafePrCheckout", found[0]["after"])
                self.assertNotIn("allow-unsafe", found[0]["message"])

    def test_opt_out_does_not_change_the_fingerprint(self):
        found = report(target(checkout(extra="          allow-unsafe-pr-checkout: true\n") + RUN))["findings"][0]
        plain = {**found, "after": {k: v for k, v in found["after"].items() if k != "allowUnsafePrCheckout"}}
        self.assertEqual(_fingerprint(found), _fingerprint(plain))


if __name__ == "__main__":
    unittest.main()


class LabelGateForOtherEvents(unittest.TestCase):
    """A side of || that only a push (or another unprivileged event) can take needs no label."""

    PUSH_OR_LABEL = ("github.event_name == 'push' || (github.event.action != 'closed' && "
                     "contains(github.event.pull_request.labels.*.name, 'ui-preview'))")

    def test_push_branch_is_skipped_for_pull_request_target(self):
        from remit.expr import requires_label
        self.assertTrue(requires_label(self.PUSH_OR_LABEL, {"pull_request_target"}))
        self.assertFalse(requires_label(self.PUSH_OR_LABEL))

    def test_branch_for_a_privileged_event_is_not_skipped(self):
        from remit.expr import requires_label
        self.assertFalse(requires_label(self.PUSH_OR_LABEL, {"push", "pull_request_target"}))
        self.assertFalse(requires_label(
            "github.event_name == 'pull_request_target' || "
            "contains(github.event.pull_request.labels.*.name, 'x')", {"pull_request_target"}))

    def test_negated_or_loose_event_checks_are_not_skipped(self):
        from remit.expr import requires_label
        for condition in ("github.event_name != 'push' || contains(github.event.pull_request.labels.*.name, 'x')",
                          "startsWith(github.event_name, 'push') || contains(github.event.pull_request.labels.*.name, 'x')",
                          "github.event_name == 'push' || github.event_name == 'schedule'"):
            self.assertFalse(requires_label(condition, {"pull_request_target"}), condition)

    def test_and_with_event_name_is_skipped(self):
        from remit.expr import requires_label
        self.assertTrue(requires_label(
            "(github.event_name == 'push' && github.ref == 'refs/heads/main') || "
            "contains(github.event.pull_request.labels.*.name, 'x')", {"pull_request_target"}))

    def test_push_or_label_job_is_low_in_an_audit(self):
        extra = f'    if: "{self.PUSH_OR_LABEL}"\n'
        found = report(target(checkout() + RUN, job_extra=extra, on="[push, pull_request_target]"))["findings"]
        self.assertEqual([("WF010", "low")], [(f["rule"], f["severity"]) for f in found])
        loose = '    if: "github.event_name != \'push\' || contains(github.event.pull_request.labels.*.name, \'x\')"\n'
        found = report(target(checkout() + RUN, job_extra=loose, on="[push, pull_request_target]"))["findings"]
        self.assertEqual([("WF010", "high")], [(f["rule"], f["severity"]) for f in found])
