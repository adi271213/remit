"""Phase 2: expression parsing, shell-local taint, new sinks, fail-closed analysis and real gates."""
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
from remit.flows import expressions
from remit.expr import Unsupported, analyze, parse, requires_label, requires_trusted_commenter
from remit.shell import dynamic_code, shell_assignments, without_data_heredocs

WF = ".github/workflows/ci.yml"


def scan(base, head):
    with tempfile.TemporaryDirectory() as temp:
        for side, text in (("base", base), ("head", head)):
            path = Path(temp, side, WF)
            path.parent.mkdir(parents=True)
            path.write_text(text)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main(["scan", "--dirs", str(Path(temp, "base")), str(Path(temp, "head"))])
        return json.loads(out.getvalue())


def rules(report):
    return [f["rule"] for f in report["findings"]]


def job(trigger="pull_request_target", steps="      - run: echo base\n", extra=""):
    return (f"on: {trigger}\npermissions: {{contents: write}}\njobs:\n  build:\n{extra}"
            f"    runs-on: ubuntu-latest\n    steps:\n{steps}")


class ExpressionCanonicalForm(unittest.TestCase):
    def test_spellings_of_the_head_commit_are_one_path(self):
        for text in ("github.event.pull_request.head.sha", "github.event['pull_request']['head']['sha']",
                     "GitHub.Event.Pull_Request.Head.SHA", "fromJSON(toJSON(github.event)).pull_request.head.sha",
                     "github['event'].pull_request['head'].sha"):
            with self.subTest(text=text):
                self.assertEqual(analyze(text).content, [("github.event.pull_request.head.sha", False)])

    def test_array_elements_and_filters_are_one_path(self):
        for text in ("github.event.workflow_run.pull_requests[0].head.sha",
                     "github.event.workflow_run.pull_requests.*.head.sha",
                     "github.event.workflow_run.pull_requests[*].head.sha"):
            with self.subTest(text=text):
                self.assertEqual(analyze(text).content,
                                 [("github.event.workflow_run.pull_requests.*.head.sha", False)])

    def test_mutable_and_immutable_sources(self):
        self.assertEqual(analyze("github.event.workflow_run.head_commit.id").content,
                         [("github.event.workflow_run.head_commit.id", False)])
        self.assertTrue(analyze("github['head_ref']").content[0][1])
        self.assertTrue(analyze("github.event.workflow_run.pull_requests[0].head.ref").content[0][1])

    def test_pull_numbers_count_only_inside_a_pull_reference(self):
        self.assertEqual(analyze("github.event.number").content, [])
        for text in ("format('refs/{0}/{1}/merge', 'pull', github.event.number)",
                     "format('refs/pull/{0}/head', github.event.issue.number)",
                     "format('pull/{0}/head', github.event.pull_request.number)"):
            with self.subTest(text=text):
                self.assertEqual(analyze(text).content, [("refs/pull/<number>", True)])

    def test_whole_event_and_computed_indexes_are_unresolved(self):
        for text in ("toJSON(github.event)", "github.event.pull_request", "github.event[inputs.key].head.sha",
                     "toJSON(github)", "toJSON(github.event.workflow_run)", "github.event.pull_request.head",
                     "github.event.workflow_run.head_commit"):
            with self.subTest(text=text):
                self.assertIsNotNone(analyze(text).unresolved)
        self.assertEqual(analyze("github.event.workflow_run.pull_requests[matrix.index].head.sha").unresolved,
                         "github.event.workflow_run.pull_requests is indexed by a computed value")

    def test_the_runs_pull_requests_used_whole_are_marked_as_the_list(self):
        # The list holds each pull request's id, number and URL and the branch, commit and repository
        # of its head and of its base. Used whole it is content whose field is not known yet: it is
        # listed in whole as well, and whoever reads a value from it decides what the value is.
        for text, source in (("toJSON(github.event.workflow_run.pull_requests)", "pull_requests"),
                             ("github.event.workflow_run.pull_requests", "pull_requests"),
                             ("github.event.workflow_run.pull_requests[0]", "pull_requests.*"),
                             ("toJSON(github.event.workflow_run.pull_requests.*.head)", "pull_requests.*.head"),
                             ("github.event.workflow_run.pull_requests[0].head", "pull_requests.*.head"),
                             ("github.event.workflow_run.pull_requests[0] || 'none'", "pull_requests.*")):
            with self.subTest(text=text):
                result = analyze(text)
                self.assertEqual((result.content, result.whole, result.unresolved),
                                 ([(f"github.event.workflow_run.{source}", True)],
                                  [f"github.event.workflow_run.{source}"], None))
        # A comparison, a negation or a test of the list is true or false, not a value from it.
        for text in ("github.event.workflow_run.pull_requests[0] != null",
                     "!github.event.workflow_run.pull_requests[0]",
                     "github.event.workflow_run.pull_requests == null",
                     "contains(toJSON(github.event.workflow_run.pull_requests), 'x')",
                     "startsWith(toJSON(github.event.workflow_run.pull_requests[0]), '{')"):
            with self.subTest(text=text):
                result = analyze(text)
                self.assertEqual((result.content, result.whole, result.unresolved), ([], [], None))
        # A named field of the head is the content it always was, and is not the list.
        for text, mutable in (("github.event.workflow_run.pull_requests[0].head.sha", False),
                              ("github.event.workflow_run.pull_requests[0].head.ref", True),
                              ("join(github.event.workflow_run.pull_requests.*.head.sha, ' ')", False),
                              ("github.event.workflow_run.pull_requests[0].head.ref != 'main'", True)):
            with self.subTest(text=text):
                result = analyze(text)
                self.assertEqual(([m for _, m in result.content], result.whole, result.unresolved),
                                 ([mutable], [], None))
        # Parts of an entry that are not the pull request's head stay what they were.
        for text in ("github.event.workflow_run.pull_requests[0].number",
                     "github.event.workflow_run.pull_requests[0].base",
                     "github.event.workflow_run.pull_requests[0].base.sha",
                     "github.event.workflow_run.pull_requests[0].url"):
            with self.subTest(text=text):
                result = analyze(text)
                self.assertEqual((result.content, result.whole, result.unresolved), ([], [], None))
        # A computed index is not content either way: which entry, and so whose commit, is unknown.
        for text in ("github.event.workflow_run.pull_requests[matrix.index].head.sha",
                     "github.event.workflow_run.pull_requests[matrix.index].base.sha",
                     "github.event.workflow_run.pull_requests[matrix.index]"):
            with self.subTest(text=text):
                result = analyze(text)
                self.assertEqual((result.content, result.whole, result.unresolved),
                                 ([], [], "github.event.workflow_run.pull_requests is indexed by a computed value"))

    def test_other_event_data_is_resolved_and_carries_nothing(self):
        for text in ("github.event.pull_request.title", "github.event.pull_request.labels.*.name",
                     "github.event_name", "github.event.comment.body", "github.repository"):
            with self.subTest(text=text):
                result = analyze(text)
                self.assertEqual((result.content, result.unresolved), ([], None))

    def test_parser_is_bounded(self):
        with self.assertRaises(Unsupported):
            parse("(" * 100 + "a" + ")" * 100)
        with self.assertRaises(Unsupported):
            parse("a ||")
        self.assertIsNotNone(analyze("github.event.pull_request.head.sha ||").unresolved)
        parse(" || ".join(["true"] * 5_000))


class Gates(unittest.TestCase):
    def test_label_requirements(self):
        self.assertTrue(requires_label("contains(github.event.pull_request.labels.*.name, 'safe')"))
        self.assertTrue(requires_label("github.event.label.name == 'ok-to-test' && always()"))
        self.assertTrue(requires_label("${{ github.event.label.name == 'a' || github.event.label.name == 'b' }}"))
        self.assertFalse(requires_label("!contains(github.event.pull_request.labels.*.name, 'skip')"))
        self.assertFalse(requires_label("github.event.label.name != 'skip'"))
        self.assertFalse(requires_label("contains(github.event.pull_request.labels.*.name, 'a') || true"))
        self.assertFalse(requires_label("github.event.pull_request.title == 'label'"))

    def test_commenter_requirements(self):
        self.assertTrue(requires_trusted_commenter("github.event.comment.author_association == 'MEMBER'"))
        self.assertTrue(requires_trusted_commenter(
            "contains(fromJSON('[\"OWNER\", \"COLLABORATOR\"]'), github.event.comment.author_association)"))
        self.assertTrue(requires_trusted_commenter("github.actor == 'release-bot'"))
        self.assertFalse(requires_trusted_commenter("github.actor != 'dependabot[bot]'"))
        self.assertFalse(requires_trusted_commenter("github.event.comment.author_association != 'NONE'"))
        self.assertFalse(requires_trusted_commenter(
            "contains(fromJSON('[\"OWNER\", \"CONTRIBUTOR\"]'), github.event.comment.author_association)"))

    def test_a_negated_check_is_no_gate_and_gets_no_pinning_advice(self):
        head = job(extra="    if: github.actor != 'dependabot[bot]' && "
                         "!contains(github.event.pull_request.labels.*.name, 'skip-ci')\n",
                   steps="      - uses: actions/checkout@v4\n        with:\n"
                         "          ref: ${{ github.head_ref }}\n      - run: make test\n")
        report = scan(job(), head)
        self.assertEqual(rules(report), ["WF010"])
        self.assertNotIn("waits for", report["findings"][0]["message"])
        self.assertNotIn("Check out the approved commit", report["findings"][0]["message"])

    def test_labeled_plus_opened_is_not_a_label_gate(self):
        trigger = "\n  pull_request_target:\n    types: [labeled, opened]"
        head = job(trigger, "      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.head_ref }}\n")
        self.assertEqual(rules(scan(job(trigger), head)), ["WF010"])

    def test_removing_the_label_gate_reports_the_trigger_and_the_ungated_checkout(self):
        checkout = ("      - uses: actions/checkout@v4\n        with:\n"
                    "          ref: ${{ github.event.pull_request.head.sha }}\n      - run: make test\n")
        base = job("\n  pull_request_target:\n    types: [labeled]", checkout)
        report = scan(base, base.replace("[labeled]", "[opened, synchronize]"))
        self.assertEqual(sorted(rules(report)), ["WF003", "WF010"])
        trigger = next(f for f in report["findings"] if f["rule"] == "WF003")
        self.assertIn("no longer waits for a maintainer's label", trigger["message"])
        fetch = next(f for f in report["findings"] if f["rule"] == "WF010")
        self.assertEqual(fetch["after"]["gateRemoved"], "a label")
        self.assertIn("no longer waits for a label", fetch["message"])

    def test_narrowing_activity_types_is_quiet(self):
        base = job("\n  pull_request_target:\n    types: [opened, labeled]")
        self.assertEqual(rules(scan(base, base.replace("[opened, labeled]", "[labeled]"))), [])


class ScriptSinks(unittest.TestCase):
    def assert_wf010(self, steps, trigger="pull_request_target"):
        report = scan(job(trigger), job(trigger, steps))
        self.assertIn("WF010", rules(report), report)
        return report

    def test_shell_locals_carry_pull_request_content(self):
        for script in ('REF="${{ github.event.pull_request.head.sha }}"\n          git checkout "$REF"',
                       "export REF=${{ github.head_ref }}\n          git fetch origin $REF\n          git checkout FETCH_HEAD",
                       'declare -r REF=$(gh pr view 1 --json headRefOid -q .headRefOid)\n          git reset --hard "$REF"',
                       'read -r REF <<< "${{ github.event.pull_request.head.sha }}"\n          git checkout "${REF}"',
                       "SHA=$(jq -r .pull_request.head.sha \"$GITHUB_EVENT_PATH\")\n          git checkout $SHA",
                       "A=${{ github.head_ref }}\n          B=$A\n          git checkout $B"):
            with self.subTest(script=script):
                self.assert_wf010(f"      - run: |\n          {script}\n")

    def test_a_fixed_reassignment_clears_the_local(self):
        script = 'REF="${{ github.head_ref }}"\n          REF=main\n          git checkout "$REF"'
        self.assertEqual(rules(scan(job(), job(steps=f"      - run: |\n          {script}\n"))), [])

    def test_new_sinks(self):
        for script in (
                "git pull origin ${{ github.head_ref }}",
                "git worktree add ../pr ${{ github.event.pull_request.head.sha }}",
                "git remote add fork https://github.com/${{ github.event.pull_request.head.repo.full_name }}\n"
                "          git fetch fork\n          git checkout FETCH_HEAD",
                "gh pr diff ${{ github.event.number }} > p.diff\n          git apply p.diff",
                "curl -L -o pr.tgz https://api.github.com/repos/o/r/tarball/${{ github.event.pull_request.head.sha }}\n"
                "          tar xzf pr.tgz",
                "pip install git+https://github.com/${{ github.event.pull_request.head.repo.full_name }}"
                "@${{ github.event.pull_request.head.sha }}",
                "npm install github:${{ github.event.pull_request.head.repo.full_name }}#${{ github.head_ref }}"):
            with self.subTest(script=script):
                self.assert_wf010(f"      - run: |\n          {script}\n")

    def test_github_script_archive_downloads(self):
        for call in ("downloadTarballArchive", "downloadZipballArchive"):
            with self.subTest(call=call):
                steps = ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                         f"            await github.rest.repos.{call}({{owner: 'o', repo: 'r', "
                         "ref: context.payload.pull_request.head.sha})\n")
                report = self.assert_wf010(steps)
                self.assertEqual(report["findings"][0]["after"]["ref"], f"github.rest.repos.{call}")

    def test_workflow_run_alternate_sources(self):
        for ref in ("github.event.workflow_run.pull_requests[0].head.sha", "github.event.workflow_run.head_commit.id"):
            with self.subTest(ref=ref):
                self.assert_wf010(f"      - uses: actions/checkout@v4\n        with:\n          ref: ${{{{ {ref} }}}}\n",
                                  "workflow_run")

    def test_benign_scripts_stay_quiet(self):
        for script in ('git checkout -b "bp-${{ github.head_ref }}"',
                       'TITLE="${{ github.event.pull_request.title }}"\n          echo "$TITLE"',
                       "git fetch origin ${{ github.event.pull_request.base.sha }}",
                       "pip install git+https://github.com/org/tool@v1",
                       "REF=main\n          git remote add up https://github.com/org/repo\n          git fetch up $REF"):
            with self.subTest(script=script):
                report = scan(job(), job(steps=f"      - run: |\n          {script}\n"))
                self.assertEqual((report["analysis"], rules(report)), ("complete", []))

    def test_shell_assignments_reader(self):
        self.assertEqual(shell_assignments('A=${{ x.y }} B="q r" make'), [("A", "${{ x.y }}"), ("B", '"q r"')])
        self.assertEqual(shell_assignments("export -n C=1; local D=$E"), [("C", "1"), ("D", "$E")])
        self.assertEqual(shell_assignments("read -r -p prompt X Y < f"), [("X", None), ("Y", None)])
        self.assertEqual(shell_assignments("echo a=b"), [])
        self.assertEqual(shell_assignments("${{ " * 1000), [])


class FailClosed(unittest.TestCase):
    def test_whole_event_in_a_script_is_incomplete(self):
        head = job(steps="      - run: echo '${{ toJSON(github.event) }}' > e.json && ./build.sh e.json\n")
        report = scan(job(), head)
        self.assertEqual(report["analysis"], "incomplete", report)
        self.assertEqual(report["diagnostics"][0]["area"], "pull-request-content")

    def test_computed_index_into_an_action_input_is_incomplete(self):
        head = job(steps="      - uses: someone/build@v1\n        with:\n"
                         "          ref: ${{ github.event[inputs.kind].head.sha }}\n")
        self.assertEqual(scan(job(), head)["analysis"], "incomplete")

    def test_job_env_carrying_the_whole_event_is_incomplete(self):
        head = job(extra="    env:\n      EVENT: ${{ toJSON(github.event.pull_request) }}\n")
        self.assertEqual(scan(job(), head)["analysis"], "incomplete")

    def test_container_and_service_images_from_expressions_are_incomplete(self):
        for extra in ("    container: ${{ inputs.image }}\n",
                      "    services:\n      db:\n        image: ${{ github.event.inputs.image }}\n"):
            with self.subTest(extra=extra):
                self.assertEqual(scan(job(), job(extra=extra))["analysis"], "incomplete")

    def test_data_only_actions_and_unprivileged_triggers_stay_complete(self):
        upload = ("      - uses: actions/upload-artifact@v4\n        with:\n          name: event\n"
                  "          path: ${{ toJSON(github.event) }}\n")
        self.assertEqual(scan(job(), job(steps=upload))["analysis"], "complete")
        script = "      - run: echo '${{ toJSON(github.event) }}'\n"
        self.assertEqual(scan(job("push"), job("push", script))["analysis"], "complete")

    def test_an_unchanged_unresolved_step_does_not_keep_the_analysis_incomplete(self):
        script = "      - run: echo '${{ toJSON(github.event) }}'\n"
        base = job(steps=script)
        report = scan(base, base.replace("runs-on: ubuntu-latest", "runs-on: ubuntu-24.04"))
        self.assertEqual(report["analysis"], "complete")


class RedTeamFollowUps(unittest.TestCase):
    """Guards for the red-team fixes: each one fails closed without flagging the safe neighbour."""

    COMMENT = """on: issue_comment
permissions: {contents: write}
jobs:
  build:
    if: CONDITION
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          ref: refs/pull/${{ github.event.issue.number }}/head
      - run: make test
"""

    def comment(self, base, head):
        return scan(self.COMMENT.replace("CONDITION", base), self.COMMENT.replace("CONDITION", head))

    def test_a_quoted_closing_delimiter_stays_inside_the_expression(self):
        self.assertEqual(expressions("${{ format('}}', github.sha) }} ${{ env.A }}"),
                         [" format('}}', github.sha) ", " env.A "])

    def test_widening_a_comment_gate_is_reported_and_narrowing_is_quiet(self):
        owner = "github.event.comment.author_association == 'OWNER'"
        both = """contains(fromJSON('["OWNER","MEMBER"]'), github.event.comment.author_association)"""
        report = self.comment("github.actor == 'alice'", "github.actor == 'mallory'")
        self.assertEqual(rules(report), ["WF010"])
        self.assertEqual(report["findings"][0]["after"]["gateChanged"],
                         {"before": ["user alice"], "after": ["user mallory"]})
        self.assertEqual(rules(self.comment(owner, both)), ["WF010"])
        self.assertEqual(self.comment(both, owner)["findings"], [])
        self.assertEqual(self.comment(owner, f"{owner} && contains(github.event.comment.body, '/ok')")["findings"], [])

    def test_pull_request_content_given_to_an_unread_action_is_incomplete(self):
        base = job(steps="      - uses: someorg/status@v1\n        with:\n          sha: ${{ github.sha }}\n")
        head = base.replace("github.sha", "github.event.pull_request.head.sha")
        self.assertEqual(scan(base, head)["analysis"], "incomplete")
        self.assertEqual(scan(head, head)["analysis"], "complete")
        labeled = base.replace("someorg/status@v1", "actions/labeler@v5")
        self.assertEqual(scan(labeled, labeled.replace("github.sha", "github.event.pull_request.head.sha"))
                         ["analysis"], "complete")

    def test_pull_numbers_through_opaque_functions_are_unresolved(self):
        self.assertIsNotNone(analyze("fromJSON(format('{0}', github.event.number))").unresolved)
        self.assertIsNone(analyze("format('refs/pull/{0}/merge', github.event.number)").unresolved)
        self.assertIsNone(analyze("format('Issue #{0}', github.event.issue.number)").unresolved)

    def test_dynamic_scripts_are_incomplete_only_with_pull_request_content(self):
        self.assertEqual(dynamic_code("echo '$(date)' '${!x}' eval"), None)
        named = "a command name produced by a command substitution"
        for script in ("$(printf git) checkout x", "`printf git` checkout x", "A=1 $(printf git) checkout x",
                       "if $(printf git) checkout x; then :; fi", "x=$( $(printf git) checkout y )"):
            with self.subTest(script=script):
                self.assertEqual(dynamic_code(script), named)
        # A substitution that only builds an argument or a value leaves the command in plain sight.
        for script in ("x=$(date)", 'git commit -m "$(git show $SHA --no-patch)"',
                       "files=$(gh api repos/o/r/pulls/1/files --jq '.[].filename')", 'echo "$(date)" `id`'):
            with self.subTest(script=script):
                self.assertIsNone(dynamic_code(script))
        self.assertEqual(dynamic_code('echo "$(eval "$CMD")"'), "eval")
        quiet = job(steps='      - run: echo "$(date)" ${{ github.event.pull_request.head.sha }}\n')
        self.assertEqual(scan(job(), quiet)["analysis"], "complete")
        loud = job(steps='      - run: $(printf git) log ${{ github.event.pull_request.head.sha }}\n')
        self.assertEqual(scan(job(), loud)["analysis"], "incomplete")
        unrelated = job(steps='      - run: $(printf git) log ${{ github.sha }}\n')
        self.assertEqual(scan(job(), unrelated)["analysis"], "complete")

    def test_only_heredocs_that_write_a_file_nothing_reads_are_skipped(self):
        body = "cat > FILE <<'EOF'\ngit checkout ${{ github.event.pull_request.head.sha }}\nEOF\n"
        self.assertNotIn("git checkout", without_data_heredocs(body.replace("FILE", "notes.txt")))
        for script in (body.replace("FILE", "run.sh") + "bash run.sh",
                       body.replace("FILE", "$GITHUB_ENV"),
                       body.replace("cat > FILE", "bash"),
                       body.replace("cat > FILE", "cat > x.sh | sh")):
            with self.subTest(script=script):
                self.assertIn("git checkout", without_data_heredocs(script))
        steps = "      - run: |\n" + "".join(f"          {line}\n" for line in
                                                (body.replace("FILE", "run.sh") + "bash run.sh").splitlines())
        self.assertEqual(rules(scan(job(), job(steps=steps))), ["WF010"])


if __name__ == "__main__":
    unittest.main()
