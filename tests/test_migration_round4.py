"""Regressions from scanning a fourth round of open pull requests that change privileged workflows.

Three reports were wrong. A workflow_run job that hands the triggering run's id to a reusable
workflow, which downloads that run's artifact with it, was not reported. A job that several
removed jobs were merged into was said to "now" bring in the artifact each of them had
downloaded. And an analysis was called incomplete because a step was handed
toJSON(github.event.workflow_run.pull_requests) and only read it as data. Each fix has
neighbours that must stay as they were, and a review of the first attempt found more of them:
a variable given another run's id, a job that changed on its way to a new name, a commit taken
from the list that may be the base. They are here too, and so are the cases a second review
found: a job that reads its own name, steps that swap ids, local code that is not compared, a
command that picks another run, and a fetch of the head after a line that can't be told.
"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.conditions import ALWAYS, NEVER, remaining
from remit.contexts import in_row, matrix_rows
from remit.sarif import sarif
from remit.scan import audit, compare
from remit.sources import Snapshot

WF = ".github/workflows/report.yml"
CALLER = ".github/workflows/preview.yml"
CALLED = ".github/workflows/publish.yml"
ACTION = ".github/actions/fetch/action.yml"
RUN = "on:\n  workflow_run:\n    workflows: [Build]\n    types: [completed]\npermissions: {}\n"
TARGET = "on: pull_request_target\npermissions: {}\n"
THE_RUN = "${{ github.event.workflow_run.id }}"
TEMP = "${{ runner.temp }}/artifact"
JOB = ("  {name}:\n    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n{keys}"
       "    steps:\n{steps}")


def scan(head, base=None, others=None, before=None):
    """The report for a change from base to head, each a mapping of workflow path to text.
    others holds the repository's other files at the head, such as a local action's action.yml;
    before holds them as they were at the base, which has none that can be read when it is None."""
    def snapshot(name, files, rest):
        if rest is None:
            return Snapshot(name, dict(files))

        def exists(path):
            return any(known == path or known.startswith(path.rstrip("/") + "/") for known in (*files, *rest))
        return Snapshot(name, dict(files), read=rest.get, present=exists)
    return compare(snapshot("base", base or {}, before), snapshot("head", head, dict(others or {})))


def wf010(head, base=None, others=None, before=None):
    return [f for f in scan(head, base, others, before)["findings"] if f["rule"] == "WF010"]


def only(head, base=None, others=None, before=None):
    found = wf010(head, base, others, before)
    assert len(found) == 1, found
    return found[0]


def fingerprint(finding):
    """What code scanning tells one alert from another by."""
    report = {"findings": [finding], "diagnostics": [], "analysis": "complete", "base": None, "head": None}
    return sarif(report)["runs"][0]["results"][0]["partialFingerprints"]


def job(steps, name="report", keys="", trigger=RUN):
    """A workflow with one job that can write to pull requests."""
    return trigger + "jobs:\n" + JOB.format(name=name, keys=keys, steps=steps)


def download(run_id=THE_RUN, path=None, indent="      "):
    """actions/download-artifact, from the run named by run_id (the current run when None)."""
    return (f"{indent}- uses: actions/download-artifact@v7\n{indent}  with:\n{indent}    name: report\n"
            + (f"{indent}    path: {path}\n" if path else "")
            + (f"{indent}    run-id: {run_id}\n{indent}    github-token: ${{{{ github.token }}}}\n" if run_id else ""))


RUNS_IT = "      - run: bash report/run.sh\n"


def caller(passed=f"    with:\n      run_id: {THE_RUN}\n"):
    """A workflow_run job that calls the reusable workflow, passing the triggering run's id."""
    return (RUN + "jobs:\n  deploy:\n    permissions:\n      actions: read\n      deployments: write\n"
            f"    uses: ./{CALLED}\n" + passed)


def called(steps=None, default="''"):
    """A reusable workflow that downloads an artifact from the run its run_id input names."""
    steps = steps if steps is not None else (
        download("${{ inputs.run_id }}", "site") + "      - run: ./tools/publish.sh site\n")
    return ("on:\n  workflow_call:\n    inputs:\n      run_id:\n        type: string\n"
            f"        default: {default}\njobs:\n  publish:\n    runs-on: ubuntu-latest\n    steps:\n" + steps)


class RunIdsAreFollowedToTheDownload(unittest.TestCase):
    """The id of the triggering run selects whose artifacts a download fetches. It is followed
    from github.event.workflow_run.id to the download through inputs, environment variables and
    outputs, as pull request references are followed to a checkout."""

    def test_a_run_id_passed_to_a_reusable_workflow_is_reported(self):
        for passed in (THE_RUN, "${{ format('{0}', github.event.workflow_run.id) }}",
                       "${{ github.event['workflow_run'].id }}"):
            with self.subTest(passed=passed):
                found = only({CALLER: caller(f"    with:\n      run_id: {passed}\n"), CALLED: called()})
                self.assertEqual((found["file"], found["line"], found["job"], found["workflow"]),
                                 (CALLED, 11, "deploy", CALLER))
                self.assertEqual(found["after"], {"kind": "artifact", "ref": "actions/download-artifact",
                                                  "triggers": ["workflow_run"], "privileges": ["deployments: write"],
                                                  "runBy": "a script (line 17)"})
                self.assertIn("Job deploy runs on workflow_run and now brings in pull request content "
                              f"(actions/download-artifact) through {CALLED}.", found["message"])
                self.assertEqual(found["severity"], "high")

    def test_the_same_workflow_downloading_from_its_own_run_is_quiet(self):
        # Without a run-id the action downloads what the current run's own jobs uploaded.
        for passed in ("", "    with:\n      run_id: ''\n", "    with:\n      run_id: ${{ github.run_id }}\n"):
            with self.subTest(passed=passed):
                self.assertEqual(wf010({CALLER: caller(passed), CALLED: called()}), [])

    def test_a_default_that_names_the_triggering_run_is_followed(self):
        found = only({CALLER: caller(""), CALLED: called(default=THE_RUN)})
        self.assertEqual((found["file"], found["job"]), (CALLED, "deploy"))

    def test_scripts_in_the_reusable_workflow_are_followed_too(self):
        cli = ("      - run: gh run download \"${{ inputs.run_id }}\" -n site -D site\n"
               "        env:\n          GH_TOKEN: ${{ github.token }}\n"
               "      - run: ./tools/publish.sh site\n")
        rest = ("      - env:\n          RUN_ID: ${{ inputs.run_id }}\n          GH_TOKEN: ${{ github.token }}\n"
                "        run: |\n"
                "          gh api \"repos/$GITHUB_REPOSITORY/actions/runs/$RUN_ID/artifacts\" "
                "--jq '.artifacts[0].archive_download_url' > url\n"
                "          curl -sL -o site.zip \"$(cat url)\"\n"
                "          unzip site.zip -d site\n"
                "      - run: ./tools/publish.sh site\n")
        script = ("      - uses: actions/github-script@v8\n        env:\n          RUN_ID: ${{ inputs.run_id }}\n"
                  "        with:\n          script: |\n"
                  "            const { data: found } = await github.rest.actions.listWorkflowRunArtifacts({\n"
                  "              owner: context.repo.owner, repo: context.repo.repo, run_id: process.env.RUN_ID });\n"
                  "            const { data } = await github.rest.actions.downloadArtifact({\n"
                  "              owner: context.repo.owner, repo: context.repo.repo,\n"
                  "              artifact_id: found.artifacts[0].id, archive_format: 'zip' });\n"
                  "            require('fs').writeFileSync('site.zip', Buffer.from(data));\n"
                  "      - run: unzip site.zip && ./tools/publish.sh .\n")
        for name, steps in (("gh run download", cli), ("the REST API", rest), ("github-script", script)):
            with self.subTest(download=name):
                found = only({CALLER: caller(), CALLED: called(steps)})
                self.assertEqual((found["file"], found["after"]["kind"]), (CALLED, "artifact"))
                # The same steps, called without the triggering run's id, name no other run.
                self.assertEqual(wf010({CALLER: caller(""), CALLED: called(steps)}), [])

    def test_a_download_that_stays_data_is_still_quiet(self):
        # The hand-off done the recommended way, in a reusable workflow: saved apart, only read.
        steps = download("${{ inputs.run_id }}", TEMP) + '      - run: cat "$RUNNER_TEMP/artifact/number"\n'
        self.assertEqual(wf010({CALLER: caller(), CALLED: called(steps)}), [])
        ran = download("${{ inputs.run_id }}", TEMP) + '      - run: bash "$RUNNER_TEMP/artifact/run.sh"\n'
        self.assertIn("The download lands apart from the job's code",
                      only({CALLER: caller(), CALLED: called(ran)})["message"])

    def test_an_unchanged_download_is_not_reported_again(self):
        head = {CALLER: caller(), CALLED: called()}
        base = {CALLER: caller(), CALLED: called().replace("ubuntu-latest", "ubuntu-24.04")}
        self.assertEqual(wf010(head, base), [])
        # Passing the id where none was passed is what makes the download another run's.
        self.assertEqual(len(wf010(head, {CALLER: caller(""), CALLED: called()})), 1)

    def test_an_environment_variable_is_followed(self):
        env = f"    env:\n      RUN_ID: {THE_RUN}\n"
        workflow_env = RUN.replace("permissions: {}\n", f"permissions: {{}}\nenv:\n  RUN_ID: {THE_RUN}\n")
        for name, workflow in (
                ("job env, action", job(download("${{ env.RUN_ID }}") + RUNS_IT, keys=env)),
                ("job env, script", job('      - run: gh run download "$RUN_ID" -n report\n' + RUNS_IT, keys=env)),
                ("workflow env", job(download("${{ env.RUN_ID }}") + RUNS_IT, trigger=workflow_env)),
                ("$GITHUB_ENV", job(f'      - run: echo "RUN_ID={THE_RUN}" >> "$GITHUB_ENV"\n'
                                    '      - run: gh run download "$RUN_ID" -n report\n' + RUNS_IT)),
                ("shell variable", job(f"      - run: |\n          RUN={THE_RUN}\n"
                                       '          gh run download "$RUN" -n report\n' + RUNS_IT))):
            with self.subTest(through=name):
                found = only({WF: workflow})
                self.assertEqual((found["job"], found["after"]["kind"]), ("report", "artifact"))

    def test_a_variable_set_to_something_else_is_not_the_triggering_run(self):
        # A step's own value replaces the job's: the download is from the run the step names.
        env = f"    env:\n      RUN_ID: {THE_RUN}\n"
        steps = ('      - run: gh run download "$RUN_ID" -n report\n        env:\n          RUN_ID: "12345"\n'
                 + RUNS_IT)
        self.assertEqual(wf010({WF: job(steps, keys=env)}), [])

    def test_step_and_job_outputs_are_followed(self):
        find = f'      - id: find\n        run: echo "run={THE_RUN}" >> "$GITHUB_OUTPUT"\n'
        script = ("      - id: find\n        uses: actions/github-script@v8\n        with:\n"
                  "          script: core.setOutput('run', context.payload.workflow_run.id)\n")
        for name, first in (("a script", find), ("github-script", script)):
            with self.subTest(output=name):
                found = only({WF: job(first + download("${{ steps.find.outputs.run }}") + RUNS_IT)})
                self.assertEqual(found["after"]["kind"], "artifact")
        needed = (RUN + "jobs:\n  find:\n    runs-on: ubuntu-latest\n    outputs:\n"
                  "      run: ${{ steps.find.outputs.run }}\n    steps:\n" + find
                  + JOB.format(name="report", keys="    needs: find\n",
                               steps=download("${{ needs.find.outputs.run }}") + RUNS_IT))
        self.assertEqual([f["job"] for f in wf010({WF: needed})], ["report"])

    def test_a_local_action_input_is_followed(self):
        action = ("name: Fetch\ninputs:\n  run:\n    default: ''\noutputs:\n  run:\n    value: ${{ inputs.run }}\n"
                  "runs:\n  using: composite\n  steps:\n" + download("${{ inputs.run }}", indent="    "))
        call = "      - id: fetch\n        uses: ./.github/actions/fetch\n"
        given = call + f"        with:\n          run: {THE_RUN}\n"
        found = only({WF: job(given + RUNS_IT)}, others={ACTION: action})
        self.assertEqual((found["file"], found["workflow"], found["after"]["kind"]), (ACTION, WF, "artifact"))
        self.assertEqual(wf010({WF: job(call + RUNS_IT)}, others={ACTION: action}), [])
        # The id the action hands back as an output is still the triggering run's.
        quiet = action.replace(download("${{ inputs.run }}", indent="    "), "    - run: echo ok\n      shell: bash\n")
        later = given + download("${{ steps.fetch.outputs.run }}") + RUNS_IT
        self.assertEqual(only({WF: job(later)}, others={ACTION: quiet})["file"], WF)

    def test_a_source_in_the_workflow_file_still_leads_the_finding(self):
        # A job already reported for its own checkout keeps that finding when a download is now
        # followed into a local action it calls: the download is listed with it, whatever its line
        # number in the other file, and the code scanning alert stays the same alert.
        action = ("name: Fetch\ninputs:\n  run:\n    default: ''\nruns:\n  using: composite\n  steps:\n"
                  + download("${{ inputs.run }}", indent="    "))
        checkout = ("      - run: echo one\n      - run: echo two\n      - run: echo three\n"
                    "      - uses: actions/checkout@v6\n        with:\n"
                    "          ref: ${{ github.event.workflow_run.head_sha }}\n")
        fetch = f"      - uses: ./.github/actions/fetch\n        with:\n          run: {THE_RUN}\n"
        found = only({WF: job(checkout + fetch + "      - run: make test\n")}, others={ACTION: action})
        self.assertEqual((found["file"], found["line"], found["after"]["kind"]), (WF, 15, "checkout"))
        self.assertEqual(found["after"]["alsoBringsIn"],
                         [{"kind": "artifact", "ref": "actions/download-artifact", "file": ACTION, "line": 8}])
        self.assertIn(f"The job also brings in pull request content elsewhere: actions/download-artifact ({ACTION} 8).",
                      found["message"])
        alone = only({WF: job(checkout + "      - run: make test\n")})
        self.assertEqual(fingerprint(found), fingerprint(alone))

    def test_a_checkout_in_a_local_action_still_leads_the_finding(self):
        # The other way round: the job's action checks the pull request out and builds it, far
        # down its file, and the workflow downloads an artifact from a run whose id it reads from
        # a variable. That download is found only by following the id, so it never takes the
        # lead from the checkout, though its line number is the lower one.
        build = ("name: Build\nruns:\n  using: composite\n  steps:\n"
                 + "".join(f"    - shell: bash\n      run: echo step {n}\n" for n in range(12))
                 + "    - uses: actions/checkout@v6\n      with:\n"
                   "        ref: ${{ github.event.workflow_run.head_sha }}\n"
                   "    - shell: bash\n      run: npm ci && npm run build\n")
        path = ".github/actions/build/action.yml"
        uses = "      - uses: ./.github/actions/build\n"
        variable = f"    env:\n      RUN: {THE_RUN}\n"
        followed = download("${{ env.RUN }}")
        alone = only({WF: job(uses + MAKE, keys=variable)}, others={path: build})
        self.assertEqual((alone["file"], alone["line"], alone["after"]["kind"]), (path, 29, "checkout"))
        for name, steps in (("before it", followed + uses + MAKE), ("after it", uses + followed + MAKE)):
            with self.subTest(download=name):
                found = only({WF: job(steps, keys=variable)}, others={path: build})
                self.assertEqual((found["file"], found["line"], found["after"]["kind"]), (path, 29, "checkout"))
                (more,) = found["after"]["alsoBringsIn"]
                self.assertEqual((more["kind"], more["file"]), ("artifact", WF))
                self.assertLess(more["line"], found["line"])
                self.assertEqual(fingerprint(found), fingerprint(alone))
        # A download that names the triggering run itself was already a source of this job: among
        # those, the first by line leads, as before.
        found = only({WF: job(download() + uses + MAKE)}, others={path: build})
        self.assertEqual((found["file"], found["after"]["kind"]), (WF, "artifact"))
        self.assertEqual([(more["kind"], more["file"]) for more in found["after"]["alsoBringsIn"]],
                         [("checkout", path)])

    def test_the_run_id_is_not_pull_request_content(self):
        # It names a run. Handing it to an action, or to a command that is no download, is nothing
        # this rule follows: the analysis stays complete and nothing is reported.
        steps = (f"      - uses: someorg/notify@v1\n        with:\n          run: {THE_RUN}\n"
                 f"      - env:\n          RUN_ID: {THE_RUN}\n"
                 '        run: git checkout "$RUN_ID" && gh run view "$RUN_ID"\n')
        report = scan({WF: job(steps)})
        self.assertEqual((report["analysis"], report["diagnostics"]), ("complete", []))
        self.assertEqual([f for f in report["findings"] if f["rule"] in ("WF010", "WF011")], [])
        inside = "      - uses: someorg/notify@v1\n        with:\n          run: ${{ inputs.run_id }}\n"
        report = scan({CALLER: caller(), CALLED: called(inside)})
        self.assertEqual((report["analysis"], report["diagnostics"]), ("complete", []))
        self.assertEqual([f for f in report["findings"] if f["rule"] in ("WF010", "WF011")], [])

    def test_a_variable_given_the_jobs_own_run_is_not_followed(self):
        # The nearest value of a variable is the one a step sees. A job that sets the workflow's
        # RUN_ID to its own run downloads what its own run uploaded, by script or by action.
        top = RUN.replace("permissions: {}\n", f"permissions: {{}}\nenv:\n  RUN_ID: {THE_RUN}\n")
        own = "    env:\n      RUN_ID: ${{ github.run_id }}\n"
        for name, steps in (("a script", '      - run: gh run download "$RUN_ID" -n report\n'),
                            ("the action", download("${{ env.RUN_ID }}"))):
            with self.subTest(download=name):
                self.assertEqual(wf010({WF: job(steps + RUNS_IT, keys=own, trigger=top)}), [])
                # Without the job's own value it is the triggering run's again.
                self.assertEqual(len(wf010({WF: job(steps + RUNS_IT, trigger=top)})), 1)

    def test_a_shell_variable_set_again_is_what_it_was_last_set_to(self):
        again = (f"      - run: |\n          RUN={THE_RUN}\n"
                 '          gh run view "$RUN" --json conclusion\n'
                 "          RUN=$GITHUB_RUN_ID\n"
                 '          gh run download "$RUN" -n report\n' + RUNS_IT)
        self.assertEqual(wf010({WF: job(again)}), [])
        # Set to something Remit can't read, it may still be the triggering run's id.
        unread = again.replace("RUN=$GITHUB_RUN_ID", 'RUN=$(./tools/pick-run.sh "$RUN")')
        self.assertEqual(only({WF: job(unread)})["after"]["kind"], "artifact")

    def test_a_download_from_the_current_run_that_only_mentions_the_id_is_quiet(self):
        env = f"    env:\n      TRIGGER: {THE_RUN}\n"
        named = ('      - run: gh run download "$GITHUB_RUN_ID" -n "preview-$TRIGGER"\n'
                 "      - run: bash preview/publish.sh\n")
        script = ("      - uses: actions/github-script@v8\n        with:\n          script: |\n"
                  "            core.notice(`Triggered by run ${process.env.TRIGGER}`);\n"
                  "            const { data: found } = await github.rest.actions.listWorkflowRunArtifacts({\n"
                  "              ...context.repo, run_id: context.runId });\n"
                  "            const { data } = await github.rest.actions.downloadArtifact({\n"
                  "              ...context.repo, artifact_id: found.artifacts[0].id, archive_format: 'zip' });\n"
                  "            require('fs').writeFileSync('report.zip', Buffer.from(data));\n"
                  "      - run: unzip report.zip -d report && bash report/run.sh\n")
        for name, steps in (("the artifact's name", named), ("a notice in github-script", script)):
            with self.subTest(mention=name):
                report = scan({WF: job(steps, keys=env)})
                self.assertEqual((report["analysis"], [f for f in report["findings"] if f["rule"] == "WF010"]),
                                 ("complete", []))
        # The same script asking for the triggering run's artifacts is reported.
        theirs = script.replace("run_id: context.runId", "run_id: process.env.TRIGGER")
        self.assertEqual(only({WF: job(theirs, keys=env)})["after"]["kind"], "artifact")
        # Only the run_id the script passes decides, not a variable named in its log.
        own = script.replace("run_id: context.runId", "run_id: runId").replace(
            "            const { data: found }", "            const { runId } = context;\n            const { data: found }")
        self.assertEqual(wf010({WF: job(own, keys=env)}), [])
        for name, given in (("a variable set from it", "const id = Number(process.env.TRIGGER);\n"),
                            ("a variable of the same name", "const run_id = process.env.TRIGGER;\n")):
            with self.subTest(run_id=name):
                passed = "run_id" if "run_id =" in given else "run_id: id"
                theirs = script.replace("run_id: context.runId", passed).replace(
                    "            const { data: found }", f"            {given}            const {{ data: found }}")
                self.assertEqual(only({WF: job(theirs, keys=env)})["after"]["kind"], "artifact")

    def test_a_run_a_command_picks_is_not_the_triggering_run(self):
        # The id inside $( ) picks another run: what the command prints is that run's id.
        env = f"    env:\n      RUN_ID: {THE_RUN}\n      GH_TOKEN: ${{{{ github.token }}}}\n"
        lookup = ('$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/build.yml/runs?branch=main" '
                  '--jq "[.workflow_runs[] | select(.id != $RUN_ID)][0].id")')
        steps = (f'      - run: |\n          PREVIOUS={lookup}\n          gh run download "$PREVIOUS" -n stats -D baseline\n'
                 "      - run: node baseline/compare.js\n")
        self.assertEqual(wf010({WF: job(steps, keys=env)}), [])
        # The id itself, beside the command, is the triggering run's.
        theirs = steps.replace(f"PREVIOUS={lookup}", "PREVIOUS=$RUN_ID")
        self.assertEqual(only({WF: job(theirs, keys=env)})["after"]["kind"], "artifact")

    def test_deleting_the_runs_artifacts_downloads_nothing(self):
        env = f"    env:\n      RUN_ID: {THE_RUN}\n      GH_TOKEN: ${{{{ github.token }}}}\n"
        listing = '$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$RUN_ID/artifacts" --jq \'.artifacts[].id\')'
        delete = ('curl -sS -X DELETE -H "Authorization: Bearer $GH_TOKEN" '
                  '"https://api.github.com/repos/$GITHUB_REPOSITORY/actions/artifacts/$id"')
        fetch = ('curl -sSL -H "Authorization: Bearer $GH_TOKEN" -o "$id.zip" '
                 '"https://api.github.com/repos/$GITHUB_REPOSITORY/actions/artifacts/$id/zip"')

        def loop(*commands):
            body = "".join(f"            {command}\n" for command in commands)
            return f"      - run: |\n          for id in {listing}; do\n{body}          done\n"
        self.assertEqual(wf010({WF: job(loop(delete), keys=env)}), [])
        # A command that deletes says nothing of the one beside it that downloads.
        for name, steps in (("on the next line", loop(fetch, delete) + "      - run: unzip -o '*.zip' && bash run.sh\n"),
                            ("on the same line", loop(f"{fetch} && {delete}")
                             + "      - run: unzip -o '*.zip' && bash run.sh\n")):
            with self.subTest(download=name):
                self.assertEqual(only({WF: job(steps, keys=env)})["after"]["kind"], "artifact")

    def test_a_variable_a_called_action_exports_replaces_the_steps_own(self):
        # env: on a uses: step is that step's alone. What the action writes to $GITHUB_ENV is what
        # the steps after it see: here the id of a run it looked up, not the triggering run's.
        lookup = ("gh run list --workflow nightly.yml --branch main --limit 1 --json databaseId "
                  "--jq '.[0].databaseId'")
        pick = ("name: Pick\nruns:\n  using: composite\n  steps:\n    - shell: bash\n"
                f'      run: echo "RUN_ID=$({lookup})" >> "$GITHUB_ENV"\n')
        after = '      - run: gh run download "$RUN_ID" -n baseline\n      - run: bash baseline/compare.sh\n'
        steps = f"      - uses: ./.github/actions/pick\n        env:\n          RUN_ID: {THE_RUN}\n" + after
        report = scan({WF: job(steps)}, others={".github/actions/pick/action.yml": pick})
        self.assertEqual((report["analysis"], [f for f in report["findings"] if f["rule"] == "WF010"]),
                         ("complete", []))
        # The same export made by a step of the job itself.
        own = (f'      - run: echo "RUN_ID=$({lookup})" >> "$GITHUB_ENV"\n'
               f"        env:\n          RUN_ID: {THE_RUN}\n" + after)
        self.assertEqual(wf010({WF: job(own)}), [])
        # An action that exports the id it was given keeps it the triggering run's.
        keep = pick.replace(f"$({lookup})", "$RUN_ID")
        self.assertEqual(only({WF: job(steps)}, others={".github/actions/pick/action.yml": keep})["after"]["kind"],
                         "artifact")

    def test_audit_reports_it_too(self):
        source = Snapshot("head", {CALLER: caller(), CALLED: called()})
        found = [f for f in audit(source)["findings"] if f["rule"] == "WF010"]
        self.assertEqual([(f["file"], f["job"]) for f in found], [(CALLED, "deploy")])


COVERAGE = ".github/workflows/coverage.yml"
OTHER = ".github/workflows/coverage-upload.yml"
UPLOAD = ("      - uses: someorg/coverage-upload@v2\n        with:\n          token: ${{ secrets.UPLOAD_TOKEN }}\n"
          "          files: DIR/lcov.info\n")
SEND = "      - uses: someorg/send@v1\n        with:\n          files: {directory}/lcov.info\n          flags: {flag}\n"
CHECKOUT = ("      - uses: actions/checkout@v6\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n"
            "UNSAFE      - run: make test\n")
MOVED = "it looks moved, not added. Compare the two jobs."


def upload(name, directory="${{ github.workspace }}/coverage", keys=""):
    """A job that downloads the triggering run's coverage report and uploads it with a secret."""
    return JOB.format(name=name, keys=keys, steps=download(path=directory) + UPLOAD.replace("DIR", directory))


def checkout(name, unsafe=False, keys=""):
    """A job that checks out and runs the pull request's commit."""
    steps = CHECKOUT.replace("UNSAFE", "          allow-unsafe-pr-checkout: true\n" if unsafe else "")
    return JOB.format(name=name, keys=keys, steps=steps)


class MovedJobsKeepWhatTheyBroughtIn(unittest.TestCase):
    """A job that is renamed, merged or moved to another file brings its download or checkout
    with it: WF010 stays, and says the content looks moved, as WF001, WF004 and WF009 do."""

    def test_jobs_merged_into_one_say_the_download_moved(self):
        # Each row of the new job's matrix is one of the removed jobs, step for step.
        base = {COVERAGE: RUN + "jobs:\n" + upload("upload-web", "${{ github.workspace }}/web")
                + upload("upload-api", "${{ github.workspace }}/api")}
        merged = upload("upload", "${{ github.workspace }}/${{ matrix.dir }}",
                        keys="    strategy:\n      matrix:\n        dir: [web, api]\n")
        head = {COVERAGE: RUN + "jobs:\n" + merged}
        found = only(head, base)
        self.assertEqual(found["movedFrom"], {"file": COVERAGE, "job": "upload-api"})
        self.assertTrue(found["message"].startswith(
            "Job upload runs on workflow_run and brings in pull request content (actions/download-artifact), "
            "as job upload-api and 1 other removed job did before this change: it looks moved, not added. "
            "Compare the jobs. The job has pull-requests: write; secrets: UPLOAD_TOKEN. "), found["message"])
        self.assertNotIn("now brings in", found["message"])
        # The rest of the finding is the one a new job gets: the severity, the evidence and so the
        # code scanning alert are the same, and what the job may do with the download is still said.
        new = only(head)
        self.assertNotIn("movedFrom", new)
        self.assertIn("runs on workflow_run and now brings in pull request content", new["message"])
        self.assertEqual((found["severity"], found["after"], found["line"]), ("high", new["after"], new["line"]))
        self.assertTrue(found["message"].endswith(new["message"].split(". The job has ", 1)[1]))
        self.assertEqual(fingerprint(found), fingerprint(new))

    def test_a_job_moved_to_another_file_names_the_file(self):
        build = JOB.format(name="build", keys="", steps="      - run: make\n")
        edited = "name: Upload coverage\n" + RUN + "jobs:\n" + upload("upload")
        for name, base, head in (
                ("the old file is deleted", {COVERAGE: RUN + "jobs:\n" + upload("upload")}, {OTHER: edited}),
                ("the old file keeps another job", {COVERAGE: RUN + "jobs:\n" + build + upload("upload")},
                 {COVERAGE: RUN + "jobs:\n" + build, OTHER: RUN + "jobs:\n" + upload("upload")})):
            with self.subTest(case=name):
                found = only(head, base)
                self.assertEqual(found["movedFrom"], {"file": COVERAGE, "job": "upload"})
                self.assertIn(f"as job upload in {COVERAGE} did before this change: {MOVED}", found["message"])
        # A file renamed without a change is compared with its old self, and stays quiet.
        self.assertEqual(wf010({OTHER: RUN + "jobs:\n" + upload("upload")},
                               {COVERAGE: RUN + "jobs:\n" + upload("upload")}), [])

    def test_a_job_of_the_same_name_is_preferred(self):
        base = {COVERAGE: RUN + "jobs:\n" + upload("alpha") + upload("upload")}
        head = {OTHER: RUN + "jobs:\n" + upload("upload")}
        self.assertEqual(only(head, base)["movedFrom"], {"file": COVERAGE, "job": "upload"})

    def test_a_checkout_moves_the_same_way(self):
        for unsafe in (False, True):
            with self.subTest(unsafe=unsafe):
                found = only({WF: TARGET + "jobs:\n" + checkout("test", unsafe)},
                             {WF: TARGET + "jobs:\n" + checkout("build", unsafe)})
                self.assertEqual(found["movedFrom"], {"file": WF, "job": "build"})
                self.assertIn("brings in pull request content (${{ github.event.pull_request.head.sha }}), as job "
                              f"build did before this change: {MOVED}", found["message"])
                self.assertEqual("allow-unsafe-pr-checkout: true" in found["message"], unsafe)
        # A checkout's inputs are compared in full: one that differs in any of them is not the
        # same step, so the job is reported as new, whichever way the opt-out changed.
        found = only({WF: TARGET + "jobs:\n" + checkout("test")},
                     {WF: TARGET + "jobs:\n" + checkout("build", unsafe=True)})
        self.assertNotIn("movedFrom", found)
        self.assertNotIn("allow-unsafe-pr-checkout", found["message"])

    def test_of_two_checkouts_of_one_commit_the_one_that_opts_out_is_reported(self):
        ref = "          ref: ${{ github.event.pull_request.head.sha }}\n"
        plain = "      - uses: actions/checkout@v6\n        with:\n" + ref + "          path: plain\n"
        opted = "      - uses: actions/checkout@v6\n        with:\n" + ref + "          allow-unsafe-pr-checkout: true\n"
        says = ("The checkout sets allow-unsafe-pr-checkout: true, opting out of actions/checkout's refusal to check "
                "out a fork's pull request in this trigger.")
        for name, steps, line in (("second", plain + opted, 13), ("first", opted + plain, 9)):
            with self.subTest(opts_out=name):
                found = only({WF: TARGET + "jobs:\n" + JOB.format(name="test", keys="", steps=steps + MAKE)})
                self.assertEqual(found["line"], line)
                self.assertIn(says, found["message"])
        # A job that already checked the commit out twice and now opts out on one of them.
        before = plain + plain.replace("path: plain", "path: second")
        found = only({WF: TARGET + "jobs:\n" + JOB.format(name="test", keys="", steps=plain + opted + MAKE)},
                     {WF: TARGET + "jobs:\n" + JOB.format(name="test", keys="", steps=before + MAKE)})
        self.assertEqual(found["line"], 13)
        self.assertIn(says.replace("The checkout sets", "The checkout now sets"), found["message"])
        # And one that opted out on one of them before is not reported again.
        self.assertEqual(wf010({WF: TARGET + "jobs:\n" + JOB.format(name="test", keys="", steps=plain + opted + MAKE)},
                               {WF: TARGET + "jobs:\n" + JOB.format(name="test", keys="", steps=opted + plain + MAKE)}),
                         [])
        # An opt-out that came from a variable is not the opt-out written out: not the same step.
        variable = checkout("build").replace(MAKE, "          allow-unsafe-pr-checkout: ${{ vars.ALLOW_UNSAFE }}\n" + MAKE)
        self.assertNotIn("movedFrom", only({WF: TARGET + "jobs:\n" + checkout("test", unsafe=True)},
                                           {WF: TARGET + "jobs:\n" + variable}))

    def test_a_download_the_removed_job_only_read_is_still_new(self):
        # The removed job kept the artifact as data, so it was never reported: running it is new.
        kept = JOB.format(name="comment", keys="",
                          steps=download(path=TEMP) + '      - run: cat "$RUNNER_TEMP/artifact/number"\n')
        runs = JOB.format(name="report", keys="", steps=download() + RUNS_IT)
        found = only({WF: RUN + "jobs:\n" + runs}, {WF: RUN + "jobs:\n" + kept})
        self.assertNotIn("movedFrom", found)
        self.assertIn("and now brings in pull request content", found["message"])

    def test_a_removed_job_that_waited_for_a_person_does_not_explain_one_that_does_not(self):
        label = "    if: contains(github.event.pull_request.labels.*.name, 'safe to test')\n"
        found = only({WF: TARGET + "jobs:\n" + checkout("test")},
                     {WF: TARGET + "jobs:\n" + checkout("build", keys=label)})
        self.assertNotIn("movedFrom", found)
        self.assertIn("and now brings in pull request content", found["message"])
        self.assertEqual(found["severity"], "high")
        # The other way round the new job is worded as the gated job it is.
        gated = only({WF: TARGET + "jobs:\n" + checkout("test", keys=label)},
                     {WF: TARGET + "jobs:\n" + checkout("build")})
        self.assertNotIn("movedFrom", gated)
        self.assertTrue(gated["message"].startswith("Gated: job test runs on pull_request_target and waits for "
                                                    "a label"), gated["message"])

    def test_a_removed_job_on_another_trigger_does_not_explain_it(self):
        # Under pull_request the checkout had no secrets or write token: under pull_request_target it does.
        unprivileged = {WF: "on: pull_request\npermissions: {}\njobs:\n" + checkout("build")}
        found = only({OTHER: TARGET + "jobs:\n" + checkout("build")}, unprivileged)
        self.assertNotIn("movedFrom", found)
        self.assertIn("and now brings in pull request content", found["message"])
        # Another privileged trigger is started by other people: not the same exposure either.
        fetch = ("      - uses: dawidd6/action-download-artifact@v6\n        with:\n          name: report\n"
                 + RUNS_IT)
        found = only({OTHER: job(fetch, trigger=TARGET)}, {WF: job(fetch)})
        self.assertNotIn("movedFrom", found)
        self.assertIn("and now brings in pull request content", found["message"])

    def test_a_source_added_on_the_way_is_not_called_moved(self):
        more = download() + ("      - uses: actions/checkout@v6\n        with:\n"
                             "          ref: ${{ github.event.workflow_run.head_sha }}\n          path: pr\n") + RUNS_IT
        found = only({WF: job(more, name="publish")}, {WF: job(download() + RUNS_IT)})
        self.assertNotIn("movedFrom", found)
        self.assertEqual(len(found["after"]["alsoBringsIn"]), 1)
        self.assertIn("and now brings in pull request content", found["message"])
        # Opting out of actions/checkout's refusal on the way is new as well.
        found = only({WF: TARGET + "jobs:\n" + checkout("test", unsafe=True)},
                     {WF: TARGET + "jobs:\n" + checkout("build")})
        self.assertNotIn("movedFrom", found)
        self.assertIn("and now brings in pull request content", found["message"])

    def test_content_that_meets_more_access_is_new(self):
        # The download moved, but into a job that can do more with what it runs: that meeting is new.
        def uploads(name, permissions="    permissions:\n      pull-requests: write\n", secret="UPLOAD_TOKEN"):
            return (f"  {name}:\n    runs-on: ubuntu-latest\n{permissions}    steps:\n" + download() + RUNS_IT
                    + f"      - run: ./upload.sh\n        env:\n          TOKEN: ${{{{ secrets.{secret} }}}}\n")
        base = {WF: RUN + "jobs:\n" + uploads("upload")}
        for name, new in (
                ("another write scope", uploads("publish", "    permissions:\n      pull-requests: write\n"
                                                           "      contents: write\n")),
                ("an identity token", uploads("publish", "    permissions:\n      pull-requests: write\n"
                                                         "      id-token: write\n")),
                ("another secret", uploads("publish", secret="DEPLOY_KEY")),
                ("every secret", uploads("publish").replace("secrets.UPLOAD_TOKEN", "toJSON(secrets)"))):
            with self.subTest(gained=name):
                found = only({WF: RUN + "jobs:\n" + new}, base)
                self.assertNotIn("movedFrom", found)
                self.assertIn("and now brings in pull request content", found["message"])
        # With the same access, or less, it is the same job under another name.
        for name, new in (("the same", uploads("publish")),
                          ("less", uploads("publish", "    permissions:\n      pull-requests: read\n")),
                          ("none declared", uploads("publish", ""))):
            with self.subTest(access=name):
                self.assertEqual(only({WF: RUN + "jobs:\n" + new}, base)["movedFrom"], {"file": WF, "job": "upload"})
        # A read scope the removed job lacked is more, too: each scope is compared on its own.
        other = uploads("publish", "    permissions:\n      security-events: read\n")
        self.assertNotIn("movedFrom", only({WF: RUN + "jobs:\n" + other}, base))

    def test_two_jobs_merged_do_not_hide_what_only_one_of_them_had(self):
        # One removed job ran the artifact with a read-only token, the other held the write token
        # and the secret. Merged, pull request content reaches both for the first time.
        reads = ("  check:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: read\n    steps:\n"
                 + download() + RUNS_IT)
        writes = ("  release:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: write\n    steps:\n"
                  "      - run: ./release.sh\n        env:\n          TOKEN: ${{ secrets.RELEASE_TOKEN }}\n")
        both = ("  release:\n    runs-on: ubuntu-latest\n    permissions:\n      contents: write\n    steps:\n"
                + download() + RUNS_IT
                + "      - run: ./release.sh\n        env:\n          TOKEN: ${{ secrets.RELEASE_TOKEN }}\n")
        merged = {WF: RUN + "jobs:\n" + both.replace("  release:", "  check-and-release:")}
        found = only(merged, {WF: RUN + "jobs:\n" + reads + writes})
        self.assertNotIn("movedFrom", found)
        self.assertIn("and now brings in pull request content", found["message"])
        self.assertIn("The job has contents: write; secrets: RELEASE_TOKEN.", found["message"])

    def test_a_default_token_is_compared_as_what_it_may_be(self):
        # The repository's default token can't be seen: it is the same on both sides, and no
        # narrower than contents: read and packages: read.
        unseen = RUN.replace("permissions: {}\n", "")

        def runs(name, permissions=""):
            return f"  {name}:\n    runs-on: ubuntu-latest\n{permissions}    steps:\n" + download() + RUNS_IT
        default = {WF: unseen + "jobs:\n" + runs("report")}
        for name, new, moved in (
                ("the default again", runs("publish"), True),
                ("no more than any default", runs("publish", "    permissions:\n      contents: read\n"), True),
                ("a write scope", runs("publish", "    permissions:\n      contents: write\n"), False),
                ("a read scope no default is sure to have",
                 runs("publish", "    permissions:\n      security-events: read\n"), False)):
            with self.subTest(new=name):
                self.assertEqual("movedFrom" in only({WF: unseen + "jobs:\n" + new}, default), moved)
        # From a declared token to the default one: it may be wider.
        declared = {WF: unseen + "jobs:\n" + runs("report", "    permissions:\n      pull-requests: write\n")}
        self.assertNotIn("movedFrom", only({WF: unseen + "jobs:\n" + runs("publish")}, declared))

    def test_a_job_that_ran_only_for_merged_pull_requests_does_not_explain_one_that_runs_for_any(self):
        branch = ("      - uses: actions/checkout@v6\n        with:\n"
                  "          ref: ${{ github.event.pull_request.head.ref }}\n      - run: make docs\n")
        merged = "    if: github.event.pull_request.merged == true\n"
        base = {WF: TARGET + "jobs:\n" + JOB.format(name="docs", keys=merged, steps=branch)}
        found = only({WF: TARGET + "jobs:\n" + JOB.format(name="publish", keys="", steps=branch)}, base)
        self.assertNotIn("movedFrom", found)
        self.assertIn("and now brings in pull request content", found["message"])
        # Renamed with its condition, it is reported as it was before this fix.
        kept = only({WF: TARGET + "jobs:\n" + JOB.format(name="publish", keys=merged, steps=branch)}, base)
        self.assertNotIn("movedFrom", kept)

    def test_each_row_of_a_matrix_is_one_of_the_removed_jobs_or_the_job_is_new(self):
        def old(name, directory, flag, more=""):
            return JOB.format(name=name, keys="", steps=download(path=directory) + SEND.format(
                directory=directory, flag=flag) + more)

        def merged(rows, steps=None, keys="", name="upload"):
            steps = steps or download(path="${{ matrix.dir }}") + SEND.format(
                directory="${{ matrix.dir }}", flag="${{ matrix.flag }}")
            return RUN + "jobs:\n" + JOB.format(name=name, keys=f"    strategy:\n      matrix:\n{rows}" + keys,
                                                steps=steps)
        rows = ("        include:\n          - dir: web\n            flag: unit\n"
                "          - dir: api\n            flag: unit\n")
        base = {COVERAGE: RUN + "jobs:\n" + old("upload-web", "web", "unit") + old("upload-api", "api", "unit")}
        self.assertEqual(only({COVERAGE: merged(rows)}, base)["movedFrom"], {"file": COVERAGE, "job": "upload-api"})
        # The same rows written as one list of values, the flag written out.
        listed = merged("        dir: [web, api]\n", download(path="${{ matrix.dir }}") + SEND.format(
            directory="${{ matrix.dir }}", flag="unit"))
        self.assertIn("movedFrom", only({COVERAGE: listed}, base))
        more = SEND.format(directory="${{ matrix.dir }}", flag="${{ matrix.also }}").replace(
            "      - uses:", "      - if: ${{ matrix.also != '' }}\n        uses:")
        optional = download(path="${{ matrix.dir }}") + SEND.format(
            directory="${{ matrix.dir }}", flag="${{ matrix.flag }}") + more
        also = rows.replace("            flag: unit\n", "            flag: unit\n            also: e2e\n", 1)
        for name, head, moved in (
                ("a row no removed job ran", merged(rows + "          - dir: docs\n            flag: unit\n"), False),
                ("a row that sends another flag", merged(rows.replace("flag: unit", "flag: nightly", 1)), False),
                ("a step added for every row", merged(rows, download(path="${{ matrix.dir }}") + SEND.format(
                    directory="${{ matrix.dir }}", flag="${{ matrix.flag }}") + "      - run: ./tools/extra.sh\n"), False),
                ("a step no row runs", merged(rows, optional), True),
                ("a step one row runs, which no removed job ran", merged(also, optional), False),
                ("a value the row decides with more than a field's name", merged(rows, download(
                    path="${{ matrix.dir }}") + SEND.format(directory="${{ matrix.dir }}",
                                                            flag="${{ matrix.flag || 'unit' }}")), False),
                ("rows that can't be read", merged("        include: ${{ fromJSON(vars.ROWS) }}\n"), False)):
            with self.subTest(head=name):
                self.assertEqual("movedFrom" in only({COVERAGE: head}, base), moved)
        # The step that one row runs is the step a removed job ran: every row is explained again.
        had = {COVERAGE: RUN + "jobs:\n" + old("upload-web", "web", "unit", SEND.format(directory="web", flag="e2e"))
               + old("upload-api", "api", "unit")}
        self.assertIn("movedFrom", only({COVERAGE: merged(also, optional)}, had))
        # A matrix job under another name is the same job only with the same rows, whatever it
        # reads from them: a value that depends on the row is compared row by row.
        reads = download(path="${{ matrix.dir }}") + SEND.format(directory="${{ matrix.dir }}",
                                                                 flag="${{ matrix.flag || 'unit' }}")
        before = {COVERAGE: merged(rows, reads)}
        self.assertEqual(only({COVERAGE: merged(rows, reads, name="send")}, before)["movedFrom"],
                         {"file": COVERAGE, "job": "upload"})
        other = rows.replace("flag: unit", "flag: nightly", 1)
        self.assertNotIn("movedFrom", only({COVERAGE: merged(other, reads, name="send")}, before))
        unread = "        include: ${{ fromJSON(vars.ROWS) }}\n"
        self.assertIn("movedFrom", only({COVERAGE: merged(unread, name="send")}, {COVERAGE: merged(unread)}))
        self.assertNotIn("movedFrom", only({COVERAGE: merged(unread.replace("ROWS", "OTHER_ROWS"), name="send")},
                                           {COVERAGE: merged(unread)}))
        # A row's place among the rows is not one of its values: a step that only the first row
        # runs runs in another row when the rows are listed in another order.
        first = SEND.format(directory="${{ matrix.dir }}", flag="${{ matrix.flag }}").replace(
            "      - uses:", "      - if: strategy.job-index == 0\n        uses:")
        placed = download(path="${{ matrix.dir }}") + first
        swapped = ("        include:\n          - dir: api\n            flag: unit\n"
                   "          - dir: web\n            flag: unit\n")
        ordered = {COVERAGE: merged(rows, placed)}
        self.assertIn("movedFrom", only({COVERAGE: merged(rows, placed, name="send")}, ordered))
        self.assertNotIn("movedFrom", only({COVERAGE: merged(swapped, placed, name="send")}, ordered))
        # The whole row, read at once or in a local action the job uses, depends on the row too.
        added = rows + "          - dir: docs\n            flag: unit\n"
        action = ("name: Send\nruns:\n  using: composite\n  steps:\n    - shell: bash\n"
                  "      run: ./tools/send.sh ${{ matrix.flag }}\n")
        uses = "      - uses: ./.github/actions/fetch\n"
        for name, steps in (("toJSON(matrix)", download() + "      - run: ./tools/send.sh '${{ toJSON(matrix) }}'\n"),
                            ("a local action", download() + uses)):
            with self.subTest(reads=name):
                before = {COVERAGE: merged(rows, steps)}
                self.assertIn("movedFrom", only({COVERAGE: merged(rows, steps, name="send")}, before,
                                                {ACTION: action}, {ACTION: action}))
                self.assertNotIn("movedFrom", only({COVERAGE: merged(added, steps, name="send")}, before,
                                                   {ACTION: action}, {ACTION: action}))
        # One matrix job split into a job for each of its rows: each is the row it was.
        split = wf010(base, {COVERAGE: merged(rows)})
        self.assertEqual([(f["job"], f["movedFrom"]["job"]) for f in split],
                         [("upload-api", "upload"), ("upload-web", "upload")])

    def test_how_the_job_starts_is_compared(self):
        steps = download() + RUNS_IT

        def renamed(keys="", trigger=RUN, others="", name="publish"):
            return {WF: trigger + "jobs:\n" + others + JOB.format(name=name, keys=keys, steps=steps)}
        base = renamed(name="report")
        self.assertEqual(only(renamed(), base)["movedFrom"], {"file": WF, "job": "report"})
        for name, head in (
                ("a self-hosted runner", {WF: renamed()[WF].replace("runs-on: ubuntu-latest",
                                                                    "runs-on: [self-hosted, linux]")}),
                ("a container", renamed("    container: node:22\n")),
                ("a service", renamed("    services:\n      cache:\n        image: redis:8\n")),
                ("a variable for every step", renamed("    env:\n      NODE_OPTIONS: --require ./report/hook.js\n")),
                ("a variable for every job", renamed(trigger=RUN + "env:\n  NODE_OPTIONS: --require ./report/hook.js\n")),
                ("another directory for its scripts",
                 renamed("    defaults:\n      run:\n        working-directory: report\n")),
                ("more workflows that start it", renamed(trigger=RUN.replace("[Build]", "[Build, Nightly]")))):
            with self.subTest(gained=name):
                found = only(head, base)
                self.assertNotIn("movedFrom", found)
                self.assertIn("and now brings in pull request content", found["message"])
        # The activity types a pull_request_target runs on are part of its trigger.
        labeled = "on:\n  pull_request_target:\n    types: [labeled, unlabeled]\npermissions: {}\n"
        was = {WF: labeled + "jobs:\n" + checkout("build")}
        self.assertIn("movedFrom", only({WF: labeled + "jobs:\n" + checkout("test")}, was))
        report = scan({WF: TARGET + "jobs:\n" + checkout("test")}, was)
        self.assertNotIn("movedFrom", next(f for f in report["findings"] if f["rule"] == "WF010"))
        self.assertIn("WF003", [f["rule"] for f in report["findings"]])

    def test_the_jobs_condition_and_the_jobs_it_waits_for_are_compared(self):
        steps = download() + RUNS_IT
        bot = "    if: github.event.workflow_run.actor.login == 'release-bot'\n"

        def one(name, keys=""):
            return JOB.format(name=name, keys=keys, steps=steps)
        base = {WF: RUN + "jobs:\n" + one("report", bot)}
        self.assertIn("movedFrom", only({WF: RUN + "jobs:\n" + one("publish", bot)}, base))
        for name, keys in (("dropped", ""), ("changed", bot.replace("release-bot", "anyone"))):
            with self.subTest(condition=name):
                self.assertNotIn("movedFrom", only({WF: RUN + "jobs:\n" + one("publish", keys)}, base))
        # A job that waited for another job starts later, or not at all, than one that waits for none.
        approve = ("  approve:\n    runs-on: ubuntu-latest\n    environment: external\n    steps:\n"
                   "      - run: 'true'\n")
        waits = "    needs: approve\n"
        base = {WF: RUN + "jobs:\n" + approve + one("report", waits)}
        self.assertIn("movedFrom", only({WF: RUN + "jobs:\n" + approve + one("publish", waits)}, base))
        for name, head in (
                ("it waits for none", RUN + "jobs:\n" + one("publish")),
                ("the job it waits for no longer waits for an approval",
                 RUN + "jobs:\n" + approve.replace("    environment: external\n", "") + one("publish", waits))):
            with self.subTest(now=name):
                self.assertNotIn("movedFrom", only({WF: head}, base))
        # So is what the job it waits for runs from the repository.
        find = ("  find:\n    runs-on: ubuntu-latest\n    outputs:\n      ok: ${{ steps.find.outputs.ok }}\n"
                "    steps:\n      - id: find\n        uses: ./.github/actions/find\n")
        action = ("name: Find\noutputs:\n  ok:\n    value: ${{ steps.check.outputs.ok }}\nruns:\n  using: composite\n"
                  '  steps:\n    - id: check\n      shell: bash\n      run: ./tools/check.sh >> "$GITHUB_OUTPUT"\n')
        path = ".github/actions/find/action.yml"
        base = {WF: RUN + "jobs:\n" + find + one("report", "    needs: find\n")}
        head = {WF: RUN + "jobs:\n" + find + one("publish", "    needs: find\n")}
        self.assertIn("movedFrom", only(head, base, {path: action}, {path: action}))
        edited = action.replace("./tools/check.sh", "echo ok=true")
        self.assertNotIn("movedFrom", only(head, base, {path: edited}, {path: action}))

    def test_steps_are_compared_one_by_one(self):
        send = "      - uses: someorg/comment@v2\n        with:\n          path: report/comment.md\n"
        steps = download() + send

        def one(name, steps=steps):
            return {WF: RUN + "jobs:\n" + JOB.format(name=name, keys="", steps=steps)}
        base = one("report")
        self.assertIn("movedFrom", only(one("publish"), base))
        # What a step is called is not what it does.
        named = steps.replace("      - uses: someorg/comment@v2\n",
                              "      - name: Comment\n        id: comment\n        uses: someorg/comment@v2\n")
        self.assertIn("movedFrom", only(one("publish", named), base))
        for name, head in (
                ("another step after it", steps + "      - run: echo done\n"),
                ("a step before it", "      - run: echo start\n" + steps),
                ("a script in place of the action", download() + RUNS_IT),
                ("another input", steps + "          header: preview\n"),
                ("another version of the action", steps.replace("comment@v2", "comment@v3")),
                ("a variable for the action", steps + "        env:\n          DEBUG: '1'\n"),
                ("a failure that no longer stops the job", steps + "        continue-on-error: true\n"),
                ("another place for the download", download(path="site") + send),
                ("another run", download("${{ github.event.workflow_run.id || inputs.run }}") + send),
                ("the steps in another order", send + download())):
            with self.subTest(change=name):
                self.assertNotIn("movedFrom", only(one("publish", head), base))
        # Which of the run's artifacts is downloaded is not compared: each is the pull request's.
        self.assertIn("movedFrom", only(one("publish", steps.replace("name: report", "name: preview")), base))
        # A script is compared as text: one more command is another script.
        base = one("report", download() + RUNS_IT)
        longer = download() + "      - run: |\n          bash report/run.sh\n          bash report/publish.sh\n"
        self.assertNotIn("movedFrom", only(one("publish", longer), base))
        self.assertIn("movedFrom", only(one("publish", download() + "      - run: |\n          bash report/run.sh\n"),
                                        base))

    def test_when_a_step_runs_is_compared(self):
        ok = "        if: steps.find.outputs.ok == 'true'\n"
        event = "        if: github.event.workflow_run.event != 'pull_request'\n"

        def one(name, runs="", fetch="", find="find"):
            steps = (f'      - id: {find}\n        run: ./tools/find.sh >> "$GITHUB_OUTPUT"\n'
                     + download().replace("        with:\n", fetch + "        with:\n") + RUNS_IT + runs)
            return {WF: RUN + "jobs:\n" + JOB.format(name=name, keys="", steps=steps)}
        for name, old, new, moved in (
                ("no conditions", one("report"), one("publish"), True),
                ("the same condition on the script", one("report", ok), one("publish", ok), True),
                ("the condition dropped from the script", one("report", ok), one("publish"), False),
                ("a condition added to the script", one("report"), one("publish", ok), False),
                ("the step it reads under another id", one("report", ok),
                 one("publish", ok.replace("steps.find.", "steps.look."), find="look"), True),
                ("another output of the step", one("report", ok), one("publish", ok.replace("outputs.ok", "outputs.any")),
                 False),
                ("another value", one("report", ok), one("publish", ok.replace("'true'", "'false'")), False),
                ("the comparison turned round", one("report", ok), one("publish", ok.replace("==", "!=")), False),
                ("true, which is no condition", one("report"), one("publish", "        if: true\n"), True),
                ("success(), which is no condition", one("report"), one("publish", "        if: ${{ success() }}\n"), True),
                ("always()", one("report"), one("publish", "        if: always()\n"), False),
                ("the same condition written another way", one("report", event),
                 one("publish", "        if: ${{github.event.workflow_run.event!='pull_request'}}\n"), True),
                ("the condition dropped from the download", one("report", fetch=event), one("publish"), False),
                ("the same condition on the download", one("report", fetch=event), one("publish", fetch=event), True)):
            with self.subTest(condition=name):
                self.assertEqual("movedFrom" in only(new, old), moved)
        # A step that stops the job for everyone else is a step like any other.
        guard = "      - if: github.actor != 'release-bot'\n        run: exit 1\n"

        def guarded(name, guard=guard):
            return {WF: RUN + "jobs:\n" + JOB.format(name=name, keys="", steps=guard + download() + RUNS_IT)}
        base = guarded("report")
        self.assertIn("movedFrom", only(guarded("publish"), base))
        for name, head in (("dropped", guarded("publish", "")),
                           ("never run", guarded("publish", guard.replace("github.actor != 'release-bot'", "false"))),
                           ("run for no one", guarded("publish", guard.replace("!= 'release-bot'", "== 'nobody'")))):
            with self.subTest(guard=name):
                self.assertNotIn("movedFrom", only(head, base))

    def test_a_call_of_a_reusable_workflow_moves_only_as_the_same_call(self):
        narrow = ".github/workflows/publish-read.yml"

        def call(name, uses=CALLED, more=""):
            return (RUN + f"jobs:\n  {name}:\n    permissions:\n      actions: read\n      deployments: write\n"
                    f"    uses: ./{uses}\n    with:\n      run_id: {THE_RUN}\n" + more)
        files = {CALLED: called(), narrow: called().replace("  publish:\n", "  publish:\n    permissions:\n"
                                                            "      contents: read\n")}
        found = only({CALLER: call("new"), **files}, {CALLER: call("old"), **files})
        self.assertEqual(found["movedFrom"], {"file": CALLER, "job": "old"})
        self.assertIn(f"(actions/download-artifact) through {CALLED}, as job old did before this change: {MOVED}",
                      found["message"])
        for name, head, base in (
                ("it called a workflow whose job had a narrower token",
                 {CALLER: call("new"), **files}, {CALLER: call("old", narrow), **files}),
                ("it passes its secrets on now",
                 {CALLER: call("new", more="    secrets: inherit\n"), **files}, {CALLER: call("old"), **files}),
                ("it passes another input",
                 {CALLER: call("new").replace(THE_RUN, "${{ github.event.workflow_run.id || inputs.run }}"), **files},
                 {CALLER: call("old"), **files}),
                ("the called workflow changed",
                 {CALLER: call("new"), CALLED: called().replace("publish.sh site", "publish.sh site --force")},
                 {CALLER: call("old"), CALLED: called()})):
            with self.subTest(change=name):
                self.assertNotIn("movedFrom", only(head, base))

    def test_a_job_that_stays_is_not_merged_with_one_that_moved(self):
        # Job old becomes new, and job report, which stays, starts to use the same local action.
        # Both are reported at the action's download: one as moved, the other as new, apart.
        action = ("name: Fetch\nruns:\n  using: composite\n  steps:\n" + download(indent="    ")
                  + "    - run: bash report/run.sh\n      shell: bash\n")
        uses = "      - uses: ./.github/actions/fetch\n"
        quiet = JOB.format(name="report", keys="", steps="      - run: echo nothing downloaded here\n")
        base = {WF: RUN + "jobs:\n" + JOB.format(name="old", keys="", steps=uses) + quiet}
        head = {WF: RUN + "jobs:\n" + JOB.format(name="new", keys="", steps=uses)
                + JOB.format(name="report", keys="", steps=uses)}
        found = wf010(head, base, {ACTION: action}, {ACTION: action})
        self.assertEqual([(f["job"], f.get("movedFrom"), "jobs" in f) for f in found],
                         [("new", {"file": WF, "job": "old"}, False), ("report", None, False)])
        self.assertIn("and now brings in pull request content", found[1]["message"])
        # Two jobs that are both new still share one finding.
        both = wf010(head, None, {ACTION: action})
        self.assertEqual([[entry["job"] for entry in f["jobs"]] for f in both], [["new", "report"]])
        # The action itself changed on the way: what the job runs is not what the removed job ran.
        moved = {WF: RUN + "jobs:\n" + JOB.format(name="new", keys="", steps=uses) + quiet}
        edited = action.replace("bash report/run.sh", "bash report/run.sh --all")
        self.assertNotIn("movedFrom", only(moved, base, {ACTION: edited}, {ACTION: action}))
        # And when the action can't be read as it was, nothing says it is the same.
        self.assertNotIn("movedFrom", only(moved, base, {ACTION: action}))

    def test_local_code_that_is_not_compared_is_not_moved(self):
        # A JavaScript action's code, a file a composite action runs from its own directory, an
        # action chosen by an expression: none is compared, so none says the job is the same.
        uses = "      - uses: ./.github/actions/fetch\n"
        base = {WF: RUN + "jobs:\n" + JOB.format(name="old", keys="", steps=download() + uses)}
        head = {WF: RUN + "jobs:\n" + JOB.format(name="new", keys="", steps=download() + uses)}
        composite = "name: Run\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: RUN\n"
        for name, action in (("a JavaScript action", "name: Run\nruns:\n  using: node24\n  main: index.js\n"),
                             ("a Docker action", "name: Run\nruns:\n  using: docker\n  image: Dockerfile\n"),
                             ("a file from the action's directory", composite.replace("RUN", '"$GITHUB_ACTION_PATH/run.sh"')),
                             ("the same through the expression",
                              composite.replace("RUN", "${{ github.action_path }}/run.sh"))):
            with self.subTest(action=name):
                self.assertNotIn("movedFrom", only(head, base, {ACTION: action}, {ACTION: action}))
        # A composite action that runs only what its action.yml says is compared, and moves.
        same = composite.replace("RUN", "bash report/run.sh")
        self.assertIn("movedFrom", only(head, base, {ACTION: same}, {ACTION: same}))
        chosen = "      - uses: ./.github/actions/${{ matrix.kind }}\n"
        keys = "    strategy:\n      matrix:\n        kind: [fetch]\n"
        base = {WF: RUN + "jobs:\n" + JOB.format(name="old", keys=keys, steps=download() + chosen)}
        head = {WF: RUN + "jobs:\n" + JOB.format(name="new", keys=keys, steps=download() + chosen)}
        self.assertNotIn("movedFrom", only(head, base, {ACTION: same}, {ACTION: same}))

    def test_a_job_that_reads_its_own_name_is_not_moved(self):
        # github.job and github.workflow are not the same under another name or in another file.
        def one(name, check, path=WF, title="Report", script="bash report/run.sh"):
            steps = download() + f"      - if: {check}\n        run: {script}\n"
            return {path: f"name: {title}\n" + RUN + "jobs:\n" + JOB.format(name=name, keys="", steps=steps)}
        named = 'bash report/run.sh "$GITHUB_JOB"'
        for name, head, base in (
                ("the job's id", one("publish", "github.job == 'publish'"), one("report", "github.job == 'publish'")),
                ("the job's id in a script", one("publish", "true", script=named), one("report", "true", script=named)),
                ("the workflow's name", one("report", "github.workflow == 'Release'", COVERAGE, "Release"),
                 one("report", "github.workflow == 'Release'"))):
            with self.subTest(read=name):
                self.assertNotIn("movedFrom", only(head, base))
        # A job that reads neither moves.
        self.assertIn("movedFrom", only(one("publish", "github.actor != 'release-bot'"),
                                        one("report", "github.actor != 'release-bot'")))

    def test_steps_named_by_id_are_compared_by_place(self):
        # Two ids swapped: the step that reads steps.title now reads what the other step wrote.
        def one(name, first, second):
            steps = (download(path="pr")
                     + f'      - id: {first}\n        run: echo "value=$(cat pr/title)" >> "$GITHUB_OUTPUT"\n'
                     + f'      - id: {second}\n        run: echo "value=docs" >> "$GITHUB_OUTPUT"\n'
                     + "      - uses: someorg/comment@v2\n        with:\n          body: ${{ steps.title.outputs.value }}\n")
            return {WF: RUN + "jobs:\n" + JOB.format(name=name, keys="", steps=steps)}
        base = one("report", "title", "fixed")
        self.assertNotIn("movedFrom", only(one("publish", "fixed", "title"), base))
        self.assertIn("movedFrom", only(one("publish", "title", "fixed"), base))
        # The same steps under other ids, each read where it was: the same job.
        renamed = one("publish", "heading", "fixed")
        renamed[WF] = renamed[WF].replace("steps.title.", "steps['heading'].")
        self.assertIn("movedFrom", only(renamed, base))

    def test_a_job_that_stays_is_reported_as_before(self):
        # Same job, same download: quiet. A download added to a job that stays: new, not moved.
        same = {WF: job(download() + RUNS_IT)}
        self.assertEqual(wf010(same, {WF: job(download() + RUNS_IT).replace("ubuntu-latest", "ubuntu-24.04")}), [])
        base = {WF: RUN + "jobs:\n" + JOB.format(name="report", keys="", steps="      - run: echo ok\n")
                + upload("upload")}
        found = only({WF: job(download() + RUNS_IT)}, base)
        self.assertNotIn("movedFrom", found)


class WhatIsLeftOfAStepsCondition(unittest.TestCase):
    """Two steps run in the same cases when what is left of their conditions, once a row of the
    matrix has decided what it can, is the same text."""
    ROW = {"matrix.file": "lcov.info", "matrix.extra": "", "matrix.lenient": True, "matrix.dir": "cov", "matrix.n": 2}
    ABSENT = {"matrix.extra"}
    PLAIN = remaining(None)

    def left(self, condition, positions=None):
        return remaining(condition, self.ROW, self.ABSENT, positions)

    def test_no_condition_is_success(self):
        for condition in (None, "", True, "true", "${{ true }}", "success()", "${{ success() }}", "matrix.n == 2",
                          "matrix.file != ''", "!matrix.extra", "contains(matrix.dir, 'co')",
                          "(matrix.extra || 'x') == 'x'"):
            with self.subTest(condition=condition):
                self.assertEqual(self.left(condition), self.PLAIN)
        self.assertNotIn(self.PLAIN, (ALWAYS, NEVER))

    def test_a_step_that_cant_run_is_never(self):
        for condition in (False, "false", "matrix.extra != ''", "matrix.file == ''", "startsWith(matrix.dir, 'x')",
                          "always() && false", "github.actor == 'x' && matrix.extra != ''",
                          "steps.fetch.outcome == 'success' && matrix.extra != '' && hashFiles(matrix.extra) != ''"):
            with self.subTest(condition=condition):
                self.assertEqual(self.left(condition), NEVER)

    def test_status_functions_are_kept(self):
        self.assertEqual(self.left("true || failure()"), ALWAYS)
        distinct = {self.left(condition) for condition in ("always()", "failure()", "cancelled()", "!cancelled()",
                                                           "success()", "always() && github.actor == 'x'")}
        self.assertEqual(len(distinct), 6)
        self.assertEqual(self.left("always() && true"), self.left("always()"))

    def test_what_the_row_decides_is_worked_out(self):
        simple = "steps.fetch.outcome == 'success'"
        for condition in (
                simple + " && matrix.file != ''",
                simple + " && matrix.file != '' && (!matrix.extra || hashFiles(matrix.extra) != '')",
                "(" + simple + ") && true",
                "${{ " + simple + " }}",
                "success() && " + simple):
            with self.subTest(condition=condition):
                self.assertEqual(self.left(condition), self.left(simple))
        # A part the row leaves open stays, with the row's values in it.
        lenient = simple + " && (!matrix.lenient || hashFiles(format('{0}/**/{1}', matrix.dir, matrix.file)) != '')"
        self.assertEqual(self.left(lenient), self.left(simple + " && hashFiles('cov/**/lcov.info') != ''"))
        self.assertNotEqual(self.left(lenient), self.left(simple + " && hashFiles('cov/**/other.info') != ''"))
        self.assertNotEqual(self.left(lenient), self.left(simple))

    def test_conditions_that_differ_stay_different(self):
        conditions = ("github.actor == 'a'", "github.actor != 'a'", "!(github.actor == 'a')", "github.actor == 'b'",
                      "github.triggering_actor == 'a'", "github.actor == 'a' && github.ref == 'b'",
                      "github.actor == 'a' || github.ref == 'b'", "github.ref == 'b' && github.actor == 'a'",
                      "steps.fetch.outputs.ok == 'true'", "steps.fetch.outputs.any == 'true'",
                      "steps.other.outputs.ok == 'true'", "matrix.n == '2'", "matrix.extra == null",
                      "toJSON(matrix.extra) == 'null'", "toJSON('') == 'null'", "matrix.rows[0] == 'a'",
                      "matrix['dir'] == 'cov'", "a ==", "${{ a }} && ${{ b }}", 3)
        left = [self.left(condition) for condition in conditions]
        self.assertEqual(len(set(left)), len(conditions))
        for text in left:
            self.assertNotIn(text, (ALWAYS, NEVER, self.PLAIN))
        # Brackets and spacing are not differences.
        self.assertEqual(self.left("(github.actor == 'a' && (github.ref == 'b' && true))"),
                         self.left("github.actor=='a'&&github.ref=='b'"))

    def test_a_step_is_named_by_its_place(self):
        first = self.left("steps.fetch.outputs.ok == 'true'", {"fetch": 0})
        self.assertEqual(self.left("STEPS.Look.outputs.ok == 'true'", {"look": 0}), first)
        self.assertNotEqual(self.left("steps.look.outputs.ok == 'true'", {"look": 1}), first)
        self.assertNotEqual(self.left("steps.looks.outputs.ok == 'true'", {"look": 0}), first)
        # A step the job doesn't have keeps its name.
        self.assertNotEqual(self.left("steps.gone.outputs.ok == 'true'", {"look": 0}), first)


class ARowOfTheMatrix(unittest.TestCase):
    def test_rows_and_what_a_row_sees(self):
        matrix = {"strategy": {"matrix": {"Dir": ["web", "api"], "include": [{"Dir": "web", "strict": True, "n": 2}]}}}
        rows = matrix_rows(matrix)
        self.assertEqual(rows, [{"dir": "web", "strict": True, "n": 2}, {"dir": "api"}])
        step = {"run": "send ${{ matrix.dir }} ${{matrix.STRICT}} ${{ matrix.n }} ${{ matrix.dir || 'x' }}",
                "with": {"flags": ["${{ matrix.dir }}"], "count": 3}}
        self.assertEqual(in_row(step, rows[0]), {"run": "send web true 2 ${{ matrix.dir || 'x' }}",
                                                 "with": {"flags": ["web"], "count": 3}})
        # A field the row lacks is empty, as GitHub renders it.
        self.assertEqual(in_row(step, rows[1])["run"], "send api   ${{ matrix.dir || 'x' }}")
        # A field that holds a list is left as written.
        self.assertEqual(in_row("${{ matrix.all }}", {"all": ["a", "b"]}), "${{ matrix.all }}")
        for unread in ({}, {"strategy": {"matrix": "${{ fromJSON(vars.ROWS) }}"}},
                       {"strategy": {"matrix": {"include": "${{ fromJSON(vars.ROWS) }}"}}}):
            with self.subTest(job=unread):
                self.assertIsNone(matrix_rows(unread))


PULL_REQUESTS = "${{ toJSON(github.event.workflow_run.pull_requests) }}"
THE_LIST = "github.event.workflow_run.pull_requests"
LISTED = f"      - env:\n          PULL_REQUESTS: {PULL_REQUESTS}\n"
CHECKOUT_DEFAULT = "      - uses: actions/checkout@v6\n"
MAKE = "      - run: make test\n"
FETCHES = '          git fetch origin "$SHA"\n          git checkout FETCH_HEAD\n'


def unknown_field(shown, source=THE_LIST):
    return (f"A value read from {source} selects what a step brings in ({shown}), but whether it is a pull "
            "request's head or its base can't be told.")


def untraced(shown):
    return (f"{THE_LIST} is read whole in this workflow, and a step brings in something that is neither a fixed "
            f"value nor a value followed from it ({shown}), so whether it is a pull request's head can't be told.")


def checkout_of(ref):
    return f"      - uses: actions/checkout@v6\n        with:\n          ref: {ref}\n"


def output_of(filter_, name="sha"):
    """A step with the id pr that writes one value read out of the list with jq as an output."""
    return (f"      - id: pr\n        env:\n          PULL_REQUESTS: {PULL_REQUESTS}\n"
            f"        run: echo \"{name}=$(jq -r '{filter_}' <<< \"$PULL_REQUESTS\")\" >> \"$GITHUB_OUTPUT\"\n")


def reads(filter_, name="SHA"):
    """A step that reads one value out of the list with jq, then fetches and checks it out."""
    return (CHECKOUT_DEFAULT + LISTED + f"        run: |\n          {name}=$(jq -r '{filter_}' <<< \"$PULL_REQUESTS\")\n"
            + FETCHES.replace("$SHA", f"${name}") + MAKE)


class TheRunsPullRequestsAreKnownContent(unittest.TestCase):
    """github.event.workflow_run.pull_requests holds each pull request's id, number and URL and
    the branch, commit and repository of its head and of its base. Handed whole to a step it is
    data: the analysis stays complete. A value read from its head is followed like
    github.event.workflow_run.head_sha. Any other value read from it is not reported, and
    makes the analysis incomplete when it selects what a step brings in: it may be the base."""

    def quiet(self, report):
        self.assertEqual((report["analysis"], report["diagnostics"]), ("complete", []))
        self.assertEqual([f for f in report["findings"] if f["rule"] in ("WF010", "WF011")], [])

    def unresolved(self, report, *reasons):
        self.assertEqual(report["analysis"], "incomplete")
        self.assertEqual([d["reason"] for d in report["diagnostics"]], list(reasons))
        self.assertEqual([f for f in report["findings"] if f["rule"] in ("WF010", "WF011")], [])

    def test_handing_the_list_to_a_step_is_complete(self):
        action = ("name: Find\ninputs:\n  pull-requests:\n    required: true\nruns:\n  using: composite\n  steps:\n"
                  "    - shell: bash\n      env:\n        PULL_REQUESTS: ${{ inputs.pull-requests }}\n"
                  "      run: jq length <<< \"$PULL_REQUESTS\"\n")
        for name, steps in (
                ("a script file", LISTED + "          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}\n"
                                           "        run: ./.github/scripts/find-pull-request.sh\n"),
                ("a script file, the first entry", LISTED.replace(PULL_REQUESTS, "${{ toJSON(" + THE_LIST + "[0]) }}")
                 + "        run: bash ./.github/scripts/find-pull-request.sh\n"),
                ("jq", LISTED + "        run: gh pr comment \"$(jq -r '.[0].number' <<< \"$PULL_REQUESTS\")\" --body ok\n"),
                ("a test for one", "      - env:\n          HAS_PR: ${{ " + THE_LIST + "[0] != null }}\n"
                                   '        run: test "$HAS_PR" = true && echo found\n'),
                ("an action's environment", "      - uses: someorg/find-pull-request@v1\n" + LISTED.replace("- env", "  env")),
                ("github-script", "      - uses: actions/github-script@v8\n" + LISTED.replace("- env", "  env")
                 + "        with:\n          script: |\n"
                   "            const found = JSON.parse(process.env.PULL_REQUESTS || '[]');\n"
                   "            core.setOutput('number', found.length ? String(found[0].number) : '');\n"),
                ("the job's environment", LISTED + "        run: echo \"PULL_REQUESTS=$PULL_REQUESTS\" >> \"$GITHUB_ENV\"\n"),
                ("a file", LISTED + '        run: echo "$PULL_REQUESTS" > pull-requests.json\n'),
                ("a local action's input", f"      - uses: ./.github/actions/find\n        with:\n"
                                           f"          pull-requests: {PULL_REQUESTS}\n")):
            with self.subTest(use=name):
                self.quiet(scan({WF: job(steps)}, others={".github/actions/find/action.yml": action}))
                # The job's own checkout of the workflow's commit beside it changes nothing.
                self.quiet(scan({WF: job(CHECKOUT_DEFAULT + steps + MAKE)},
                                others={".github/actions/find/action.yml": action}))

    def test_a_value_read_from_the_head_is_followed(self):
        whole = (f"      - id: pr\n        env:\n          PULL_REQUESTS: {PULL_REQUESTS}\n"
                 '        run: echo "prs=$PULL_REQUESTS" >> "$GITHUB_OUTPUT"\n'
                 "      - env:\n          PRS: ${{ steps.pr.outputs.prs }}\n        run: |\n"
                 "          SHA=$(jq -r '.[0].head.sha' <<< \"$PRS\")\n" + FETCHES)
        exported = (LISTED + "        run: echo \"SHA=$(jq -r '.[0].head.sha' <<< \"$PULL_REQUESTS\")\" >> \"$GITHUB_ENV\"\n"
                    "      - run: |\n" + FETCHES)
        script = ("      - uses: actions/github-script@v8\n" + LISTED.replace("- env", "  env")
                  + "        with:\n          script: |\n"
                    "            const found = JSON.parse(process.env.PULL_REQUESTS);\n"
                    "            await exec.exec('git', ['fetch', 'origin', found[0].head.sha]);\n"
                    "            await exec.exec('git', ['checkout', 'FETCH_HEAD']);\n")
        for name, steps, kind, ref in (
                ("in the script that is given the list", reads(".[0].head.sha"), "script",
                 f'git fetch origin "$SHA" (from {THE_LIST}: head.sha)'),
                ("written with brackets", reads('.[0]["head"]["sha"]'), "script",
                 f'git fetch origin "$SHA" (from {THE_LIST}: head.sha)'),
                ("its branch", reads(".[0].head.ref", "BRANCH"), "script",
                 f'git fetch origin "$BRANCH" (from {THE_LIST}: head)'),
                ("in a later step, from an output", CHECKOUT_DEFAULT + whole + MAKE, "script",
                 f'git fetch origin "$SHA" (from {THE_LIST}: head.sha)'),
                ("as an output given to actions/checkout",
                 output_of(".[0].head.sha") + checkout_of("${{ steps.pr.outputs.sha }}") + MAKE,
                 "checkout", "${{ steps.pr.outputs.sha }} (from " + THE_LIST + ": head.sha)"),
                ("through $GITHUB_ENV", CHECKOUT_DEFAULT + exported + MAKE, "script",
                 f'git fetch origin "$SHA" (from {THE_LIST}: head.sha)'),
                ("named in the expression", checkout_of("${{ " + THE_LIST + "[0].head.sha }}") + MAKE, "checkout",
                 "${{ " + THE_LIST + "[0].head.sha }} (from " + THE_LIST + ".*.head.sha)")):
            with self.subTest(read=name):
                report = scan({WF: job(steps)})
                self.assertEqual((report["analysis"], report["diagnostics"]), ("complete", []))
                found = [f for f in report["findings"] if f["rule"] == "WF010"]
                self.assertEqual([(f["severity"], f["after"]["kind"], f["after"]["ref"]) for f in found],
                                 [("high", kind, ref)])
        with self.subTest(read="in github-script"):
            found = only({WF: job(CHECKOUT_DEFAULT + script + MAKE)})
            self.assertEqual((found["severity"], found["after"]["kind"]), ("high", "script"))
        # The pull request's number is not its head, but gh pr checkout brings the head in by it.
        number = (CHECKOUT_DEFAULT + output_of(".[0].number", "n")
                  + "      - env:\n          GH_TOKEN: ${{ github.token }}\n"
                    '        run: gh pr checkout "${{ steps.pr.outputs.n }}"\n' + MAKE)
        report = scan({WF: job(number)})
        self.assertEqual((report["analysis"], [f["after"]["ref"] for f in report["findings"] if f["rule"] == "WF010"]),
                         ("complete", ['gh pr checkout "${{ steps.pr.outputs.n }}"']))

    def test_a_value_that_may_be_the_base_is_not_reported(self):
        for name, steps, shown in (
                ("the base's commit", reads(".[0].base.sha"), 'git fetch origin "$SHA"'),
                ("the base's branch", reads(".[0].base.ref", "BASE"), 'git fetch origin "$BASE"'),
                ("a field that is not named", reads('.[0] | to_entries[4].value.sha'), 'git fetch origin "$SHA"'),
                ("the base of the entry whose head is named",
                 reads('.[] | select(.head.ref == "release") | .base.sha'), 'git fetch origin "$SHA"'),
                ("the base's commit as an output",
                 output_of(".[0].base.sha") + checkout_of("${{ steps.pr.outputs.sha }}") + MAKE,
                 "${{ steps.pr.outputs.sha }}"),
                ("the list itself", checkout_of(PULL_REQUESTS) + MAKE, PULL_REQUESTS)):
            with self.subTest(read=name):
                self.unresolved(scan({WF: job(steps)}), unknown_field(shown))
        # Named in an expression, the base is known to be the base: nothing to follow.
        self.quiet(scan({WF: job(checkout_of("${{ " + THE_LIST + "[0].base.sha }}") + MAKE)}))
        # Both ends read apart: the head is followed, the base beside it changes nothing.
        both = (CHECKOUT_DEFAULT + LISTED + "        run: |\n"
                "          BASE=$(jq -r '.[0].base.sha' <<< \"$PULL_REQUESTS\")\n"
                "          SHA=$(jq -r '.[0].head.sha' <<< \"$PULL_REQUESTS\")\n" + FETCHES
                + '          git diff --stat "$BASE" HEAD\n' + MAKE)
        self.assertEqual(only({WF: job(both)})["after"]["ref"], f'git fetch origin "$SHA" (from {THE_LIST}: head.sha)')

    def test_a_checkout_remit_cant_trace_beside_the_list_is_incomplete(self):
        # A value can leave the list in ways that are not followed: a pipe into a loop, a file, an
        # output written by a group of commands or by a script file. Where the workflow reads the
        # list whole, a checkout of anything but a fixed value may be of a commit taken from it.
        loop = (CHECKOUT_DEFAULT + LISTED + "        run: |\n"
                "          echo \"$PULL_REQUESTS\" | jq -r '.[].head.sha' | while read -r sha; do\n"
                '            git fetch origin "$sha"\n            git checkout FETCH_HEAD\n          done\n' + MAKE)
        file = (CHECKOUT_DEFAULT + LISTED + "        run: |\n          echo \"$PULL_REQUESTS\" > pull-requests.json\n"
                "          SHA=$(jq -r '.[0].head.sha' pull-requests.json)\n" + FETCHES + MAKE)
        group = (f"      - id: pr\n        env:\n          PULL_REQUESTS: {PULL_REQUESTS}\n        run: |\n          {{\n"
                 "            echo \"number=$(jq -r '.[0].number' <<< \"$PULL_REQUESTS\")\"\n"
                 "            echo \"sha=$(jq -r '.[0].head.sha' <<< \"$PULL_REQUESTS\")\"\n"
                 '          } >> "$GITHUB_OUTPUT"\n')
        for name, steps, shown in (
                ("a pipe into a loop", loop, 'git fetch origin "$sha"'),
                ("a file", file, 'git fetch origin "$SHA"'),
                ("a group of commands", group + checkout_of("${{ steps.pr.outputs.sha }}") + MAKE,
                 "${{ steps.pr.outputs.sha }}"),
                ("another repository", group + CHECKOUT_DEFAULT.rstrip("\n") + "\n        with:\n"
                 "          repository: ${{ steps.pr.outputs.repository }}\n" + MAKE,
                 "${{ steps.pr.outputs.repository }}")):
            with self.subTest(through=name):
                self.unresolved(scan({WF: job(steps)}), untraced(shown))
        # In another job of the workflow.
        two = (RUN + "jobs:\n" + JOB.format(name="find", keys="    outputs:\n      sha: ${{ steps.pr.outputs.sha }}\n",
                                            steps=group)
               + JOB.format(name="test", keys="    needs: find\n",
                            steps=checkout_of("${{ needs.find.outputs.sha }}") + MAKE))
        report = scan({WF: two})
        self.unresolved(report, untraced("${{ needs.find.outputs.sha }}"))
        self.assertEqual(report["diagnostics"][0]["job"], "test")
        # In a local action the job calls, whose script file writes the output.
        action = ("name: Find\noutputs:\n  sha:\n    value: ${{ steps.pr.outputs.sha }}\nruns:\n  using: composite\n"
                  f"  steps:\n    - id: pr\n      shell: bash\n      env:\n        PULL_REQUESTS: {PULL_REQUESTS}\n"
                  '      run: "$GITHUB_ACTION_PATH/find.sh"\n')
        path = ".github/actions/find/action.yml"
        calls = "      - id: find\n        uses: ./.github/actions/find\n"
        self.unresolved(scan({WF: job(calls + checkout_of("${{ steps.find.outputs.sha }}") + MAKE)}, others={path: action}),
                        untraced("${{ steps.find.outputs.sha }}"))
        # What is fixed is not taken from the list: the workflow's own commit, a branch by name.
        for name, steps in (("the default checkout", group + CHECKOUT_DEFAULT + MAKE),
                            ("a branch by name", group + checkout_of("main") + MAKE),
                            ("the run's own commit", group + checkout_of("${{ github.sha }}") + MAKE),
                            ("a branch by name in a script", CHECKOUT_DEFAULT + group
                             + "      - run: git fetch origin main && git checkout origin/main\n" + MAKE),
                            ("the action, then the default checkout", calls + CHECKOUT_DEFAULT + MAKE)):
            with self.subTest(fixed=name):
                self.quiet(scan({WF: job(steps)}, others={path: action}))
        # And without the list, a checkout by an output is what it was before: not followed.
        named = group.replace(PULL_REQUESTS, "'[]'")
        self.quiet(scan({WF: job(named + checkout_of("${{ steps.pr.outputs.sha }}") + MAKE)}))

    def test_a_download_or_an_install_remit_cant_trace_beside_the_list_is_incomplete(self):
        raw = 'curl -sSfL "https://raw.githubusercontent.com/$GITHUB_REPOSITORY/$sha/ci/check.sh" | bash'
        loop = (CHECKOUT_DEFAULT + LISTED + "        run: |\n"
                "          jq -r '.[].head.sha' <<< \"$PULL_REQUESTS\" | while read -r sha; do\n"
                f"            {raw}\n          done\n")
        install = 'pip install "git+https://github.com/$GITHUB_REPOSITORY@$(cat sha.txt)"'
        file = (LISTED + "        run: jq -r '.[0].head.sha' <<< \"$PULL_REQUESTS\" > sha.txt\n"
                f"      - run: {install}\n")
        for name, steps, shown in (("a script piped to a shell", loop, raw), ("a package install", file, install)):
            with self.subTest(through=name):
                self.unresolved(scan({WF: job(steps)}), untraced(shown))
        # From a URL that is a fixed value, it is not taken from the list.
        for name, line in (("a script", "curl -sSfL https://example.com/install.sh | bash"),
                           ("the repository's branch", 'curl -sSfL "https://raw.githubusercontent.com/'
                                                       '$GITHUB_REPOSITORY/main/ci/check.sh" | bash'),
                           ("a package at a tag", 'pip install "git+https://github.com/someorg/tool@v1.2"')):
            with self.subTest(fixed=name):
                self.quiet(scan({WF: job(CHECKOUT_DEFAULT + LISTED + f"        run: {line}\n")}))

    def test_a_line_that_cant_be_told_does_not_hide_a_later_one_that_can(self):
        # The pull request's head fetched after a line that may fetch the base, or something
        # Remit can't trace: the head is what 1.4.7 reported, and still is.
        head = '          git fetch origin "${{ github.event.workflow_run.head_sha }}"\n'
        for name, first in (("a value that may be the base",
                             LISTED + "        run: |\n          BASE=$(jq -r '.[0].base.sha' <<< \"$PULL_REQUESTS\")\n"
                                      '          git fetch origin "$BASE"\n'),
                            ("a file", output_of(".[0].number", "n") + "      - run: |\n"
                                       '          git fetch origin "$(cat .github/base-ref)"\n')):
            with self.subTest(first=name):
                report = scan({WF: job(CHECKOUT_DEFAULT + first + head + "          git checkout FETCH_HEAD\n" + MAKE)})
                self.assertEqual(report["analysis"], "complete")
                found = [f for f in report["findings"] if f["rule"] == "WF010"]
                self.assertEqual([(f["severity"], f["after"]["ref"]) for f in found],
                                 [("high", " ".join(head.split()))])

    def test_the_list_written_into_a_script_names_no_pull_request(self):
        # github-script given the list in its script, not its env: what it reads from it decides.
        def script(ref):
            return ("      - uses: actions/github-script@v8\n        with:\n          script: |\n"
                    f"            const found = {PULL_REQUESTS};\n"
                    "            const { data } = await github.rest.repos.downloadTarballArchive({\n"
                    f"              ...context.repo, ref: {ref} }});\n"
                    "            require('fs').writeFileSync('source.tgz', Buffer.from(data));\n"
                    "      - run: tar xzf source.tgz && make -C source test\n")
        self.unresolved(scan({WF: job(script("found[0].base.ref"))}), unknown_field("downloadTarballArchive"))
        found = only({WF: job(script("found[0].head.sha"))})
        self.assertEqual((found["severity"], found["after"]["kind"]), ("high", "script"))

    def test_content_read_from_the_list_comes_after_content_named(self):
        # 1.4.7 reported the download and could not tell the list's head: the download leads
        # the finding, as before, and the head read from the list is listed after it.
        fetch = (LISTED + "        run: git fetch origin \"$(jq -r '.[0].head.sha' <<< \"$PULL_REQUESTS\")\""
                          " && git checkout FETCH_HEAD\n")
        alone = only({WF: job(download() + RUNS_IT)})
        found = only({WF: job(fetch + download() + RUNS_IT)})
        self.assertEqual((found["after"]["kind"], found["line"]), ("artifact", alone["line"] + 3))
        self.assertEqual([entry["kind"] for entry in found["after"]["alsoBringsIn"]], ["script"])
        # The fetch is three lines above the download, so the lines differ; the alert does not.
        self.assertEqual(fingerprint(found), fingerprint(alone))
        # Named in the expression, the head leads as it always did.
        named = '      - run: git fetch origin "${{ github.event.workflow_run.head_sha }}" && git checkout FETCH_HEAD\n'
        self.assertEqual(only({WF: job(named + download() + RUNS_IT)})["line"], 12)

    def test_a_test_of_the_list_is_not_a_value_from_it(self):
        steps = (CHECKOUT_DEFAULT + "      - env:\n          HAS_PR: ${{ " + THE_LIST + "[0] != null }}\n"
                 "        run: |\n"
                 '          if [ "$HAS_PR" = "true" ]; then git fetch origin main && git checkout origin/main; fi\n' + MAKE)
        self.quiet(scan({WF: job(steps)}))
        for condition in (THE_LIST + "[0] != null", "!" + THE_LIST + "[0]",
                          "contains(toJSON(" + THE_LIST + "), 'release')"):
            with self.subTest(condition=condition):
                gated = CHECKOUT_DEFAULT + "      - if: ${{ " + condition + " }}\n        run: make test\n"
                self.quiet(scan({WF: job(gated)}))

    def test_an_entry_chosen_by_a_computed_index_is_incomplete(self):
        matrix = "    strategy:\n      matrix:\n        index: [0, 1]\n"
        for end in ("head.sha", "base.sha"):
            with self.subTest(end=end):
                steps = checkout_of("${{ " + THE_LIST + "[matrix.index]." + end + " }}") + MAKE
                self.unresolved(scan({WF: job(steps, keys=matrix)}),
                                f"Event data reaches action actions/checkout@v6, but {THE_LIST} is indexed by a "
                                "computed value, so whether it is pull request content can't be told.")

    def test_given_to_an_action_it_is_still_incomplete(self):
        steps = f"      - uses: someorg/find-pull-request@v1\n        with:\n          pull-requests: {PULL_REQUESTS}\n"
        self.unresolved(scan({WF: job(steps)}),
                        "Action someorg/find-pull-request@v1 is given pull request content "
                        f"({THE_LIST}) in its pull-requests input, and what it does with it can't be seen.")

    def test_the_run_and_the_event_used_whole_are_still_incomplete(self):
        for whole in ("github.event.workflow_run", "github.event", "github.event.workflow_run.head_commit"):
            with self.subTest(whole=whole):
                steps = (f"      - env:\n          EVENT: ${{{{ toJSON({whole}) }}}}\n"
                         "        run: ./.github/scripts/find-pull-request.sh\n")
                report = scan({WF: job(steps)})
                self.assertEqual(report["analysis"], "incomplete")
                self.assertIn(f"{whole} is used whole", report["diagnostics"][0]["reason"])


if __name__ == "__main__":
    unittest.main()
