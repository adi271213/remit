"""Precision fixes from the 50-repository blind sweep, and the real catches they must keep.

Each false positive the sweep found has a test that it is now quiet, and each rule that made it
quiet has tests that the dangerous shapes next to it still fire: an artifact extracted over a
checkout (facebook/react, primer/react), a fork's pull request fetched and built
(StarRocks/starrocks), and gates that anyone can satisfy.
"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.conditions import excludes_events, excludes_pull_request_runs
from remit.scan import audit
from remit.shell import without_comments
from remit.sources import Snapshot

WF = ".github/workflows/target.yml"


def report(text, **others):
    files = {WF: text, **{f".github/workflows/{name}.yml": body for name, body in others.items()}}
    return audit(Snapshot("test", files))


def findings(text, **others):
    return [(f["rule"], f["job"]) for f in report(text, **others)["findings"]]


def workflow_run(steps, *, condition="github.event.workflow_run.conclusion == 'success'", upstream="CI",
                 permissions="contents: write"):
    return (f"on:\n  workflow_run:\n    workflows: [{upstream}]\n    types: [completed]\n"
            f"permissions: {{{permissions}}}\njobs:\n  publish:\n    if: {condition}\n"
            f"    runs-on: ubuntu-latest\n    steps:\n{steps}")


def target(steps, *, condition=None, types=None):
    on = "on: pull_request_target\n" if types is None else f"on:\n  pull_request_target:\n    types: {types}\n"
    gate = f"    if: {condition}\n" if condition else ""
    return (f"{on}permissions: {{contents: write}}\njobs:\n  build:\n{gate}"
            f"    runs-on: ubuntu-latest\n    steps:\n{steps}")


DOWNLOAD = ("      - uses: actions/download-artifact@v4\n        with:\n          name: pr\n{path}"
            "          run-id: ${{{{ github.event.workflow_run.id }}}}\n"
            "          github-token: ${{{{ secrets.GITHUB_TOKEN }}}}\n")


def download(path=None):
    return DOWNLOAD.format(path=f"          path: {path}\n" if path is not None else "")


CHECKOUT = "      - uses: actions/checkout@v4\n"
HEAD_CHECKOUT = ("      - uses: actions/checkout@v4\n        with:\n"
                 "          ref: ${{ github.event.pull_request.head.sha }}\n      - run: npm ci && npm test\n")
PUSH_ONLY = "name: CI\non:\n  push:\n    branches: [main]\n  workflow_dispatch:\njobs:\n  b:\n    runs-on: x\n" \
            "    steps:\n      - run: make\n"


class ArtifactDestinations(unittest.TestCase):
    """Fix 2: an artifact is data only when it lands apart from the job's code and nothing runs it."""

    def assert_fires(self, steps, **kwargs):
        self.assertIn(("WF010", "publish"), findings(workflow_run(steps, **kwargs)), steps)

    def assert_quiet(self, steps, **kwargs):
        self.assertEqual([], findings(workflow_run(steps, **kwargs)), steps)

    # The real catches: the workspace, the checkout, extraction over it.
    def test_react_default_path_over_checkout_still_fires(self):
        self.assert_fires(CHECKOUT + download() + "      - run: node ./scripts/release/publish.js\n")

    def test_default_path_without_checkout_still_fires(self):
        self.assert_fires(download() + "      - run: cat pr/number\n")

    def test_dot_path_still_fires(self):
        self.assert_fires(CHECKOUT + download(".") + "      - run: jq . pr.json\n")

    def test_workspace_expression_path_still_fires(self):
        self.assert_fires(CHECKOUT + download("${{ github.workspace }}") + "      - run: jq . pr.json\n")

    def test_subdirectory_of_a_root_checkout_still_fires(self):
        self.assert_fires(CHECKOUT + download("scripts/ci") + "      - run: jq . scripts/ci/pr.json\n")

    def test_primer_unzip_over_head_checkout_still_fires(self):
        steps = ("      - uses: actions/checkout@v4\n        with:\n"
                 "          ref: ${{ github.event.workflow_run.head_branch }}\n"
                 "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                 "            const fs = require('fs');\n"
                 "            for (const artifact of artifacts) {\n"
                 "              const download = await github.rest.actions.downloadArtifact({\n"
                 "                artifact_id: artifact.id, run_id: ${{ github.event.workflow_run.id }} });\n"
                 "              fs.writeFileSync(`${{ github.workspace }}/${artifact.name}.zip`,\n"
                 "                               Buffer.from(download.data));\n"
                 "            }\n"
                 "      - run: for f in *.zip; do unzip -o \"$f\"; done\n"
                 "      - uses: stefanzweifel/git-auto-commit-action@v5\n")
        result = report(workflow_run(steps))["findings"]
        self.assertEqual([("WF010", "publish")], [(f["rule"], f["job"]) for f in result], result)
        self.assertEqual("high", result[0]["severity"])
        self.assertEqual(["artifact"], [s["kind"] for s in result[0]["after"]["alsoBringsIn"]])

    def test_zip_extracted_into_the_workspace_still_fires(self):
        steps = ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                 "            const download = await github.rest.actions.downloadArtifact({\n"
                 "              artifact_id: 1, run_id: ${{ github.event.workflow_run.id }} });\n"
                 "            require('fs').writeFileSync('${{ github.workspace }}/pr.zip',\n"
                 "                                         Buffer.from(download.data));\n"
                 "      - run: unzip -o pr.zip\n")
        self.assert_fires(steps)

    def test_runner_temp_artifact_that_is_run_still_fires(self):
        for command in ("bash $RUNNER_TEMP/pr/run.sh", "source ${{ runner.temp }}/pr/env.sh",
                        "node \"$RUNNER_TEMP/pr/index.js\"", "chmod +x $RUNNER_TEMP/pr/tool",
                        "cd $RUNNER_TEMP/pr && ./configure", "cat $RUNNER_TEMP/pr/script | bash",
                        "cp -r $RUNNER_TEMP/pr/. .", "unzip -o $RUNNER_TEMP/pr/a.zip",
                        "tar xf $RUNNER_TEMP/pr/a.tar", "eval \"$(cat $RUNNER_TEMP/pr/env)\"",
                        "python3 $RUNNER_TEMP/pr/x.py", "cat $RUNNER_TEMP/pr/x | sudo bash",
                        "cat $RUNNER_TEMP/pr/list | xargs -I{} sh -c '{}'", "sed -f $RUNNER_TEMP/pr/s.sed in",
                        "awk -f $RUNNER_TEMP/pr/p.awk in", "python3 - < $RUNNER_TEMP/pr/x.py",
                        "sh -c \"$(cat $RUNNER_TEMP/pr/cmd)\"", "source <(cat $RUNNER_TEMP/pr/env)",
                        "echo \"X=$(cat $RUNNER_TEMP/pr/v)\" >> $GITHUB_ENV",
                        "echo \"$RUNNER_TEMP/pr/bin\" >> \"$GITHUB_PATH\"",
                        "env FOO=1 timeout 60 bash $RUNNER_TEMP/pr/run.sh"):
            with self.subTest(command=command):
                self.assert_fires(CHECKOUT + download("${{ runner.temp }}/pr") + f"      - run: {command}\n")

    def test_artifact_named_through_env_that_is_run_still_fires(self):
        steps = (download("${{ runner.temp }}/pr")
                 + "      - env:\n          DIR: ${{ runner.temp }}/pr\n        run: bash \"$DIR/run.sh\"\n")
        self.assert_fires(steps)

    def test_artifact_value_passed_to_a_later_script_still_fires(self):
        steps = (download("${{ runner.temp }}/pr")
                 + "      - id: read\n        run: echo \"title=$(cat $RUNNER_TEMP/pr/title)\" >> $GITHUB_OUTPUT\n"
                 + "      - run: echo \"${{ steps.read.outputs.title }}\"\n")
        self.assert_fires(steps)
        steps = (download("${{ runner.temp }}/pr")
                 + "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                 "            const fs = require('fs');\n"
                 "            core.exportVariable('NODE_OPTIONS', fs.readFileSync(process.env.RUNNER_TEMP + '/pr/o'));\n")
        self.assert_fires(steps)

    def test_local_action_from_the_artifact_still_fires(self):
        self.assert_fires(download("pr") + "      - uses: ./pr/action\n")

    def test_build_tool_after_a_workspace_subdirectory_still_fires(self):
        self.assert_fires(download("pr") + "      - run: npm ci\n")

    def test_github_script_requiring_the_artifact_still_fires(self):
        steps = (download("pr") + "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                 "            const run = require('./pr/index.js');\n            await run();\n")
        self.assert_fires(steps)

    # The sweep's false positives: data that stays data.
    def test_runner_temp_read_with_jq_is_quiet(self):
        self.assert_quiet(CHECKOUT + download("${{ runner.temp }}/pr")
                          + "      - run: echo \"n=$(jq -r .number $RUNNER_TEMP/pr/event.json)\" >> $GITHUB_OUTPUT\n")

    def test_literal_environment_write_is_quiet(self):
        steps = (download("pr") + "      - run: |\n          if [ -e pr/index.html ]; then\n"
                 "            aws s3 sync pr s3://bucket/pr\n            echo \"UPLOADED=1\" >> \"${GITHUB_ENV}\"\n"
                 "          fi\n")
        self.assert_quiet(steps)

    def test_runner_temp_docker_load_is_quiet(self):
        self.assert_quiet(CHECKOUT + download("${{ runner.temp }}/preview")
                          + "      - run: |\n          loaded=$(zstd -dc \"$RUNNER_TEMP/preview/i.tar.zst\" | docker load)\n"
                            "          echo \"$loaded\"\n")

    def test_base_script_reading_the_artifact_is_quiet(self):
        self.assert_quiet(CHECKOUT + download("${{ runner.temp }}/pr")
                          + "      - run: node scripts/render.js \"$RUNNER_TEMP/pr/report.json\"\n")

    def test_subdirectory_without_checkout_read_as_text_is_quiet(self):
        steps = (download("pr-automation")
                 + "      - run: |\n          pr_number=\"$(< pr-automation/pr-number.txt)\"\n"
                   "          [[ \"$pr_number\" =~ ^[0-9]+$ ]] || exit 1\n"
                   "          gh api \"repos/o/r/pulls/${pr_number}\" > pr.json\n")
        self.assert_quiet(steps)

    def test_primer_pull_request_number_job_is_quiet(self):
        steps = ("      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                 "            const fs = require('fs');\n"
                 "            const download = await github.rest.actions.downloadArtifact({\n"
                 "              artifact_id: 1, run_id: ${{ github.event.workflow_run.id }} });\n"
                 "            fs.writeFileSync('${{github.workspace}}/PR.zip', Buffer.from(download.data));\n"
                 "      - run: |\n          mkdir PR\n          unzip PR.zip -d PR\n"
                 "      - uses: actions/github-script@v7\n        with:\n          script: |\n"
                 "            const fs = require('fs');\n"
                 "            const number = parseInt(fs.readFileSync('./PR/number', 'utf8'), 10);\n"
                 "            core.setOutput('number', number);\n")
        self.assert_quiet(steps)

    def test_curl_download_into_a_subdirectory_synced_to_s3_is_quiet(self):
        steps = ("      - env:\n          RUN_ID: ${{ github.event.workflow_run.id }}\n        run: |\n"
                 "          mkdir docs\n          cd docs\n"
                 "          # gh run download \"${RUN_ID}\" --name docs\n"
                 "          url=$(gh api \"/repos/o/r/actions/runs/$RUN_ID/artifacts\" --jq '.[0].archive_download_url')\n"
                 "          curl -L --output artifact.zip \"$url\"\n          unzip -q artifact.zip\n"
                 "          rm artifact.zip\n"
                 "      - run: aws s3 sync docs s3://bucket/docs\n")
        self.assert_quiet(steps)


class TrustedGates(unittest.TestCase):
    """Fix 3: conditions that rule out a fork's pull request, and none that anyone can meet."""

    def test_contains_fromjson_of_trusted_events_is_quiet(self):
        condition = "contains(fromJSON('[\"push\", \"workflow_dispatch\"]'), github.event.workflow_run.event)"
        self.assertEqual([], findings(workflow_run(CHECKOUT + download(), condition=condition, upstream="Other")))

    def test_contains_fromjson_with_a_pull_request_event_still_fires(self):
        for events in ('["push", "pull_request"]', '["push", "pull_request_target"]', '["workflow_run"]'):
            with self.subTest(events=events):
                condition = f"contains(fromJSON('{events}'), github.event.workflow_run.event)"
                self.assertTrue(findings(workflow_run(CHECKOUT + download(), condition=condition, upstream="Other")))

    def test_negated_contains_fromjson_still_fires(self):
        condition = "${{ !contains(fromJSON('[\"push\"]'), github.event.workflow_run.event) }}"
        self.assertTrue(findings(workflow_run(CHECKOUT + download(), condition=condition, upstream="Other")))

    def test_same_repository_gates_are_quiet(self):
        for condition in ("github.event.workflow_run.head_repository.full_name == github.repository",
                          "github.repository == github.event.workflow_run.head_repository.full_name",
                          "github.event.workflow_run.head_repository.id == github.event.repository.id",
                          "github.event.workflow_run.pull_requests[0].head.repo.id == github.event.repository.id",
                          "github.event.workflow_run.head_repository.fork == false",
                          "!github.event.workflow_run.head_repository.fork"):
            with self.subTest(condition=condition):
                self.assertTrue(excludes_pull_request_runs(condition, "workflow_run"))
                self.assertEqual([], findings(workflow_run(CHECKOUT + download(), condition=condition,
                                                           upstream="Other")))

    def test_pull_request_target_same_repository_gate_is_quiet(self):
        for condition in ("github.event.pull_request.head.repo.full_name == github.repository",
                          "github.event.pull_request.head.repo.id == github.event.repository.id",
                          "github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name",
                          "github.event.pull_request.head.repo.fork == false"):
            with self.subTest(condition=condition):
                self.assertEqual([], findings(target(HEAD_CHECKOUT, condition=condition)))

    def test_fork_only_and_disjunction_gates_still_fire(self):
        for condition in ("github.event.pull_request.head.repo.full_name != github.repository",
                          "github.event.pull_request.head.repo.full_name == github.repository || github.actor == 'x'",
                          "github.event.pull_request.head.repo.full_name == 'octo/repo'",
                          "github.event.pull_request.head.repo.fork"):
            with self.subTest(condition=condition):
                self.assertIn(("WF010", "build"), findings(target(HEAD_CHECKOUT, condition=condition)))

    def test_dependabot_actor_and_author_are_not_gates(self):
        for condition in ("github.actor == 'dependabot[bot]'",
                          "github.event.pull_request.user.login == 'dependabot[bot]'",
                          "github.triggering_actor == 'dependabot[bot]'",
                          "startsWith(github.head_ref, 'dependabot/')"):
            with self.subTest(condition=condition):
                self.assertIn(("WF010", "build"), findings(target(HEAD_CHECKOUT, condition=condition)))
        condition = "github.event.workflow_run.actor.login == 'dependabot[bot]'"
        self.assertTrue(findings(workflow_run(CHECKOUT + download(), condition=condition, upstream="Other")))

    def test_dependabot_with_same_repository_is_quiet(self):
        condition = ("github.actor == 'dependabot[bot]' && "
                     "github.event.pull_request.head.repo.full_name == github.repository")
        self.assertEqual([], findings(target(HEAD_CHECKOUT, condition=condition)))

    def test_merged_pull_request_at_its_merged_commit_is_quiet(self):
        steps = ("      - uses: actions/checkout@v4\n        with:\n"
                 "          ref: ${{ github.event.pull_request.merge_commit_sha }}\n      - run: make docs\n")
        self.assertEqual([], findings(target(steps, condition="github.event.pull_request.merged == true",
                                             types="[closed]")))

    def test_merged_pull_request_at_its_branch_still_fires(self):
        steps = ("      - uses: actions/checkout@v4\n        with:\n"
                 "          repository: ${{ github.event.pull_request.head.repo.full_name }}\n"
                 "          ref: ${{ github.event.pull_request.head.ref }}\n      - run: make docs\n")
        self.assertIn(("WF010", "build"), findings(target(steps, condition="github.event.pull_request.merged == true",
                                                          types="[closed]")))

    def test_gate_on_a_needed_job_carries(self):
        text = ("on: pull_request_target\npermissions: {contents: write}\njobs:\n  check:\n"
                "    if: github.event.pull_request.head.repo.full_name == github.repository\n"
                "    runs-on: x\n    steps:\n      - run: echo ok\n  build:\n    needs: check\n"
                "    runs-on: x\n    steps:\n" + HEAD_CHECKOUT)
        self.assertEqual([], findings(text))

    def test_starrocks_fetch_and_build_without_gate_still_fires(self):
        steps = (CHECKOUT + "      - run: |\n"
                 "          git fetch origin pull/${{ github.event.pull_request.number }}/head:pr\n"
                 "          git checkout pr\n          source env.sh\n          mvn verify\n")
        self.assertIn(("WF010", "build"), findings(target(steps)))


class UpstreamWorkflows(unittest.TestCase):
    """A triggering workflow's own triggers are no boundary: GitHub matches it by name, and a
    fork's pull request runs its own copy of the workflow files, so it can add or rename one
    with that name and on: pull_request."""

    def test_push_only_upstream_name_still_fires_without_an_event_gate(self):
        result = report(workflow_run(CHECKOUT + download()), ci=PUSH_ONLY)
        self.assertIn(("WF010", "publish"), [(f["rule"], f["job"]) for f in result["findings"]])


class EvidenceAndComments(unittest.TestCase):
    """Fix 4: comments are not commands, and a step that cannot run is not cited."""

    def test_comment_is_not_a_download(self):
        steps = ("      - env:\n          RUN_ID: ${{ github.event.workflow_run.id }}\n        run: |\n"
                 "          # gh run download \"$RUN_ID\" --name pr\n          echo skipped\n")
        self.assertEqual([], findings(workflow_run(CHECKOUT + steps, upstream="Other")))

    def test_evidence_does_not_quote_a_comment(self):
        steps = ("      - env:\n          RUN_ID: ${{ github.event.workflow_run.id }}\n        run: |\n"
                 "          # gh run download \"$RUN_ID\" --name pr\n"
                 "          gh run download \"$RUN_ID\" --name pr  # into the workspace\n"
                 "          make\n")
        result = report(workflow_run(CHECKOUT + steps, upstream="Other"))
        refs = [f["after"]["ref"] for f in result["findings"]]
        self.assertEqual(1, len(refs), result["findings"])
        self.assertFalse(refs[0].lstrip().startswith("#"), refs)
        self.assertNotIn("into the workspace", refs[0])

    def test_without_comments_keeps_hashes_inside_words_and_quotes(self):
        script = "# gone\necho \"#kept\" '#kept' ${#arr} $# a#b https://x/#frag # gone\n  # gone too"
        self.assertEqual("\necho \"#kept\" '#kept' ${#arr} $# a#b https://x/#frag\n", without_comments(script))

    def test_step_excluded_for_the_trigger_is_not_cited(self):
        steps = (HEAD_CHECKOUT.replace("      - run: npm ci && npm test\n", "")
                 + "      - if: github.event_name != 'pull_request_target'\n        run: ./authorize.sh\n"
                 + "      - run: npm test\n")
        result = report(target(steps))
        runners = [f["after"].get("runBy") for f in result["findings"]]
        self.assertEqual(1, len(runners), result["findings"])
        self.assertTrue(runners[0].startswith("a script (line "), runners)
        self.assertNotIn("(line 11)", runners[0])

    def test_only_excluded_steps_leaves_no_runner(self):
        steps = (HEAD_CHECKOUT.replace("      - run: npm ci && npm test\n", "")
                 + "      - if: github.event_name != 'pull_request_target'\n        run: ./authorize.sh\n")
        result = report(target(steps))
        self.assertEqual(1, len(result["findings"]))
        self.assertNotIn("runBy", result["findings"][0]["after"])

    def test_step_allowed_for_another_trigger_is_still_cited(self):
        self.assertFalse(excludes_events("github.event_name != 'pull_request_target'",
                                         ["pull_request_target", "issue_comment"]))
        self.assertTrue(excludes_events("github.event_name != 'pull_request_target'", ["pull_request_target"]))


if __name__ == "__main__":
    unittest.main()
