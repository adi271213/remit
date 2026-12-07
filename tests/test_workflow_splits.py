"""Fixes from running Remit on 20 pull requests that split pull_request_target workflows into an
unprivileged pull_request half and a privileged workflow_run half.

Each quiet shape below was a WF010 in that trial although the privileged half only read the
pull request number. Each has neighbours that still fire: the same shape where the artifact or
the fetched commit is run, extracted over code, or checked out.
"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.scan import audit, compare  # noqa: E402
from remit.sources import Snapshot  # noqa: E402

WF = ".github/workflows/apply.yml"
ACTION = ".github/actions/resolve/action.yml"


def snapshot(workflow, others=None, present=()):
    """A snapshot that can read other repository files and tell which paths exist."""
    others = dict(others or {})
    known = [WF, *others, *present]

    def exists(path):
        return any(name == path or name.startswith(path.rstrip("/") + "/") for name in known)
    return Snapshot("test", {WF: workflow}, read=others.get, present=exists)


def wf010(workflow, others=None, present=(), readable=True):
    source = snapshot(workflow, others, present) if readable else Snapshot("test", {WF: workflow})
    return [f["job"] for f in audit(source)["findings"] if f["rule"] == "WF010"]


def workflow_run(steps):
    return ("on:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\n"
            "permissions: {actions: read, pull-requests: write}\njobs:\n  apply:\n"
            "    runs-on: ubuntu-latest\n    steps:\n" + steps)


OWN_CHECKOUT = ("      - uses: actions/checkout@v6\n        with:\n          persist-credentials: false\n"
                "          ref: ${{ github.event.repository.default_branch }}\n")


def download(path):
    return ("      - uses: actions/download-artifact@v8\n        with:\n          name: pr-number\n"
            f"          path: {path}\n          run-id: ${{{{ github.event.workflow_run.id }}}}\n"
            "          github-token: ${{ github.token }}\n")


def composite(*steps, inputs="  file:\n    default: ''\n"):
    return ("name: Resolve\ninputs:\n" + inputs + "outputs:\n  number:\n    value: ${{ steps.resolve.outputs.number }}\n"
            "runs:\n  using: composite\n  steps:\n" + "".join(steps))


RESOLVE = ("    - id: resolve\n      shell: bash\n      env:\n        NUMBER_FILE: ${{ inputs.file }}\n"
           "      run: '\"$GITHUB_ACTION_PATH/resolve.sh\"'\n")
CALL = ("      - id: pr\n        uses: ./.github/actions/resolve\n        with:\n"
        "          file: ${{ runner.temp }}/pr/number.txt\n")


class LocalCompositeActions(unittest.TestCase):
    """A local composite action that is handed the artifact is followed, not assumed to run it."""

    def test_composite_that_reads_the_file_through_its_environment_is_quiet(self):
        steps = OWN_CHECKOUT + download("${{ runner.temp }}/pr") + CALL
        self.assertEqual(wf010(workflow_run(steps), {ACTION: composite(RESOLVE)}), [])

    def test_composite_that_runs_the_file_still_fires(self):
        for run in ('bash "${{ inputs.file }}"', 'source "$NUMBER_FILE"', '"$NUMBER_FILE"'):
            with self.subTest(run=run):
                inner = ("    - shell: bash\n      env:\n        NUMBER_FILE: ${{ inputs.file }}\n"
                         f"      run: '{run}'\n")
                steps = OWN_CHECKOUT + download("${{ runner.temp }}/pr") + CALL
                self.assertEqual(wf010(workflow_run(steps), {ACTION: composite(inner)}), ["apply"])

    def test_composite_output_interpolated_into_a_later_script_still_fires(self):
        inner = ("    - id: resolve\n      shell: bash\n      run: echo \"number=$(cat '${{ inputs.file }}')\""
                 " >> \"$GITHUB_OUTPUT\"\n")
        steps = (OWN_CHECKOUT + download("${{ runner.temp }}/pr") + CALL
                 + "      - run: echo ${{ steps.pr.outputs.number }}\n")
        self.assertEqual(wf010(workflow_run(steps), {ACTION: composite(inner)}), ["apply"])

    def test_input_used_inside_a_longer_expression_is_not_followed(self):
        inner = ("    - shell: bash\n      env:\n        NUMBER_FILE: ${{ inputs.file || 'x' }}\n"
                 "      run: head -n1 \"$NUMBER_FILE\"\n")
        steps = OWN_CHECKOUT + download("${{ runner.temp }}/pr") + CALL
        self.assertEqual(wf010(workflow_run(steps), {ACTION: composite(inner)}), ["apply"])

    def test_without_a_reader_the_composite_is_not_followed(self):
        steps = OWN_CHECKOUT + download("${{ runner.temp }}/pr") + CALL
        self.assertEqual(wf010(workflow_run(steps), readable=False), ["apply"])


DOWNLOAD_SCRIPT = (
    "    - id: read\n      uses: actions/github-script@v9\n      with:\n        script: |\n"
    "          const fs = require('fs');\n"
    "          const path = require('path');\n"
    "          const run = context.payload.workflow_run;\n"
    "          const dir = path.join(process.env.RUNNER_TEMP, 'pr-event');\n"
    "          const { data: zip } = await github.rest.actions.downloadArtifact({\n"
    "            owner: 'o', repo: 'r', run_id: run.id, artifact_id: 1, archive_format: 'zip' });\n"
    "          const zipPath = path.join(dir, 'event.zip');\n"
    "          fs.writeFileSync(zipPath, Buffer.from(zip));\n"
    "          await exec.exec('unzip', ['-o', '-q', zipPath, 'event.json', '-d', DEST]);\n"
    "          const event = JSON.parse(fs.readFileSync(path.join(dir, 'event.json'), 'utf8'));\n"
    "          if (!Number.isSafeInteger(event.number)) return;\n"
    "          core.setOutput('number', String(event.number));\n")
EVENT_CALL = "      - id: event\n        uses: ./.github/actions/resolve\n"


class DownloadsInsideCompositeActions(unittest.TestCase):
    """A download inside a composite action is judged with the calling job's other steps."""

    def run_case(self, destination="dir", later="", extra=""):
        inner = DOWNLOAD_SCRIPT.replace("DEST", destination) + extra
        steps = OWN_CHECKOUT + EVENT_CALL + later
        return wf010(workflow_run(steps), {ACTION: composite(inner, inputs="  unused:\n    default: ''\n")})

    def test_the_script_is_recognised_as_a_download(self):
        # Without this, the quiet case below would pass for the wrong reason.
        inner = DOWNLOAD_SCRIPT.replace("DEST", "process.env.GITHUB_WORKSPACE")
        self.assertEqual(wf010(workflow_run(OWN_CHECKOUT + EVENT_CALL), {ACTION: composite(inner)}), ["apply"])

    def test_event_saved_under_runner_temp_and_parsed_is_quiet(self):
        self.assertEqual(self.run_case(later="      - run: gh pr edit \"$N\" --add-label x\n"
                                             "        env:\n          N: ${{ steps.event.outputs.number }}\n"), [])

    def test_extracting_into_the_workspace_still_fires(self):
        self.assertEqual(self.run_case(destination="process.env.GITHUB_WORKSPACE"), ["apply"])

    def test_running_a_program_from_the_script_still_fires(self):
        self.assertEqual(self.run_case(extra="          await exec.exec('bash', [path.join(dir, 'x.sh')]);\n"),
                         ["apply"])

    def test_loading_a_module_from_the_artifact_still_fires(self):
        self.assertEqual(self.run_case(extra="          require(path.join(dir, 'x.js'));\n"), ["apply"])

    def test_a_later_job_step_that_runs_the_artifact_still_fires(self):
        self.assertEqual(self.run_case(later="      - run: bash $RUNNER_TEMP/pr-event/x.sh\n"), ["apply"])

    def test_output_interpolated_into_a_later_script_still_fires(self):
        self.assertEqual(self.run_case(later="      - run: echo ${{ steps.event.outputs.number }}\n"), ["apply"])


VALIDATE = ("      - id: validate\n        run: |\n          number=$(tr -d '[:space:]' < pr/number.txt)\n"
            "          [[ \"$number\" =~ ^[1-9][0-9]*$ ]] || exit 1\n"
            "          echo \"number=$number\" >> \"$GITHUB_OUTPUT\"\n")


class ApiOnlyActions(unittest.TestCase):
    """An action that only calls the GitHub API does not run files the artifact put in the workspace."""

    def test_labeler_after_an_artifact_in_the_workspace_is_quiet(self):
        steps = (download("pr") + VALIDATE + "      - uses: actions/labeler@v6\n        with:\n"
                 "          pr-number: ${{ steps.validate.outputs.number }}\n")
        self.assertEqual(wf010(workflow_run(steps)), [])

    def test_an_action_that_may_build_the_workspace_still_fires(self):
        steps = download("pr") + VALIDATE + "      - uses: someone/build@v1\n"
        self.assertEqual(wf010(workflow_run(steps)), ["apply"])

    def test_labeler_pointed_at_the_artifact_still_fires(self):
        steps = (download("pr") + "      - uses: actions/labeler@v6\n        with:\n"
                 "          configuration-path: pr/labeler.yml\n")
        self.assertEqual(wf010(workflow_run(steps)), ["apply"])


IMPORT = ("      - uses: actions/github-script@v9\n        with:\n          script: |\n"
          "            const { resolve } = await import(\n"
          "              `${process.env.GITHUB_WORKSPACE}/MODULE`\n            );\n"
          "            await resolve({ github, context, core });\n")


class DirectoriesInsideACheckout(unittest.TestCase):
    """Inside a checkout of this repository, a directory the repository lacks holds only the
    artifact, and a script loaded from elsewhere in the checkout is the repository's own."""

    def steps(self, path=".pr", module=".github/scripts/run-pr.mjs", checkout=OWN_CHECKOUT):
        return checkout + download(path) + IMPORT.replace("MODULE", module)

    def test_new_directory_and_a_script_from_the_checkout_is_quiet(self):
        self.assertEqual(wf010(workflow_run(self.steps())), [])

    def test_directory_the_repository_has_still_fires(self):
        self.assertEqual(wf010(workflow_run(self.steps()), present=[".pr/keep"]), ["apply"])

    def test_tool_directories_still_fire(self):
        for path in (".github", ".husky", "node_modules", "scripts"):
            with self.subTest(path=path):
                self.assertEqual(wf010(workflow_run(self.steps(path=path))), ["apply"])

    def test_checkout_of_another_ref_still_fires(self):
        other = OWN_CHECKOUT.replace("${{ github.event.repository.default_branch }}",
                                     "${{ github.event.workflow_run.head_branch }}")
        self.assertIn("apply", wf010(workflow_run(self.steps(checkout=other))))

    def test_module_loaded_from_the_artifact_still_fires(self):
        self.assertEqual(wf010(workflow_run(self.steps(module=".pr/run.mjs"))), ["apply"])

    def test_without_knowing_the_repository_files_it_still_fires(self):
        self.assertEqual(wf010(workflow_run(self.steps()), readable=False), ["apply"])


def target(steps):
    return ("on: pull_request_target\npermissions: {checks: write, pull-requests: write}\njobs:\n  apply:\n"
            "    runs-on: ubuntu-latest\n    steps:\n" + OWN_CHECKOUT + steps)


FETCH = ("      - env:\n          PR_NUMBER: ${{ github.event.pull_request.number }}\n        run: |\n"
         "          git config --global --add safe.directory \"$GITHUB_WORKSPACE\"\n"
         "          git fetch origin \"+refs/pull/${PR_NUMBER}/head\"\n")


class ObjectsOnlyFetches(unittest.TestCase):
    """git fetch adds the pull request's commits to the repository; nothing is a file until a git
    command writes them out."""

    def test_fetch_then_trusted_scripts_and_diffs_is_quiet(self):
        steps = (FETCH + "      - run: git diff --name-only origin/main...FETCH_HEAD > changed.txt\n"
                 "      - run: go run ./.github/scripts/check-pr-diff/\n")
        self.assertEqual(wf010(target(steps)), [])

    def test_fetch_with_a_quoted_option_value_is_still_read_as_a_fetch(self):
        quoted = FETCH.replace("git fetch origin", 'git -c "http.extraheader=AUTHORIZATION: basic ${AUTH}" fetch origin')
        self.assertEqual(wf010(target(quoted)), [])
        self.assertEqual(wf010(target(quoted + "      - run: git checkout FETCH_HEAD\n")), ["apply"])

    def test_fetched_commit_written_out_still_fires(self):
        for command in ("git checkout FETCH_HEAD", "git worktree add ../pr FETCH_HEAD", "git reset --hard FETCH_HEAD",
                        "git show FETCH_HEAD:build.sh > build.sh", "git archive FETCH_HEAD | tar x",
                        "git merge FETCH_HEAD", "git -C . switch --detach FETCH_HEAD", "gh pr checkout 1",
                        "git diff HEAD FETCH_HEAD | git apply"):
            with self.subTest(command=command):
                self.assertEqual(wf010(target(FETCH + f"      - run: {command}\n")), ["apply"])

    def test_checkout_around_a_fetch_on_one_line_still_fires(self):
        steps = "      - run: git checkout \"$(git fetch -q origin pull/1/head && echo FETCH_HEAD)\"\n"
        self.assertEqual(wf010(target(steps)), ["apply"])

    def test_a_script_that_runs_programs_after_the_fetch_still_fires(self):
        steps = FETCH + ("      - uses: actions/github-script@v9\n        with:\n          script: |\n"
                         "            await exec.exec('git', ['checkout', 'FETCH_HEAD']);\n")
        self.assertEqual(wf010(target(steps)), ["apply"])

    def test_pull_still_fires(self):
        self.assertEqual(wf010(target("      - run: git pull origin pull/1/head\n")), ["apply"])


CLEANUP = ("on:\n  TRIGGER:\n    types: [closed]\npermissions: {}\njobs:\n  clean:\nCONDITION"
           "    runs-on: ubuntu-latest\n    permissions:\n      pull-requests: write\n    steps:\n"
           "      - run: npx wrangler pages deployment delete \"$N\"\n        env:\n"
           "          N: ${{ github.event.pull_request.number }}\n"
           "          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}\n")
SAME_REPO = "    if: github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name\n"
LABEL = "    if: contains(github.event.pull_request.labels.*.name, 'safe to deploy')\n"


def cleanup(trigger="pull_request_target", condition=""):
    return CLEANUP.replace("TRIGGER", trigger).replace("CONDITION", condition)


def removed_gates(before, after):
    report = compare(Snapshot("base", {WF: before}), Snapshot("head", {WF: after}))
    return [(f["job"], f["before"]) for f in report["findings"] if f["rule"] == "WF003" and f["job"]]


class RemovedGates(unittest.TestCase):
    """WF003 for a privileged job that kept forks' pull requests out, or waited for a person, and
    no longer does, though it runs no pull request content."""

    def test_same_repository_condition_removed_with_the_move_to_pull_request_target(self):
        found = removed_gates(cleanup("pull_request", SAME_REPO), cleanup())
        self.assertEqual([job for job, _ in found], ["clean"])
        self.assertIn("head.repo.full_name", found[0][1]["if"])

    def test_same_repository_condition_removed_from_pull_request_target(self):
        self.assertEqual([job for job, _ in removed_gates(cleanup(condition=SAME_REPO), cleanup())], ["clean"])

    def test_label_gate_removed(self):
        self.assertEqual(removed_gates(cleanup(condition=LABEL), cleanup()), [("clean", {"gate": "a label"})])

    def test_conditions_kept_are_quiet(self):
        for condition in (SAME_REPO, LABEL):
            with self.subTest(condition=condition):
                self.assertEqual(removed_gates(cleanup("pull_request", condition), cleanup(condition=condition)), [])

    def test_unchanged_merged_only_condition_is_quiet(self):
        # Replay: an action version bump in a job that runs only for merged pull requests.
        merged = "    if: github.event_name == 'workflow_dispatch' || github.event.pull_request.merged == true\n"
        before = cleanup(condition=merged).replace("    steps:\n", "    steps:\n      - uses: actions/setup-node@v5\n")
        after = before.replace("setup-node@v5", "setup-node@v6")
        self.assertEqual(removed_gates(before, after), [])
        self.assertEqual([job for job, _ in removed_gates(before, cleanup())], ["clean"])

    def test_unprivileged_job_is_quiet(self):
        unprivileged = (cleanup().replace("      pull-requests: write\n", "      contents: read\n")
                        .replace("          CLOUDFLARE_API_TOKEN: ${{ secrets.CLOUDFLARE_API_TOKEN }}\n", ""))
        before = unprivileged.replace("    runs-on:", SAME_REPO + "    runs-on:", 1)
        self.assertEqual(removed_gates(before, unprivileged), [])

    def test_checks_moved_out_by_a_workflow_run_split_are_quiet(self):
        # github.event.pull_request is not in a workflow_run event: the check has to move into
        # the triggering workflow or a step, which this cannot follow.
        split = cleanup().replace("  pull_request_target:\n    types: [closed]\n",
                                  "  workflow_run:\n    workflows: [Cleanup trigger]\n    types: [completed]\n")
        for condition in (SAME_REPO, LABEL):
            with self.subTest(condition=condition):
                self.assertEqual(removed_gates(cleanup(condition=condition), split), [])

    def test_label_still_required_for_the_trigger_that_had_it_is_quiet(self):
        # A new workflow_run path beside a comment path that still needs the label.
        both = "on:\n  issue_comment:\n  workflow_run:\n    workflows: [CI]\n    types: [completed]\n"
        label = "contains(github.event.issue.labels.*.name, 'ok')"
        before = cleanup().replace("on:\n  pull_request_target:\n    types: [closed]\n", "on:\n  issue_comment:\n")
        before = before.replace("    runs-on:", f"    if: {label}\n    runs-on:", 1)
        after = cleanup().replace("on:\n  pull_request_target:\n    types: [closed]\n", both).replace(
            "    runs-on:", f"    if: (github.event.workflow_run.event == 'pull_request') || ({label})\n    runs-on:", 1)
        self.assertEqual(removed_gates(before, after), [])
        dropped = after.replace(f" || ({label})", " || github.event.issue.pull_request")
        self.assertEqual(removed_gates(before, dropped), [("clean", {"gate": "a label"})])

    def test_job_that_now_runs_pull_request_content_is_left_to_wf010(self):
        checkout = ("      - uses: actions/checkout@v6\n        with:\n"
                    "          ref: ${{ github.event.pull_request.head.sha }}\n")
        after = cleanup().replace("    steps:\n", "    steps:\n" + checkout)
        report = compare(Snapshot("base", {WF: cleanup(condition=SAME_REPO)}), Snapshot("head", {WF: after}))
        self.assertEqual(sorted(f["rule"] for f in report["findings"] if f["job"]), ["WF010"])


if __name__ == "__main__":
    unittest.main()
