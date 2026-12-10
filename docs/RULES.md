# Rules

Each finding records the `line` in the head file that introduced it, used for
pull request annotations. Rules compare each changed workflow file between the base and head commits. Jobs
are matched by job ID; a job that exists only in the head is compared against an
empty job. Unchanged files are skipped unless local code they use changed. A file
renamed without content changes is recorded in `renames` and compared with its
old path, so it is quiet unless the local actions or reusable workflows it uses
changed.

A finding means a configured capability changed and someone should confirm it
was intended. It doesn't prove the job can use that capability at runtime, or
that the change is exploitable.

## WF001: token permission increase

For each job, the effective `GITHUB_TOKEN` permissions are the job's
`permissions` block, else the workflow's, else the default supplied with
`--default-permissions` / `default-permissions`. Each scope that rises in level
(`none` → `read` → `write`) is one finding. `read-all` and `write-all` are expanded
to every known scope. A new `id-token: write` is described as an OIDC token request.

A new job's `read` scopes are not reported: they are narrower than any default
token, so declaring them is hardening, not an increase. Its `write` scopes and
`id-token: write` are reported. A `read` scope added to an existing job is reported
only for `security-events`, `vulnerability-alerts` and `models`: the first two show
code scanning and Dependabot alerts that the repository's readers cannot see, and
the third spends a metered service. Other read scopes, such as `actions: read` or
`contents: read`, show what anyone who can read the repository already sees.

When a new job's scope was held at the same or a higher level by a job that loses
it in the same change (the job is removed, its workflow is deleted, or its
permissions narrow), the finding stays but says the access looks moved rather
than added, and names that job in `movedFrom` (`file`, `job`). Workflow splits move
privileged jobs into new files this way; the reviewer should compare the two jobs.
A job of the same name is preferred as the match, then one that no same-named new
job claims, then the one in the most similarly named file.

Supported scopes: `actions`, `artifact-metadata`, `attestations`, `checks`,
`code-quality`, `contents`, `copilot-requests`, `deployments`, `discussions`,
`id-token`, `issues`, `models`, `packages`, `pages`, `pull-requests`,
`repository-projects`, `security-events`, `statuses`, `vulnerability-alerts`. An unknown scope or an
invalid level is an error rather than being guessed at.

When neither side declares permissions and no default is supplied, the same job
is assumed to inherit the same default on both sides, and the comparison is
listed under `inheritedComparisons`. Other comparisons involving an unknown
default are covered by WF002.

## WF002: inherited default permissions

The repository's default token permissions aren't visible to the tool. WF002
covers the changes that cross that boundary when no `default-permissions` is
supplied:

- **To the default.** A new job, or a job that used to declare permissions,
  now has no `permissions` block at job or workflow level. The default could be
  broader than before, so the finding asks for an explicit block. A new job in a
  workflow whose jobs already ran with the default changes nothing and is quiet,
  unless the same change removes a job that declared permissions: renaming a
  job and dropping its block is reported. The first such job in a workflow, or a
  new workflow, is reported. `before` is
  the old explicit grants (`none` if it granted nothing, empty for a new job);
  `after` is `repository default`. Switching from `write-all` is quiet, since
  nothing can exceed it.
- **From the default.** A job that used the default now declares permissions.
  Declaring read access is hardening, so only `write` scopes above the
  narrowest default GitHub allows (`contents: read`, `packages: read`) are
  reported, as "may exceed the default", and the comparison is listed in
  `assumptions`.

Supplying `default-permissions` replaces WF002 with ordinary WF001 comparisons.

## WF003: review-sensitive trigger added

Reported when one of these event names is added to `on:`, including in a new file:

| Event | Why it deserves review |
|---|---|
| `pull_request_target` | Runs in the base repository's context for pull request activity. Check how PR code and data are handled. |
| `workflow_run` | Can have access that the triggering workflow didn't. Check artifacts and other data that cross that boundary. |
| `issue_comment` | Comments on issues and PRs can start a default-branch workflow. Check actor checks and use of comment data. |
| `issues` | Issue activity can start a default-branch workflow. |
| `discussion` | Discussion activity can start a default-branch workflow. |
| `discussion_comment` | Discussion comments can start a default-branch workflow. |

Additions count, and so does an existing `pull_request_target`, `workflow_run` or
`issue_comment` trigger that now runs on more activity types (a missing `types:`
means GitHub's defaults: `opened`, `synchronize`, `reopened` for
`pull_request_target`; all types for the others). Replacing `types: [labeled]`
with `[opened, synchronize]` lets any pull request start the workflow without a
maintainer's label, and the finding says so. Narrowing the types, removing or
reordering triggers, and branch/path filter changes are not reported. `pull_request` and the review
events are not in the list because GitHub restricts tokens and secrets for fork
PRs on those events. Trigger findings are independent of token permissions.

A job-level WF003 is reported when a privileged job (write scopes, OIDC, secrets,
an environment, or the repository's default token) on `pull_request_target`,
`workflow_run` or `issue_comment` no longer keeps out forks' pull requests, or
no longer waits for a label, environment approval or checked comment command,
and runs no pull request content (that is WF010). Removing
`if: github.event.pull_request.head.repo.full_name == github.event.pull_request.base.repo.full_name`
while moving a job from `pull_request` to `pull_request_target` is the typical
case: forks' pull requests now start it with its secrets. The finding names the
removed or changed condition in `before`. Conditions are compared only across
triggers whose events carry the same payload (`pull_request` and
`pull_request_target`; `workflow_run`; `issue_comment`). A split into a
`pull_request` workflow and a `workflow_run` workflow is not reported here: a
check on `github.event.pull_request` can't stay in a `workflow_run` job, and it
usually moves into the triggering workflow or a step, which Remit doesn't
follow. Review that the privileged half checks the pull request again through
the API, since a fork's pull request runs its own copy of the triggering
workflow.

A condition that only picks one of the workflow's triggers is not a fork check
when a fork's pull request could start the job through the trigger it picks. In
a workflow with `pull_request_target` and `workflow_run` triggers,
`if: github.event_name == 'pull_request_target' && …` lets a fork's pull request
start the job like any other, so moving that job to `workflow_run` is not
reported when it opens nothing. The move is reported when:

- the job kept forks out of the trigger it ran on
  (`github.event_name == 'pull_request_target' &&
  github.event.pull_request.head.repo.full_name == github.repository`);
- the job waited for a person there (a required label, an environment approval,
  a comment from someone trusted, or a check in a needed job that Remit can't
  verify) and the moved job waits for none. Forks as such were never kept out,
  so the finding says what was lost: "no longer waits for a label";
- no pull request could start it at all (`github.event_name == 'push'`).

## WF004: secret reference added

For each job, the tool collects secret references from `${{ }}` expressions in
the job and in the workflow-level `env`:

- `secrets.NAME` and `secrets['NAME']` are literal references (case-insensitive);
- any other use of the whole `secrets` object, such as `toJSON(secrets)`, and
  `secrets: inherit` on a reusable-workflow call count as "all available secrets";
- `secrets[<expression>]` can't be resolved and makes the analysis `incomplete`.

Each reference present in the head but not the base is a finding. `GITHUB_TOKEN`
is ignored because WF001 covers it. If the base already used an unresolvable
selector, no addition can be established and nothing is reported for that job.
Property names keep their hyphens, so `inputs.use-secrets` is not a secrets read.

## WF005: runner selection

Reported when a job's `runs-on` changes and the new selection contains any of:

- the `self-hosted` label or a label not in the list of GitHub-hosted labels in
  [`contexts.py`](../src/remit/contexts.py);
- a runner `group`;
- an expression that can't be resolved.

Labels are compared case-insensitively and without regard to order, duplicates,
or string vs. list vs. mapping form. Moves between GitHub-hosted labels (e.g.
`ubuntu-22.04` → `ubuntu-24.04`) and moves back to hosted runners are quiet. For
matrix jobs the label/group combination of each row is compared, so swapping
labels between rows is reported even when the overall label set is unchanged.

An unknown label isn't assumed to be self-hosted; it may be a larger hosted
runner. The finding asks the reviewer to confirm.

A change from a selection that couldn't be resolved (an expression) to
GitHub-hosted labels only is quiet and complete: whatever ran before, nothing
self-hosted or custom is introduced.

**Expressions that pick a label.** A `runs-on` label or group written as one
expression that chooses among literal labels, such as
`${{ github.repository_owner != 'acme' && 'ubuntu-24.04' || 'acme-runner' }}`, is
read as the set of labels it can pick (see [Matrices and
expressions](#matrices-and-expressions)). Rewriting such an expression is then
reported only when:

- it can now pick a label that is not GitHub-hosted, or a group, that it
  couldn't before; the finding names it (`Runner selection can now pick …`);
- or a fork's pull request can now reach a label that is not GitHub-hosted. The
  expression is read again for the runs a fork's pull request starts under the
  workflow's `pull_request`, `pull_request_target`, `workflow_run` and
  `issue_comment` triggers, and the labels each side can pick for them are
  recorded in `before.forks` and `after.forks`. The job's `if:` is not read, so
  this errs toward reporting.

A change that only keeps forks off a custom runner, as when a clause
`… head.repo.full_name != github.repository && 'ubuntu-24.04'` is added, is
quiet. A property Remit can't know, such as `vars.RUNNER` or
`needs.setup.outputs.runner`, is kept as an unknown label, shown as
`${{ vars.runner }}`: the same unknown on both sides compares as the same
value, with the assumption recorded, and a new one is reported and makes the
analysis `incomplete`.

**One finding per change.** When the same runner change is made to several jobs
of a workflow, it is reported once, with the jobs named in the message and listed
in `jobs`.

## WF007: environment change

Reported when a job's `environment` name is added, removed or changed. Names are
case-insensitive, and the string and `{name: ...}` forms are equivalent. Changing
only the `url` is quiet.

Both directions are reported because neither is always safer: adding an
environment can expose its secrets once protection rules pass, while removing one
can drop required approvals.

## WF008: runner/environment pairing

Covers the case WF005 and WF007 miss: a matrix that keeps the same set of runners
and the same set of environments but changes which runner deploys to which
environment.

```text
base: ubuntu-latest -> production; self-hosted -> staging
head: ubuntu-latest -> staging;    self-hosted -> production
```

Each matrix row's (runner labels, group, environment) tuple is compared. A pair
that exists in the head but not the base is a finding. Removing pairs is quiet,
and changes already reported by WF005 or WF007 aren't reported again. Try it
with `remit scan --dirs examples/association-base examples/association-head --format markdown`.

## WF009: new third-party code in a privileged job

Reported when a job starts running code from outside the repository that it
didn't run before: an action or reusable workflow (`uses: owner/repo@ref`, or
`owner/repo/path@ref`), a Docker action (`uses: docker://image`), the job's
`container:` image or a `services.*.image`, and the job has at least one of:

- a `write` token scope or `id-token: write` (explicit, or from `default-permissions`);
- a secret reference, or all secrets via `secrets: inherit` / `toJSON(secrets)`;
- a deployment `environment`.

That code can use those privileges, so the finding lists them and asks for a
review of the action and, unless it is already pinned to a full commit SHA, a
full-SHA pin. Changing only the ref (`@v1` → `@v2`, or
to a SHA) is quiet, and so is changing only an image's tag or digest: images are
compared by name without them (`node:20` and `node@sha256:…` are both `node`).
Actions owned by `actions` or `github` are not reported. An image chosen by an
expression can't be compared; in a privileged job it makes the analysis
`incomplete` (see [Fail-closed](#wf010-pull-request-content-in-a-privileged-workflow)).
Third-party code reached through a local composite action or a
local reusable workflow counts too, and the finding is placed on that file's
`uses:` line (see [Local code](#local-code)). A job that inherits unknown default
permissions counts only its secrets and environment.

A reference to the repository itself by full name
(`owner/repo/.github/workflows/build.yml@main`) is its own code, not third-party
code, when the repository name is known: the Action passes it, and the CLI takes
`--repository-name owner/repo`. A self-reference by full commit SHA is still
reported, because GitHub also resolves SHAs of commits that exist only in a fork.

When one change in a shared local action or reusable workflow reaches several
jobs, it is reported once, with every job listed in `jobs`.

## WF010: pull request content in a privileged workflow

The "pwn request". Workflows triggered by `pull_request_target`, `workflow_run`
or `issue_comment` run with the base repository's secrets and, by default, a
token that can write. They are safe only while they don't run anything the pull
request author controls. WF010 is reported when such a job newly:

- checks out the pull request (`actions/checkout` with a `ref` or `repository`
  taken from `github.event.pull_request.head.*`, `github.head_ref`,
  `github.event.workflow_run.head_*` or `refs/pull/…`);
- fetches it in a script: `gh pr checkout`, `git fetch … pull/…`,
  `gh pr diff … | git apply` (or `git am`, `patch`), or a `git checkout`,
  `switch`, `reset`, `fetch`, `clone` or `gh repo clone` command naming one of
  those expressions on the same line. Options between `git` and the subcommand
  are skipped (`git -C dir fetch …`), and a command continued with a backslash
  at the end of a line is read as one line. The name given to a new branch
  (`git checkout -b NAME`, `-B`, `git switch -c NAME`, `-C`, `--create`,
  `--orphan`) doesn't count, since it only names the branch:
  `git checkout -b "bp-${{ github.head_ref }}"` is quiet. Only the name's inert
  text is ignored. A command substituted into it (`$(…)` or backquotes) runs, so
  it is examined, as are a pull request start point after the name
  (`git checkout -b pr ${{ github.event.pull_request.head.sha }}`) and later
  commands on the line. The name is recognised only when every option before
  it is one Remit knows takes no value; otherwise (`--pathspec-from-file -b X`,
  `-bc X`, a brace expansion such as `{a,X}`) nothing is ignored;
- downloads an archive or patch of it (`curl`, `wget`, `gh api`, PowerShell's
  `Invoke-WebRequest`/`iwr`, or a one-line script calling `urlretrieve`,
  `urlopen`, `requests.get`, `https.get` or `fetch`, naming a pull
  request expression, fetching a tarball, zipball, `/archive/`, a
  `codeload.github.com` archive, `.diff` or `.patch`, or piping into `tar`,
  `unzip`, `git apply`, `patch` or a shell). A download of pull request
  metadata, such as its labels, is not content and stays quiet. A download
  saved to a file of the job's choosing apart from its code is quiet only while
  nothing extracts or runs it, including later commands on the same line
  (`curl -o pr.zip … && unzip pr.zip && ./build.sh` is reported);
- runs `git` from an `actions/github-script` script (`exec.exec('git', […])`,
  `getExecOutput`, `execSync`, `execFile` or `spawn`, directly or through a
  shell such as `exec.exec('bash', ['-c', 'git fetch …'])`) to fetch, pull, check out,
  switch, reset, clone or add a worktree of a `pull/` ref or the pull request's
  commit or branch: in the call itself, or read anywhere in the same script
  (`context.payload.pull_request.head.sha`, `head_ref`, a `${{ }}` expression,
  or `process.env.NAME` when the step's `env:` gives `NAME` a pull request
  value). `gh pr checkout` run this way is always reported, and so is a
  zipball, tarball, `/archive/` or `codeload.github.com` URL in a script that
  reads the pull request's commit or branch.
  The script's own variables are not followed, so a pull request value read
  anywhere in it counts;
- downloads artifacts from the triggering run (`actions/download-artifact` with a
  `workflow_run` run ID, `dawidd6/action-download-artifact`, `gh run download`
  with a `workflow_run` run ID, or `downloadArtifact` in an `actions/github-script`
  script that refers to `workflow_run`). The run ID
  (`github.event.workflow_run.id`) is also followed to the download through
  environment variables, outputs and inputs (see below): a job that passes it
  to a reusable workflow as `run_id`, where `actions/download-artifact` is
  given `run-id: ${{ inputs.run_id }}`, is reported for that download. A
  command that only deletes (`curl -X DELETE`, `--request DELETE`,
  `--method=DELETE`) downloads nothing.

The finding lists the trigger and what the job can use. It is also reported when
an existing checkout becomes privileged because the trigger changed, and when the
pattern appears inside a local action or reusable workflow the job uses. A
version bump of a download action is quiet. A step's own `if:` does not decide
whether it is reported: a checkout or download in a conditional step is
reported as if it ran.

**Moved jobs.** When a new job is a job removed in the same change (renamed,
merged with others into a matrix, or moved to another file), its finding stays,
with the same severity and the same recorded `after`, but says the content
looks moved rather than added and names a removed job in `movedFrom` (`file`,
`job`), as WF001 does: "…brings in pull request content
(actions/download-artifact), as job upload-api and 4 other removed jobs did
before this change: it looks moved, not added. Compare the jobs." That is said
only when both of these hold:

- In every row of its matrix, the new job is one of the removed jobs step for
  step; different rows may be different removed jobs. It starts the same way:
  the same job `if:` and `needs`, each job it waits for (and each job those
  wait for) unchanged, and the same runner, container, services, environment,
  `defaults` and workflow and job `env:`. And it has the same steps in the
  same order: the same script, shell and working directory, or the same
  action with the same `with:` inputs; the same `env:` and
  `continue-on-error`; and the same condition. A step's `if:` is compared as
  what is left of it in that row: the row's matrix values are filled in and
  what they decide is worked out, and no condition is the same as `success()`.
  A step that can't run in the row is left out. Wherever a step names another
  by its id (`steps.<id>.outputs.x` in a condition, a script, an input or
  `env:`), it is compared as naming that step's place, so two ids swapped are
  not the same job. A value that reads the row in any other way than one field
  in an expression (`toJSON(matrix)`, `matrix.os || 'linux'`), here or in the
  local code the job reaches, makes each row compared with its values. When
  anything compared reads the `strategy` context (`strategy.job-index`), the
  two jobs' `strategy:` must be written the same, since a row's place is not
  one of its values. When anything compared reads the job's own name or its
  workflow's (`github.job`, `github.workflow`, `github.action`, `$GITHUB_JOB`,
  `$GITHUB_WORKFLOW` and the like), the job must keep its name, in a workflow
  of the same name in the same file. Otherwise step names and ids, the job's
  name and the artifact `name:` given to a download action are not compared:
  every artifact of a run that a pull request started is the pull request's.
- The new job gains nothing on the way. It runs on no trigger, and no trigger
  setting (`workflows:`, `types:`, filters), that the removed job did not;
  brings in each of its sources as the removed job did (the same kind and
  reference, the same step condition, the same `allow-unsafe-pr-checkout`);
  reaches the same local actions and reusable workflows, unchanged, as do the
  jobs it waits for, each one whose code is all in what is compared: a
  JavaScript or Docker action, a composite action that runs a file from its own
  directory (`$GITHUB_ACTION_PATH`, `github.action_path`), or a local action or
  workflow chosen by an expression means the job is not compared, and is
  reported as new; and has at most the removed job's token permissions and
  secrets, scope by scope. The repository's default token can't be seen: a new
  job left on it matches only a removed job that was on it too, and a removed
  job on it is taken to have had no more than GitHub's most restrictive
  default (`contents: read`, `packages: read`).

Neither job may wait for a label, an approval, a check in a needed job or a
merge. So when one removed job ran an artifact with a read-only token and
another held the write token, the job that replaces both is reported as new:
pull request content reaches that token for the first time. In a shared local
action or reusable workflow, a finding that reads as moved for one job is not
merged with the same finding of a job for which it is new.

**Downloads and fetches that stay data.** An artifact, or an archive saved to a
file of the job's choosing, is quiet only when it lands apart from the job's code
and nothing the job runs afterwards can run it. Apart means `$RUNNER_TEMP`,
`/tmp`, a new subdirectory of a workspace with no checkout over it, or a
directory that a checkout of this repository (its default branch or the event's
commit) does not have. Directories that tools read on their own (`.github`,
`.git`, `.husky`, `.cargo`, `node_modules`, `scripts`, `src` and others) are never
apart, and neither is a directory inside a checkout of another repository or ref,
or one Remit can't tell is absent. Every later step is then read:

- a command that runs or sources the download, extracts or copies it to
  somewhere that is not apart, passes its path to a program Remit doesn't know,
  or writes a value read from it to `$GITHUB_ENV`, `$GITHUB_PATH` or a step
  output that a later script expands, counts as running it, and so does a build
  tool run over the workspace when the download is in the workspace. An
  extraction or copy to somewhere apart is followed instead: what it wrote is
  then part of the download;
- a local composite action is followed: its steps are read where the calling
  step stands, with each `${{ inputs.x }}` replaced by the caller's value or the
  input's default. An input used inside a longer expression, an action Remit
  can't read, and a local action that is not composite count as running it when
  they are handed the download, or when the download is in the workspace;
- `actions/github-script` may read the files (`fs.readFileSync`, `JSON.parse`).
  Running a program, `eval`, exporting variables, or loading a module counts as
  running it, unless the module is a package or a file of the workspace outside
  the download (`` import(`${process.env.GITHUB_WORKSPACE}/.github/scripts/x.mjs`) ``);
- `actions/labeler`, `actions/first-interaction`, `actions/stale`,
  `amannn/action-semantic-pull-request` and the `actions-ecosystem` label
  actions only call the GitHub API, so a download in the workspace does not
  make them count; one whose inputs name the download still does;
- an install of packages named on the command line from a registry
  (`npm install --global some-cli@2.1.0`, `pnpm add -g`, `yarn global add`,
  `pip install ruff==0.6.1`, `pipx install`, `uv tool install`,
  `cargo install`, `go install module/path@version`, `gem install`) is not a
  build tool run over the workspace, so a download in the workspace does not
  make it count. An install from a path, a requirements or constraints file, a
  `file:`, `link:` or `workspace:` spec, the project itself (`npm install`,
  `pip install .`), or a name the step could have read from the download (a
  variable, in a step that names the download) still counts;
- under `$RUNNER_TEMP`, only a path that leads to the download counts as
  naming it: `$RUNNER_TEMP` itself, a directory holding the download, or a path
  inside it. A sibling such as `$RUNNER_TEMP/tool-venv` beside
  `$RUNNER_TEMP/pr-event` does not, so `python3 -m venv "$RUNNER_TEMP/tool-venv"`
  is quiet. `RUNNER_TEMP` read any other way (`os.environ['RUNNER_TEMP']`) still
  counts.

A download made inside a composite action is judged with the calling job's
other steps around it. In `actions/github-script`, the written file may be named
through `path.join`, `process.env.RUNNER_TEMP` and the script's own `const`
paths, and an `exec.exec('unzip' | 'tar', […])` whose words can all be read is
an extraction to its destination rather than a program.

`git fetch` of a pull request only adds its commits to the repository. It is
quiet while no visible command writes them out: `git checkout`, `switch`,
`restore`, `reset`, `merge`, `rebase`, `cherry-pick`, `pull`, `worktree`,
`read-tree`, `checkout-index`, `stash`, `am`, `apply`, `archive`, `show`,
`cat-file`, `format-patch` and similar, `gh pr checkout`, or any program run
from an `actions/github-script` script after the fetch. Such a command anywhere
on the fetch's own line counts too (`git checkout "$(git fetch …; echo FETCH_HEAD)"`).
`git diff`, `git log` and `git rev-parse` only read history.

Scripts and programs of the job's own repository (`go run ./.github/scripts/x`,
`"$GITHUB_ACTION_PATH/resolve.sh"`) are trusted to treat what they are given as
data: Remit does not read inside them. A script that receives the download's
path through an environment variable, or that checks out the fetched commits
itself, is not seen.

A checkout that puts only documentation in the workspace is not reported when
nothing later in the job can execute or interpret it: a sparse checkout with
`sparse-checkout-cone-mode: false` that lists only Markdown, reStructuredText or
AsciiDoc files, or files named README, LICENSE, COPYING, NOTICE, AUTHORS or
CHANGELOG, followed only by `actions/checkout` or `actions/upload-artifact`
steps. Each condition matters: in cone mode Git also checks out every file at
the repository root; wildcards and other files (including `requirements.txt`)
can be build input; a later script could restore the whole tree; and any other
action, local or external, may render, template or run what it reads, so its
behaviour is treated as unknown. A documentation-only checkout inside a
composite action is still reported, since the calling job's later steps aren't
visible there.

The finding states what Remit saw: the content brought in, the trigger and what
the job has. It says the content can be executed only when a later step in the
same steps list runs a script or a local action, or when the script that fetched
it also runs other commands (anything but `git`, `gh` and a few shell built-ins);
it names that step and records it as `runBy`. Only then does it add that the code
can write to the Actions cache of the branch the workflow runs on, which later
trusted runs may restore. Without such a step it asks the reviewer to check
whether the actions that follow execute or interpret the files.

For a downloaded artifact the finding says how to keep it as data. Such a job is
usually the privileged half of a split, where the pull request's code already
runs under `pull_request`. When a later script or local action is seen, the
finding names it and says what would make it dangerous: that step, or a tool it
calls, running or loading a file from the artifact. Then it gives the fix for
where the artifact is:

- not apart from the job's code: download it outside the workspace and read it
  from there, with `path: ${{ runner.temp }}/artifact` as the example for
  `actions/download-artifact` and `dawidd6/action-download-artifact`, and a
  directory under `$RUNNER_TEMP` for a script. A job that does this and only
  reads the files is no longer reported. The finding first says what Remit
  knows. A download action with no `path:` puts the artifact in the workspace.
  For anything else it says it could not tell that the download lands apart:
  the path may be one that is not apart, or one Remit can't read, such as an
  earlier step's output or a `format()` call, which may already be outside the
  workspace;
- already apart: the finding says so, and that the artifact stays data while
  everything after it only reads it. It is reported because a later step
  counts as running it, in one of the ways listed above. The finding names them:
  running or sourcing it, handing it to a program that might, and writing a
  value read from it to `$GITHUB_ENV`, `$GITHUB_PATH` or a step output that a
  later script expands. It then says to keep the artifact, and anything
  unpacked or copied from it, outside the workspace. An archive has to be
  unpacked to be read, so what matters is where: `unzip pr.zip` in the
  workspace is reported, and `unzip pr.zip -d "$RUNNER_TEMP/pr"`, read from
  there, is not.

The severity and the recorded `after` are the same in both cases. Checkouts and
fetches are worded as before: with a step seen running the content, the finding
ends "Run pull request code under the pull_request trigger instead."

**Severity.** Every WF010 finding carries `severity`:

- `high`: content the pull request author can bring in without anyone
  approving it first. This is the pwn request; these findings come first in
  `remit audit` output and in the Markdown summary, and are SARIF `error`s.
- `medium`: the job waits for a check Remit can't read: an output of a job it
  needs that, with some value, keeps every run a fork's pull request starts
  from running the job (`if: needs.pr-gate.outputs.opted-in != 'false'`), where
  the needed job looks like an approval or label check by its name, the output's
  name, the reusable workflow it calls and its inputs, or its steps' ids, names,
  scripts and inputs (a word starting with `approv`, `label`, `gate`,
  `permission`, `authoriz`, `opt-in`, `maintainer`, `collaborator`, `review` or
  `ok-to-test`, so `preview` and `aggregate` don't count). How the output is computed is not read, so the check is named,
  never trusted: the finding records it in `after.unverifiedGate` and asks the
  reviewer to confirm it passes only once a maintainer has approved the exact
  commit, and to pin the commit when the reference can move. It is a SARIF
  `warning`, and the Markdown summary labels it `Medium, gate not verified`. A
  paths filter or a build output is not such a check, and an output the
  condition can't be stopped by (`always() || …`) is not either. Removing the
  check is reported as a removed gate, `high`.
- `low`: the job waits for a gate (a label, an environment approval, or a
  comment command from a checked commenter, as for WF011) and then brings in the
  approved, immutable commit (`head.sha`, `workflow_run.head_sha`). The code
  still runs with privileges, but only after review: hardening, not an open
  pwn request. The finding starts with `Gated:`, records the gate in
  `after.gate`, and is a SARIF `note`. A gate that was removed or widened is
  `high` again.

WF011 findings are `medium` (SARIF `warning`), labelled `Medium, mutable after
approval`. Other rules have no `severity` field and stay SARIF `warning`s.
Nothing is suppressed by severity.

**Platform mitigations (late 2026).** Two GitHub changes narrow when a WF010
finding is reachable in practice. They change what to weigh when triaging a
finding, not what Remit reports or the severity it assigns:

- GitHub blocks the `pull_request_target` event on **public** repositories by
  default (enforcement began 2 December 2026). Such a workflow runs on a public
  repository only after an owner adds an Actions event policy that allows the
  event. Private and internal repositories are exempt, and the block does not
  cover `workflow_run` or `issue_comment`. So a `high` finding on a public
  `pull_request_target` workflow is exploitable only once the repository has
  opted the event back in — which the repositories that depend on it have done.
- GitHub's cache service refuses cache writes from a `pull_request_target`-
  triggered run (the reservation fails with `token has no writable scopes`). The
  cache-poisoning escalation this rule notes — pull request code writing to the
  Actions cache of the branch the workflow runs on, for a later trusted run to
  restore — does not apply for that trigger on current GitHub.

Neither change removes the core risk the rule is about: a job that runs a pull
request's code with the base repository's secrets and a writable `GITHUB_TOKEN`
can still read those secrets out and act through the API. Severities are
unchanged; these notes only bound real-world exploitability. Platform behaviour
can change and may vary by plan or configuration, so confirm it for the
repository in hand rather than assuming it.
**One finding per job.** When a job brings in pull request content more than
once (a checkout and a later `git fetch`, or a checkout and an artifact), it
gets one WF010 finding. The most severe source leads. Among equals the first by
line leads, except that a download found only by following the triggering run's
ID, and content selected by a value read from the head of
`github.event.workflow_run.pull_requests`, come after the others: a job that
was reported before either was followed keeps its finding. The others are
listed in the message and in `after.alsoBringsIn` (`kind`, `ref`, `file`,
`line`). WF011 findings are not merged.

**`allow-unsafe-pr-checkout`.** Current `actions/checkout` releases (v4.4.0,
v5.1.0, v6.1.0, v7) refuse to check out a fork's pull request under
`pull_request_target` and `workflow_run` unless the step sets
`allow-unsafe-pr-checkout: true`. A pull request checkout that sets it, or sets
it from an expression, says so in its WF010 or WF011 finding and records
`after.allowUnsafePrCheckout` (`true` or `expression`). On a pull request diff,
adding it to a checkout that was already reported is reported again. Of several
checkouts of the same reference in a job, the one that sets it stands for the
others, and adding it to one of them is reported again only when none of them
set it before. Without
it, Remit still reports the checkout: older pinned releases don't refuse, and
`ref:` alone doesn't show which release runs.

A checkout that sets `allow-unsafe-pr-checkout` (to `true` or from an expression)
and whose `ref:` is a value Remit can't follow (another job's or a step's output,
an input, a `vars.` value, `fromJSON(…)`, or an environment variable not known to
hold a fixed value) counts as checking out pull request content:
the option matters only for a fork's pull request, so the step says that is what
it checks out. Without the option, such a ref is not reported, and a ref Remit can
read as the base (`github.sha`) is not reported with it either.

A pull request reference is followed to where it is used through:

- environment variables at workflow, job and step level (`${{ env.X }}`, or
  `$X` / `${X}` on the script line), and variables written to `$GITHUB_ENV`.
  Replacing a variable with a fixed value (`REF: main`, `echo "REF=main" >>
  "$GITHUB_ENV"`) or with `github.sha`, `github.ref`, `github.ref_name`,
  `github.base_ref`, the repository's default branch or the pull request's base
  clears it; a step's own `env:` does so for that step only. A replacement Remit
  can't resolve (an input, a variable, command output) keeps the earlier value.
  `$GITHUB_ENV` writes inside a local composite action reach the caller's later
  steps, through nested actions too; a step's own `env:` inside the action does
  not. The writes themselves are followed, so an action that re-exports a value
  it was given in its step's `env:` passes it on, whether that value came from
  the pull request or replaced one. A script variable (`$X`) counts as a fixed
  value only while `X` is known to hold one: after a step that could have
  changed it unseen (an action that isn't followed, a script that runs a
  program or writes `$GITHUB_ENV` in a form Remit doesn't read), it no longer
  does;
- step outputs written to `$GITHUB_OUTPUT` or with `core.setOutput()` in
  `actions/github-script` (`${{ steps.id.outputs.x }}`);
- job outputs, for jobs that list the producing job in `needs`
  (`${{ needs.job.outputs.x }}`);
- inputs passed to local composite actions and reusable workflows
  (`${{ inputs.x }}`), including an input's declared `default` when the caller
  doesn't pass it, and a composite action's outputs back to the caller.

The triggering run's ID (`github.event.workflow_run.id`) is followed through
the same four, to the step that downloads that run's artifacts:
`actions/download-artifact`'s `run-id`, the run `gh run download` names, a
script that requests `/actions/runs/<run>/artifacts` and then downloads, or
`downloadArtifact` in `actions/github-script` when a `run_id` the script
passes is the ID: written there (`run_id: Number(process.env.RUN_ID)`), or
named by a script variable declared from it (`const id = …; … run_id: id`, or
`{ run_id }`). The ID read elsewhere in the script, in a log line for
example, does not count. A variable given something else no longer holds it:
in an `env:` mapping any other value replaces it, and in a script or through
`$GITHUB_ENV` a value Remit can read does (a literal, `github.run_id`,
`$GITHUB_RUN_ID`), while one it can't read leaves the variable as it was. What
a command substitution prints is never taken for the ID, even when the command
is given it: `$(gh api … --jq 'select(.id != $RUN_ID)')` picks another run. A
github-script script that refers to `workflow_run` anywhere is still reported,
as in 1.4.7. The ID only names a run. It is not pull request
content, so handing it to anything but a download is not reported and does not
make the analysis `incomplete`.

Pull request data looked up while the job runs (`gh pr view`, `gh api …/pulls`)
counts as pull request content. For WF011 it counts as mutable, because the
lookup happens after the approval. The finding shows where the value came from,
for example `${{ env.SHA }} (from github.event.pull_request.head.sha)`. Within one `run:` script, shell variables are followed line by line
(`REF=…`, `export`, `declare`, `local`, `readonly`, `read … <<< …`), including
values read from `$GITHUB_EVENT_PATH` with the head commit or branch named;
a later fixed assignment clears one. The script sinks also include `git pull`
and `git worktree add` of such a value, `git remote add NAME <pull request
URL>` followed by a command that uses `NAME`, a `gh pr diff` or download
written to a file that `git apply`, `git am`, `patch`, `tar` or `unzip` later
reads, package installs from a Git URL or archive (`pip`, `npm`, `yarn`,
`pnpm` and others) built from pull request data, and
`downloadTarballArchive` / `downloadZipballArchive` in `actions/github-script`.

Expressions are parsed, not searched for text, so every spelling of a path is
the same path: `github.event['pull_request']['head']['sha']`, any letter case,
and `fromJSON(toJSON(github.event)).pull_request.head.sha`. Array elements are
one element: `github.event.workflow_run.pull_requests[0].head.sha` and
`.head_commit.id` are the triggering run's pull request commit; the list itself
used whole is described below. A pull request
number (`github.event.number`, `pull_request.number`, `issue.number`) counts once
`format()` or literal text puts it in a `refs/pull/` or `pull/<number>/`
reference. A `}}` inside a quoted string (`'a}}b'`, with `''` as an escaped quote)
does not end an expression.

A quoted heredoc that only writes a file (`cat > notes.txt <<'EOF'`) is text,
and its body is not read for commands, unless the script names that file again
later, the body goes to `$GITHUB_ENV` or another variable's file, or another
command such as `bash` reads it.

WF010 is about pull request *code* reaching a privileged job. Script and
template injection, where untrusted event text (`${{ github.event.comment.body }}`,
a branch name, a title) is expanded into a `run:` step, is a different flaw and
is not reported; zizmor's `template-injection` audit covers it.

**Fail-closed.** In a `pull_request_target`, `workflow_run` or `issue_comment`
job, event data that reaches a script, a step's or job's `env:`, or an action
other than `actions/upload-artifact` and `actions/labeler`, in a form whose
content can't be told (the event or a part of it that holds pull request
content used whole, as in `toJSON(github.event)`; a computed index such as
`github.event[inputs.key]`; an expression that can't be parsed), makes the
analysis `incomplete` rather than `complete`. So does a `uses:`, `container:`
or service `image:` chosen by an expression, and so do these, because what
runs can't be followed:

- a pull request number passed through `fromJSON()`, or through a `format()`
  whose text can't be rendered;
- pull request content given in a `with:` input to an action other than
  `actions/checkout`, `actions/upload-artifact` and `actions/labeler`, since
  what the action does with it isn't read. The one exception is the pull
  request's immutable commit SHA (`head.sha`, `workflow_run.head_sha`,
  `merge_commit_sha`, `head_commit.id`) given as the whole value of an input
  that labels a report, such as a test reporter's `commit:` or a coverage
  tool's `override_commit:`. It still counts when the input's name has a word
  that selects or runs code (`ref`, `sha`, `branch`, `rev`, `repository`,
  `script`, `run`, `command`, `args`, `path`, `pr`, `patch` and others, so
  `head-sha:` counts), when the action's name says it fetches or changes Git
  content (`checkout`, `fetch`, `clone`, `download`, `git`, `merge` and
  others), and for branch names and other mutable references;
- a script that uses pull request content and also `eval`, a command whose name
  comes from a command substitution (`$(printf git) checkout …`, or backticks),
  or an indirect expansion (`${!name}`). A substitution that only builds an
  argument or a value (`git commit -m "$(…)"`, `files=$(gh api …)`) does not
  count. With an indirect expansion, any variable that holds pull request content counts;
- a GitHub source archive (a `zipball` or `tarball` endpoint,
  `codeload.github.com` or `github.com/OWNER/REPO/archive/`) downloaded by a
  script, or `git` that fetches, pulls, checks out, switches, resets, clones or
  adds a worktree, or an archive request, run from an `actions/github-script`
  script, when its repository or ref is a value Remit can't see: a variable
  with no known value, a command's output, a step output, a script variable
  or an expression. A literal, the run's own commit and ref (`github.sha`,
  `$GITHUB_SHA`, `context.sha`), the pull request's base, this repository's
  name (`github.repository`, `{owner}/{repo}`, `context.repo`) and a variable
  set to one of these stay `complete`; so do a new branch name
  (`checkout -b`, `switch -c`) and an archive saved apart that nothing opens.
  An unknown ref in other `git` commands and in `actions/checkout` is not
  covered.

**The pull request list of a `workflow_run` event.**
`github.event.workflow_run.pull_requests` is not event data whose content
can't be told: each entry holds only the pull request's id, number and URL and
the branch, commit and repository of its head and of its base. Used whole (as
in `toJSON(github.event.workflow_run.pull_requests)` in a step's `env:`, one
entry of it, or an entry's `head`), it is followed as far as what is read from
it can be told:

- Handed to a step that only reads it (a script, a script file, an action's
  `env:`, `actions/github-script` through its `env:`, `$GITHUB_ENV`, a file, a
  local action's input), it is data, and the analysis stays `complete`.
  Written into a github-script `script:`, it is pull request content given to
  the script input, as a named reference is: the analysis is `incomplete`
  unless the script brings content in by it. A comparison or test
  of it (`… != null`, `contains(toJSON(…), 'x')`) is not a value from it.
- A value read from it whose text names the head (`jq -r '.[0].head.sha'`,
  `.[0]["head"]["ref"]`, `prs[0].head.sha` in `actions/github-script`) is pull
  request content: like `github.event.workflow_run.head_sha` when only the
  commit is read, otherwise like `head_branch`, which can move. It is followed
  as any pull request reference, and a step that brings it in is reported,
  with the source shown as `github.event.workflow_run.pull_requests: head.sha`.
- Any other value read from it may be the base: the base itself, a field not
  named, or a value whose text names both ends (`select(.head.ref == "x") |
  .base.sha`). It is not reported. When it selects what a step brings in,
  the analysis is `incomplete`. In `actions/github-script` the list written
  into the script as an expression is not the script naming a pull request:
  what it reads from the list decides, as it does through `env:`. A script
  that names the pull request in its own text (`context.payload.workflow_run`,
  `head_sha`) is judged by that text, as before.
- A value can leave the list in ways that are not followed: a pipe into a
  loop, a file, an output written by a group of commands
  (`{ …; } >> "$GITHUB_OUTPUT"`) or by a script file. So where an expression in
  the workflow, or in local code it calls, reads the list whole, a step that
  brings in anything that is neither a fixed value nor a value followed from
  the list makes the analysis `incomplete`: an `actions/checkout` whose `ref`
  or `repository` is read from an output, an input or a variable, a `git`
  command that checks out or fetches a word that isn't fixed, or a download or
  package install (as listed above) from a URL that isn't fixed. A later line
  of the same script that brings in pull request content Remit can follow is
  still reported.
- Given in a `with:` input to an action from another repository, other than
  `actions/checkout`, `actions/upload-artifact` and `actions/labeler`, it makes
  the analysis `incomplete`, as other pull request content does. So does a
  computed index into it.

`github.event.workflow_run` and `github.event` used whole are still event data
whose content can't be told. Script files are not read, so one that is handed
the list is taken to only read it, as one handed a pull request reference is;
so is an action from another repository that gets the list in its `env:`.

Steps unchanged from the base are not reported again. Other string manipulation
inside a script, and files passed between jobs, are still not traced.

## WF011: mutable reference after approval (TOCTOU)

Some privileged workflows wait for a maintainer first: a label
(`types:` of `labeled` only, or an `if:` that requires a named label: `github.event.label.name == 'x'`
or `contains(github.event.pull_request.labels.*.name, 'x')`; a side of `||` that requires
`github.event_name == 'push'` or another event the job is not privileged for needs no label),
an environment approval, or a comment command from a checked commenter. If the
job then checks out a pull request reference that can move — a branch name
(`head.ref`, `github.head_ref`, `workflow_run.head_branch`), `refs/pull/N/head`, the
head repository's default branch, or `gh pr checkout` — the author can push new
commits after the approval and before the checkout. The code that runs is not the
code that was reviewed.

Anyone who can see a public repository can comment, so an `issue_comment` job
counts as gated only when the job, or a job it lists in `needs`, checks who
commented: an `if:` that requires `author_association` to be `OWNER`, `MEMBER` or
`COLLABORATOR`, or `github.actor`, `github.triggering_actor` or the comment's
`user.login` to equal a named user, a
collaborator permission lookup (`getCollaboratorPermissionLevel`,
`…/collaborators/…/permission`), or a slash-command action with a `permission`
or `permission-level` input. A check of the comment's text alone, such as
`contains(github.event.comment.body, '/ok-to-test')`, is not a gate, and a pull
request checkout there is WF010.

Conditions are parsed. A check must hold on every path to `true`: in `a && b`
either side can be the gate, in `a || b` both must be. A negated check
(`!contains(...labels...)`, `github.actor != 'dependabot[bot]'`) lets everyone
else through and is not a gate, so such a job gets WF010, not WF011 with
pinning advice. `types: [labeled, opened]` also runs on open and is not a label
gate. When a job that used to wait for approval no longer does, an existing
pull request checkout is reported again as WF010 with `gateRemoved`. When a
comment gate's condition starts letting someone through that it did not before,
for example another `github.actor`, or a named user in place of an
`author_association` check, the checkout is reported as WF010 with
`gateChanged` (`before` and `after` list who each condition lets through).
Narrowing who is let through stays quiet.

WF011 replaces WF010 for these cases. Checking out the immutable
`github.event.pull_request.head.sha` (or `workflow_run.head_sha`) is not TOCTOU
and stays WF010, since the job still runs pull request code with privileges.
The `issue_comment` event carries no pull request commit, so for comment
commands the fix is to have the command name the approved commit SHA and check
out exactly that.

## WF012: Actions cache in a privileged job

Pull request code that runs in a `pull_request_target`, `workflow_run` or
`issue_comment` job shares the Actions cache of the branch the workflow runs on,
and can write entries to it. A job that later restores that cache while it
publishes, deploys or holds secrets builds with whatever was planted. WF012 is
reported when a job with write scopes, `id-token: write`, secrets or an
environment, or any job in a dedicated release workflow (one that runs on
`release` or pushed tags, and otherwise only by hand), newly restores files from
the cache:

- `actions/cache` or `actions/cache/restore` (`actions/cache/save` only writes);
- `actions/setup-node`, `setup-python` or `setup-java` with a `cache:` input;
- `actions/setup-node` v5 or later without `package-manager-cache: false`, which
  caches npm when `package.json` names npm as its `packageManager`;
- `actions/setup-go` with `cache: true`, or v4 or later unless `cache: false`;
- `actions/setup-dotnet` with `cache: true`, `ruby/setup-ruby` with
  `bundler-cache: true`, `astral-sh/setup-uv` with `enable-cache: true`,
  `Swatinem/rust-cache`, and `gradle/actions/setup-gradle` unless
  `cache-disabled: true`.

So a version bump that turns caching on, such as `setup-node@v4` to `@v5`, is
reported. A version that can't be read from the reference (a SHA or a branch)
is not assumed to turn on a default. Changing what is cached by an action that
already cached (`cache: npm` to `cache: pnpm`) is quiet, and so is a job that
gains privileges while it already used the cache (WF001 or WF004 report that).
Steps in local composite actions count, with the finding on the action file.

## WF013: checkout keeps the token

`actions/checkout` keeps the job's token for later Git commands unless
`persist-credentials: false` is set. Before v6 it is written to the
repository's `.git/config`, where a later step can read it and a workspace
upload can publish it; from v6 it is kept in a file outside the workspace, still
readable by later steps. WF013 is reported when a checkout had
`persist-credentials: false` and no longer does, including when the value
becomes an expression. Each checkout is first matched to the same step on the
base side: by its `id` if it has one, otherwise by its place among the unchanged
steps around it and its `repository` and `path`. So a checkout that is added or
deleted is not mistaken for one that changed, and a safe checkout added
elsewhere can't hide one that lost the setting. When the steps can't be told
apart (a safe checkout disappeared and an unsafe one of the same repository and
path appeared after a move or rewrite, or a safe copy was added directly beside
the changed one), the finding is still reported, worded as a change to the job's
checkouts, with `"match": "ambiguous"`. It applies when the
token is worth taking: the job can write, uses the repository's default
permissions, or passes a custom `token:`. Checkout v1 did not keep the token, and
a new checkout without the setting is quiet.

## Local code

Steps are followed into code the repository itself provides:

- local composite actions, `uses: ./path` (reading `path/action.yml` or
  `action.yaml`; JavaScript and Docker local actions are not followed). A local
  path takes no `@ref`, so an `@` is part of the path (`./actions/@scope/publish`).
  In Git mode, paths are read literally: Git's pathspec syntax (`:/`, `:(glob)`,
  wildcards) never selects another file;
- local reusable workflows, `uses: ./.github/workflows/name.yml`, whose jobs run
  with the calling job's permissions and secrets.

GitHub's same-repository form, `uses: $/path`, is followed the same way and is
never reported as third-party code.

A `uses: ./path` step reads from the workspace, so earlier `actions/checkout` steps
in the job are taken into account when their inputs are literal:

- this repository checked out into a folder (`path: tools`) makes
  `./tools/.github/actions/x` this repository's `.github/actions/x`;
- another repository (`repository: owner/other`) checked out into a folder, or at
  the workspace root, makes the actions under it third-party code from that
  repository (WF009).

References are followed up to ten levels deep, GitHub's own limit, cycles are
cut, and paths that leave the repository are refused. A workflow whose own file didn't change is
still examined when a local file it reaches did. A local reference that can't be
read or parsed makes the analysis `incomplete` for every job that reaches it. Actions and reusable workflows from other
repositories are not fetched.

## Matrices and expressions

Expressions are not evaluated, with two narrow exceptions. One is the
comparison of a new job with removed ones (WF010, above), where a step's `if:`
is reduced with each matrix row's values. The other: a `workflow_run` job's
`if:` (or that of a job it needs) is checked for whether it rules out runs caused
by pull requests. If the condition is definitely false whenever
`github.event.workflow_run.event` is a pull request, review, comment, merge queue
or `workflow_run` event, as with `github.event.workflow_run.event == 'push'`, the
job can't receive pull request content through that trigger and WF010/WF011 stay
quiet for it. Anything that can't be decided, such as a function call or another
property, counts as possibly true, so the check only ever errs toward reporting.
So does a comparison between values of different types: GitHub converts those to
numbers, which makes `1 == '1'`, `null == ''` and `'0x1' == 1` true, and Remit
doesn't try to reproduce that. As in GitHub, `a || b` and `a && b` give one of
their operands, not `true` or `false`, so `(... == 'push' || 'x') != true` is
read as always true. Chains of `||`, `&&` and comparisons can be any length. A
condition with more than 20,000 tokens, or parentheses, `!` and function
arguments nested more than 50 deep, is not evaluated and rules nothing out.
A `workflow_run` `branches:` filter is not enough on its own: a fork's pull request
can come from a branch with the same name.

A `runs-on`, runner group or `environment` value
of exactly `${{ matrix.<field> }}` is resolved against the job's matrix if:

- the matrix is static (no `${{ }}` anywhere in it);
- it has at most 256 rows after `exclude` and `include`, applied in GitHub's
  order (excludes first; an include entry extends every row it doesn't
  contradict, otherwise it becomes a new row);
- every row has a non-empty string for that field.

Matrix field names are case-insensitive. Hyphens are allowed
(`matrix.runner-name`). Two keys that differ only by case make the matrix
unresolvable.

A `runs-on` label or group that is one expression is also resolved when it picks
among literal labels: `&&`, `||`, comparisons, `!` and the functions that return
`true` or `false` are read, each value an `&&`/`||` chain can give is a label it
can pick, and a condition that can't be decided gives both. A property whose
value can't be known (`vars.RUNNER`, `inputs.runner`) is kept as that unknown
label. A matrix field used inside a longer expression, and any other function
(`format()`, `fromJSON()`), leave the selection unresolved. `environment` values
are not resolved this way.

Any other expression is unresolved. If an unresolved selector and its matrix are
identical on both sides, they're assumed to select the same thing and this
assumption is recorded in the report's `assumptions`. A changed unresolved
selection is reported (WF005/WF007) and makes the analysis `incomplete`.
