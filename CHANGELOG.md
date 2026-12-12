# Changelog

## Unreleased

- **The setup guide's installation check works.** Its second pull request added a
  job asking for `contents: read` and promised one WF001 finding, but a new job's
  `read` scopes are not reported, so it got none. The fixture now asks for
  `contents: write`, which gives exactly one.
- **Documentation and metadata agree.** The README lists WF010's `medium`
  severity and notes that a new job's `read` scopes are not reported; the
  release checklist in CONTRIBUTING.md has the steps releases actually take
  (tag and GitHub release, then the hosted contract on the pin branch); the
  Action's description matches the package's; the package lists its author
  and changelog; the issue chooser's help link goes to the README, which
  covers what it promises.

## Version 1.4.8 — 2026-12-10

From running Remit 1.4.7 on 121 more open pull requests, found by searching
GitHub for pull requests about `pull_request_target` and `workflow_run`
workflows. It reported 423 findings in 64 of them. Four reports were wrong in
three ways: a download of the triggering run's artifact was missed, a finding
called a download new in a job that removed jobs had been merged into, and two
analyses were called `incomplete` over a list whose content is known. Two
reviews of the fixes found cases next to them that had to stay right, and two
older mistakes, fixed here as well. With the fixes, those 121 diffs differ only
in the four reports: one finding more, one reworded, and two analyses
`complete` instead of `incomplete`. Audited, five differ: the same new finding,
one of the two analyses `complete` (the other has one diagnostic fewer), a
diagnostic with a more precise reason, and two findings that now also list a
download followed into a local action. The 52 reports of the previous round are
the same, as diffs and as audits, and so is the 74-case replay.

- **WF010 follows the triggering run's ID to the download.** A `workflow_run`
  job that passed `github.event.workflow_run.id` to a reusable workflow, where
  `actions/download-artifact` was given `run-id: ${{ inputs.run_id }}`, was not
  reported: a download counted as the triggering run's only when its own step
  named `workflow_run`. The ID is now followed the way a pull request reference
  is: through workflow, job and step `env:`, `$GITHUB_ENV`, step and job
  outputs, and the inputs of local composite actions and reusable workflows
  (with declared defaults, and a composite action's outputs and `$GITHUB_ENV`
  writes back to its caller). It counts where it selects a run's artifacts:
  `actions/download-artifact`'s `run-id`, the run `gh run download` names, a
  script that requests `/actions/runs/<run>/artifacts` and then downloads, and
  `downloadArtifact` in `actions/github-script` when a `run_id` the script
  passes is the ID, written there or set from it in a script variable. A
  variable given something else no longer holds it: in an `env:` mapping any
  other value replaces it, and in a script or `$GITHUB_ENV` a value Remit can
  read does (a literal, `github.run_id`, `$GITHUB_RUN_ID`), while one it can't
  read leaves the variable as it was. What a command substitution prints is
  never taken for the ID, even when the command is given it
  (`select(.id != $RUN_ID)` picks another run). The ID only names a run. It is
  not pull request content, so handing it to anything but a download reports
  nothing and leaves the analysis `complete`. A download that lands apart from
  the job's code and is only read is still quiet. In a job that was already
  reported, a download found this way comes after the job's other sources of
  the same severity, so it is listed in `alsoBringsIn` and the code scanning
  alert stays the same alert.
- **WF010 says when a download or checkout moved with its job.** Five jobs that
  each downloaded the triggering run's artifact were merged into one matrix
  job, and the finding said the new job "now brings in pull request content",
  beside WF004 and WF009 findings for the same job that already said "looks
  moved, not added". WF010 now says so too and names a removed job in
  `movedFrom`: "Job upload runs on workflow_run and brings in pull request
  content (actions/download-artifact), as job upload-api and 4 other removed
  jobs did before this change: it looks moved, not added. Compare the jobs."
  The severity and the recorded `after` are unchanged, so a code scanning alert
  keeps its fingerprint. This is said only when, in every row of its matrix,
  the new job is one of the removed jobs step for step: the same steps in the
  same order, each running the same script or action with the same inputs and
  `env:` under the same condition, in a job that starts the same way (its
  `if:`, the jobs it waits for, runner, container, services, environment,
  `defaults` and `env:`). And only when the new job gains nothing on the way:
  no trigger or trigger setting, token permission or secret that the removed
  job did not have, no source it did not bring in the same way, and the same
  local actions and reusable workflows, unchanged. A step that names another by
  its id is compared by that step's place, a matrix row read whole
  (`toJSON(matrix)`) or in a local action counts as read, and a job that reads
  its own name or its workflow's (`github.job`, `github.workflow`) must keep
  both. A job that reaches local code the comparison can't read (a JavaScript
  or Docker action, a file a composite action runs from its own directory, an
  action chosen by an expression) is reported as new. Jobs that wait for a
  label, an approval, a check in a needed job or a merge are not compared. When
  one removed job ran an artifact with a read-only token and another held the
  write token, the job that replaces both is still reported as new.
- **`github.event.workflow_run.pull_requests` used whole no longer makes the
  analysis incomplete by itself.** A step given
  `toJSON(github.event.workflow_run.pull_requests)`, to find the pull request a
  run belongs to, made the analysis `incomplete`, as `toJSON(github.event)`
  does. Unlike the event, that list holds nothing but pull request references:
  each entry is the pull request's id, number and URL and the branch, commit
  and repository of its head and of its base. A step that only reads it now
  leaves the analysis `complete`. A value read from it that names the head
  (`jq -r '.[0].head.sha'`, `prs[0].head.ref`) is followed like
  `github.event.workflow_run.head_sha` or `head_branch`, and a step that brings
  it in is reported as WF010. In a job that was already reported, it comes
  after the job's other sources of the same severity, so the code scanning
  alert stays the same alert. Any other value read from it may be the base: it
  is not reported, and when it selects what a step brings in, the analysis is
  `incomplete`; a later line of the same script that brings in the pull
  request's head is still reported. A value can also leave the list in ways
  Remit does not follow (a pipe into a loop, a file, an output written by a
  group of commands or by a script file), so in a workflow that reads the list
  whole, a checkout or fetch of anything, or a download or package install from
  a URL, that is neither a fixed value nor a value followed from the list makes
  the analysis `incomplete` too. Given in an input to an action from another
  repository, the list still makes the analysis `incomplete`, as other pull
  request content does, and so does a computed index into it.
  `github.event.workflow_run` and `github.event` used whole are unchanged. This
  changes one expectation of 1.4.7's tests, which asserted that the list used
  whole is event data whose content can't be told.
- **Of two checkouts of one pull request reference, the one that opts out is
  reported.** When a job checked out the same reference twice, only the first
  checkout was looked at. If only the second set
  `allow-unsafe-pr-checkout: true`, the finding did not say so, and a job that
  already set it on one of them was reported as newly setting it when its
  steps were reordered. The checkout that sets it now stands for the others.
- **A request that only deletes is not a download.** In a `workflow_run` job,
  a script that looked up the triggering run's artifacts with `gh api` and
  deleted them with `curl -X DELETE` was reported as bringing in pull request
  content. A command that only deletes (`-X DELETE`, `--request DELETE`,
  `--method=DELETE`) is no longer counted as a download. Another command in
  the script that downloads still is, and so, as before, is a `curl` that
  lists the run's artifacts.

Recorded runs: CI on pull request
[#74](https://github.com/adi271213/remit/actions/runs/48667397607), and the
[hosted contract](https://github.com/adi271213/remit/actions/runs/48673496120).

## Version 1.4.7 — 2026-12-09

From running Remit 1.4.6 on 52 more open pull requests that move
`pull_request_target` workflows to safer patterns. It reported 15 findings in
nine of them. Two described a migration done the recommended way wrongly: a
`workflow_run` job that only reads an artifact was told to run pull request
code under `pull_request`, and a job that forks' pull requests had always
started was said to have stopped keeping them out. The first is reworded and
the second is no longer reported. The other 13 findings are the same, and so
is the 74-case replay.

- **WF010 says how to keep a downloaded artifact as data.** For an artifact
  from the triggering run the finding ended "Run pull request code under the
  pull_request trigger instead", which the privileged half of a split already
  does. It now says what would make the later step dangerous (that step, or a
  tool it calls, running or loading a file from the artifact) and gives the
  fix: download the artifact outside the workspace and read it from there, with
  `path: ${{ runner.temp }}/artifact` as the example for the download actions
  and a directory under `$RUNNER_TEMP` for a script. A job that does so and
  only reads the files is not reported. Before the advice the finding says what
  it knows: with no `path:`, that the action puts the artifact in the
  workspace; otherwise, as for a path taken from an earlier step's output, that
  Remit could not tell that the download lands apart. When the download already
  lands apart from the job's code, the finding says that instead, lists what
  may not be done with it, and says to keep it, and anything unpacked or copied
  from it, outside the workspace: an archive unpacked with `unzip pr.zip` in
  the workspace is reported, and the same archive unpacked under `$RUNNER_TEMP`
  and read from there is not. The severity and the recorded `after` are
  unchanged, so a code scanning alert keeps its fingerprint. Checkouts and
  fetches are worded as before.
- **WF003 no longer says a job stopped keeping forks out when it never did.**
  In a workflow with `pull_request_target` and `workflow_run` triggers, a
  condition such as `github.event_name == 'pull_request_target' && …` only
  picks one of the triggers: forks' pull requests could start the job all
  along. Moving that job to `workflow_run` was reported as "no longer keeps out
  pull requests from forks". It is now quiet when the move opens nothing. When
  the job waited for a person (a required label, an environment approval, a
  trusted commenter, or a check in a needed job) and the moved job waits for
  none, the finding stays and says what was lost ("no longer waits for a
  label"), with the same recorded `before` and `after`. The move is also still
  reported when the job kept forks out of the trigger it ran on (a
  same-repository check beside the event name), or when no pull request could
  start it (`github.event_name == 'push'`).

Version 1.4.6 was not uploaded to PyPI. On PyPI this version follows 1.4.5
and includes the 1.4.6 change.

Recorded runs: CI on pull requests
[#68](https://github.com/adi271213/remit/actions/runs/48376426800),
[#70](https://github.com/adi271213/remit/actions/runs/48380474997),
[#71](https://github.com/adi271213/remit/actions/runs/48382624679) and
[#72](https://github.com/adi271213/remit/actions/runs/48387425817),
and the [hosted contract](https://github.com/adi271213/remit/actions/runs/48390610427).

## Version 1.4.6 — 2026-12-09

A job that a pull request moves into another workflow file already had its
WF001 permission findings worded as moved rather than added. Its secret
references (WF004) and the third-party actions it runs (WF009) did not: a job
moved into a new file re-reported every secret it forwards and every action it
runs as newly introduced, which on a real `pull_request_target` →
`workflow_run` split was most of the findings for the moved job. Other results
are unchanged.

- **Moved secrets and actions read as moved, not added (WF004, WF009).** When a
  privileged job leaves one file and a new job elsewhere references a secret it
  held (WF004) or runs a third-party action it held (WF009), the finding is
  reworded to say the access looks moved and names the job it moved from
  (`movedFrom`), as WF001 already does for a moved job's permissions. Matching
  is by exact secret name and by normalized `owner/repo[/path]` action target.
  Nothing is suppressed: a genuinely new secret or action, held by no removed
  job, is still reported as added.

Published as a GitHub release only. It was not uploaded to PyPI, where this
change arrives with 1.4.7.

Recorded runs: [CI on pull request #65](https://github.com/adi271213/remit/actions/runs/48336143994).

## Version 1.4.5 — 2026-12-08

From running Remit 1.4.4 on 36 more open pull requests that move
`pull_request_target` workflows to safer patterns. Three reported a `high`
WF010 for a job that was gated or kept the download as data, one gave 17
runner findings for a change that only kept forks off custom runners, one
stopped with an error, and in two a checkout of the pull request was missed.
On the same
36 pull requests there are no `high` findings and no errors. There are four
`medium` findings, each for a gate Remit can't read: one that 1.4.4 rated
`high`, and three in two pull requests where 1.4.4 missed the checkout. The 20
pull requests from the 1.4.4 run and the 74-case replay give the same results
as before.

- **WF010 names a gate it can't read, as `medium`.** A job that waits for a
  needed job's output (`if: needs.pr-gate.outputs.opted-in != 'false'`), where
  that job looks like an approval, label or permission check, is reported as
  `medium`, labelled `Medium, gate not verified`, with the check in
  `after.unverifiedGate` and a request to confirm it requires a maintainer's
  approval of the exact commit. Before, such a job was `high`. Paths filters
  and other outputs are not taken for gates, and removing such a check is
  reported as a removed gate.
- **A checkout with `allow-unsafe-pr-checkout` and an output as its ref is
  pull request content.** The option matters only for a fork's pull request,
  so a checkout that sets it and takes its `ref:` from a job or step output,
  an input or a variable is reported. Before, it was missed.
- **Named registry installs don't run a download.** `npm install --global
  some-cli@2.1.0`, `pip install ruff==0.6.1`, `cargo install`, `go install
  module@version` and similar installs by name no longer make a download in
  the workspace count as run. Installs from paths, requirements files or the
  project itself still do.
- **Only `$RUNNER_TEMP` paths that lead to a download name it.** A sibling
  directory such as `$RUNNER_TEMP/tool-venv` beside the download no longer
  makes a step count as reading it.
- **WF005 reads `runs-on` expressions that pick labels.**
  `${{ cond && 'ubuntu-24.04' || 'my-runner' }}` is read as the labels it can
  pick. Rewriting it is reported only when it can pick a new custom label, or
  when a fork's pull request can newly reach one (recorded in `before.forks`
  and `after.forks`). An unknown property such as `vars.RUNNER` is kept as an
  unknown label: the same one on both sides compares equal, a new one is
  reported and leaves the analysis `incomplete`.
- **One WF005 per runner change in a workflow.** The same change in several
  jobs is one finding that names the jobs and lists them in `jobs`.
- **`repository-projects` is a known permission scope.** It was an error.
- **WF009 doesn't ask to pin an action already pinned to a full commit SHA.**

Recorded runs: [CI on pull request #60](https://github.com/adi271213/remit/actions/runs/48093201085)
and the [hosted contract](https://github.com/adi271213/remit/actions/runs/48121714158).

## Version 1.4.4 — 2026-12-07

From running Remit on 20 open pull requests that split `pull_request_target`
workflows into an unprivileged `pull_request` workflow and a privileged
`workflow_run` workflow. Of 71 findings, 25 were noise, and one change a
reviewer should see was reported only as a new trigger. On the same 20 pull
requests, WF010 findings fell from 9 to 0 and WF001 findings from 30 to 16;
every write scope is still reported, and that change now has its own finding.

- **WF010 follows data into more places.** A download or fetch stays quiet
  only while nothing can run it; these are now read instead of assumed to run
  it:
  - local composite actions handed the download, with their inputs filled in,
    and downloads made inside a composite action, judged with the calling
    job's later steps;
  - in `actions/github-script`, paths built with `path.join` and
    `process.env.RUNNER_TEMP`, an `exec.exec('unzip' | 'tar', …)` to a
    directory apart, and modules loaded from the workspace outside the
    download;
  - a directory that a checkout of this repository's default branch doesn't
    have, such as `.pr`; tool directories (`.github`, `.husky`, `node_modules`
    and others) still fire;
  - actions that only call the GitHub API (`actions/labeler`,
    `actions/first-interaction`, `actions/stale` and others);
  - `git fetch` of a pull request, which only adds commits: it fires once a
    visible command writes them out (`git checkout`, `worktree`, `reset`,
    `show`, `apply` and others, or any program from `github-script`).
- **WF001 reports read scopes only where they matter.** A read scope added to
  an existing job is reported for `security-events`, `vulnerability-alerts`
  and `models` only. `actions: read` and `contents: read` show nothing the
  repository's readers can't see.
- **Moved access is labelled as moved.** When a new job gets a scope that a
  job removed or narrowed in the same change had, WF001 says the access looks
  moved and names that job in `movedFrom`.
- **WF003 reports a removed fork check or gate.** A privileged job that no
  longer keeps out forks' pull requests, or no longer waits for a label or
  approval, is reported even when it runs no pull request content: for
  example a cleanup job moved from `pull_request` to `pull_request_target`
  that loses its same-repository `if:` and keeps its deploy token.
- A label check now counts as required when the other side of `||` reads a
  payload the job's event doesn't carry (`github.event.workflow_run.event ==
  'pull_request'` on an `issue_comment` run).
- `$RUNNER_TEMP` paths no longer get a doubled slash
  (`$RUNNER_TEMP//pr`) inside the analysis.

The 74-PR replay now expects 34 findings, not 39: the five `contents: read`
WF001 findings in three of its cases are gone, and their `id-token: write`
findings remain. Everything else is unchanged.

Recorded runs: [CI on pull request #57](https://github.com/adi271213/remit/actions/runs/47906379840)
and the [hosted contract](https://github.com/adi271213/remit/actions/runs/47920922481).

## Version 1.4.3 — 2026-12-05

- **WF010 sees more ways to fetch a pull request.** Each was reported
  `complete` with no finding before:
  - `git` run from an `actions/github-script` script (`exec.exec`,
    `getExecOutput`, `execSync`, `execFile`, `spawn`) that fetches, pulls,
    checks out, switches, resets, clones or adds a worktree for a `pull/` ref
    or the pull request's commit or branch. A `pull/` ref or branch is WF011
    behind an approval gate; the commit SHA is low.
  - `gh api …/zipball/…` and `…/tarball/…` of the pull request's commit.
  - A `codeload.github.com` archive downloaded with `curl` or `wget`.
  - The same `git` commands run through a shell from a script
    (`exec.exec('bash', ['-c', 'git fetch …'])`), `gh pr checkout` run from a
    script, and a pull request commit passed to the script through the step's
    `env:` and read as `process.env.NAME`.
  - A zipball, tarball, `/archive/` or `codeload.github.com` URL requested from
    a script (`fetch`, `github.request`) that reads the pull request's commit
    or branch.
  - Archives downloaded by a one-line script or PowerShell in a `run:` step
    (`python -c … urlretrieve`, `node -e … https.get`, `iwr`).
- **Commands after a download on the same line are followed.** A download saved
  apart from the job's code stays quiet only while nothing opens it;
  `curl -o pr.zip … && unzip pr.zip && ./build.sh` is now reported like the
  same commands split across steps.
- **A fetch by a value Remit can't see is `incomplete`, not `complete`.** In a
  privileged job, a GitHub source archive downloaded by a script, or `git` that
  fetches or checks out, or an archive request, run from `actions/github-script`,
  makes the analysis `incomplete` when its repository or ref is a variable with
  no known value, a command's output, a step output, a script variable or an
  expression. Literals, the run's own commit and ref, the pull request's base,
  the repository's own name, new branch names and archives saved apart and
  never opened stay `complete`. It is never a finding.

Recorded runs: [CI on pull request #54](https://github.com/adi271213/remit/actions/runs/47525347106)
and the [hosted contract](https://github.com/adi271213/remit/actions/runs/47529718670).

## Version 1.4.2 — 2026-12-04

- **WF010 and WF011 have a severity.** WF010 is `high` when the pull request
  author can bring content in without review, and `low` (gated hardening) when
  the job waits for a label, environment approval or checked comment command
  and then checks out the approved, immutable commit. WF011 is `medium`.
  `remit audit` and the Markdown summary list high findings first; SARIF levels
  are `error`, `warning` and `note`. Nothing is suppressed by severity, and
  other rules are unchanged.
- **One WF010 per job.** A job that brings pull request content in more than
  once gets one finding, led by its most severe source, with the others in the
  message and in `after.alsoBringsIn`.
- **A commit SHA given to a reporter is not `incomplete`.** The pull request's
  immutable SHA as the whole value of an input such as a test reporter's
  `commit:` or a coverage tool's `override_commit:` no longer makes the
  analysis `incomplete`. Inputs and actions that can select or run code
  (`ref`, `sha`, `head-sha`, `script`, a `checkout` or `git` action and
  others), branch names and the whole event still do.
- **`allow-unsafe-pr-checkout` is named.** A pull request checkout that opts
  out of `actions/checkout`'s fork protection says so in its finding
  (`after.allowUnsafePrCheckout`), and adding the opt-out to an existing
  checkout is reported on a pull request diff.
- **Label gates see past other events.** `github.event_name == 'push' || (… a
  required label …)` is a label gate for a `pull_request_target` run, since that
  run can't take the push side. `!=`, `startsWith` and an event the job is
  privileged for are not skipped.
- SARIF fingerprints ignore `alsoBringsIn`, `allowUnsafePrCheckout` and a
  WF010's `gate`, so existing alerts keep their identity.

Recorded runs: [CI on pull request #50](https://github.com/adi271213/remit/actions/runs/47248257215)
and the [hosted contract](https://github.com/adi271213/remit/actions/runs/47318748647).

## Version 1.4.1 — 2026-12-03

Fewer WF010/WF011 false positives, with no finding lost. On a blind sweep of 50
active public repositories, audit findings fell from 65 to 32 and confirmed
false positives from 40 to 7. Every exploitable finding and every hardening
finding is still reported. The 74-PR replay is unchanged.

- **Artifacts are followed to where they land.** A downloaded artifact
  (`actions/download-artifact`, `dawidd6/action-download-artifact`,
  `downloadArtifact` in `github-script`, `gh run download`, or `curl` of an
  artifact URL) is quiet only when it lands apart from the job's code
  (`$RUNNER_TEMP`, `/tmp`, or a new subdirectory of a workspace with no
  checkout over it) and no later step runs it. These still fire:
  - downloads into the workspace (no `path:`, `.`, or the checkout);
  - extraction or copying out of the artifact;
  - executing, sourcing or piping its files into a shell, or using it as a
    local action;
  - writing values from it to `$GITHUB_ENV`, `$GITHUB_PATH` or step outputs
    that a later step uses;
  - running build tools over the workspace afterwards.
- **More trusted gates are parsed.** `contains(fromJSON('[…]'), …)` is
  evaluated, so a list of only `push`/`workflow_dispatch` events rules out pull
  requests. These same-repository checks now rule out fork pull requests:
  - `head_repository.full_name == github.repository`;
  - `head.repo.id == repository.id`;
  - `pull_requests[0].head.repo.id`;
  - `fork == false`.

  `pull_request.merged == true` trusts only an immutable ref (`head.sha`,
  `merge_commit_sha`). A branch checkout still fires, since the fork can still
  push to it. `github.actor` and the pull request author's login are not gates.
- **Shell comments are ignored.** A commented-out `# gh run download` is no
  longer a download, and evidence no longer quotes comments.
- **Runner citations respect `if:`.** A step whose condition rules out every
  trigger the job runs on (`github.event_name != 'pull_request_target'`) is no
  longer cited as running the content.
- **Not changed: a `workflow_run` is not trusted from its triggering workflow's
  triggers.** GitHub matches triggering workflows by name, and a fork pull
  request runs its own copy of the workflow files. Gate on
  `github.event.workflow_run.event` or the head repository instead.

Recorded runs: [CI on pull request #48](https://github.com/adi271213/remit/actions/runs/47193827953)
and the [hosted contract](https://github.com/adi271213/remit/actions/runs/47196851261).

## Version 1.4 — 2026-12-03

Expressions are parsed instead of matched as text, scripts are followed through
their own variables, and a privileged job whose pull request data can't be
followed is reported as `incomplete` instead of `complete`. Each change has
regression tests with controls, including an adversarial suite.

**Findings**

- **Containers count as third-party code (WF009).** A job's `container:`
  image, `services.*.image` and `uses: docker://` actions are reported like
  actions from other repositories. Changing only a tag or digest is quiet.
- **WF003 reports wider activity types.** An existing `pull_request_target`,
  `workflow_run` or `issue_comment` trigger that runs on more `types:` is
  reported, and the finding says when a label gate was dropped.
- **WF002 catches renames that drop permissions.** Renaming a job that declared
  permissions into one that uses the default is reported, even when other jobs
  in the workflow already used the default.
- **Gates are parsed.** A label, `OWNER`/`MEMBER`/`COLLABORATOR` association or
  named user must be required on every path to true; negated checks and
  `types: [labeled, opened]` are not gates. A removed gate re-reports the
  checkout as WF010 with `gateRemoved`, and a comment gate that starts accepting
  someone new with `gateChanged`. Jobs that aren't gated no longer get advice to
  pin to `head.sha`.

**Pull request content (WF010/WF011)**

- **Expressions in any spelling.** `github.event['pull_request']['head']['sha']`,
  any letter case, `fromJSON(toJSON(...))`, array indexes and `format()` read as
  the same path. `workflow_run.pull_requests[*].head.*`, `head_commit.id` and
  pull refs built from pull request numbers are sources. A `}}` inside a quoted
  string no longer ends an expression.
- **Scripts are followed through their variables.** `VAR=`, `export`,
  `declare`, `local` and `read` carry taint line by line, and a later fixed
  assignment clears it.
- **New script sinks.** `git pull`, `git worktree`, `git remote add` followed by
  a command using that remote, a downloaded patch applied with `git apply`,
  `git am`, `patch`, `tar` or `unzip`, package installs from Git URLs, and
  `downloadTarballArchive`/`downloadZipballArchive` in `actions/github-script`.
- **Quoted heredocs that only write an unused file are text.**
  `cat > notes.txt <<'EOF'` no longer reports its body; a file that is later
  used, `$GITHUB_ENV`, or a body fed to a shell still counts.

**Fail-closed analysis**

In a privileged job, new or changed configuration makes the analysis
`incomplete` when pull request data reaches code in a way that can't be
followed: event data used whole, through a computed index or in an expression
that can't be parsed; a pull request number through `fromJSON()` or a `format()`
that can't be resolved; pull request content in an input to an action other than
`actions/checkout`, `actions/upload-artifact` and `actions/labeler`; a script
that uses it with `eval`, a command named by a command substitution or
`${!name}`; and a `uses:`, `container:` or service image chosen by an
expression. On the 74-PR replay this marks 2 PRs `incomplete`; findings are
unchanged.

**Template and inputs**

- **The template compares from the merge base again.** It now runs only for
  `.github/**` and `**/action.y*ml` changes and fetches at depth 1, which made
  `git merge-base` fail and the Action compare with the base branch tip, so
  changes merged there showed up reversed. It now deepens both sides by SHA (25,
  then 100, then 500 commits) until the merge base is found, and warns if it
  isn't. Update copied templates.
- **One unreadable workflow file no longer stops the scan.** It is reported as
  an error for that file, and the other files are still compared.

**Out of scope, now stated:** script and template injection in `run:` steps.
Use zizmor's `template-injection` audit.

## Version 1.3 — 2026-11-11

A follow-up review of 1.2 found gaps in three of its fixes, a slow pattern and a
crash. All were reproduced first and have regression tests with controls:

- **Commands inside a new branch's name are examined again.** 1.2 ignored the
  whole name in `git checkout -b NAME`, including a command substituted into it:
  `git checkout -b "x-$(git fetch origin $PR_REF && git checkout FETCH_HEAD)"`
  was not reported. Only the name's inert text is ignored now. The name is also
  recognised more strictly, so `-bc $REF`, `{a,$REF}` and `-b` used as another
  option's value no longer hide a reference.
- **Long script lines are read in one pass.** The 1.2 branch-name filter took
  20 seconds on a 180 KB line; a fetch pattern present since version 1 had the
  same quadratic growth on repeated `git fetch`. Both are now linear, and tests
  check how time grows with input size.
- **`$GITHUB_ENV` writes in composite actions are tracked as writes.** 1.2
  compared scoped values before and after the action, so re-exporting a value
  the action was given in its step's `env:` was missed, and re-exporting a safe
  override left a stale warning.
- **WF013 matches each checkout to the same step before comparing.** Counting
  safe checkouts missed a checkout that lost `persist-credentials: false` when
  a safe one was added elsewhere, and falsely reported one when a safe checkout
  was deleted. Steps are matched by `id`, then by their place among unchanged
  steps; pairs that can't be told apart are reported as ambiguous.
- **Long conditions no longer crash.** An `if:` with 1,200 `||` terms ended the
  run with a Python error and no report. Chains are evaluated in a loop, nesting
  and size have budgets beyond which a condition rules nothing out, and the
  command line reports an input that nests too deeply instead of crashing.
- **More fetches are recognised.** `git -C dir fetch …` (options before the
  subcommand) and a command continued on the next line with a backslash were
  not read as fetches or checkouts of the reference they name.

## Version 1.2 — 2026-11-10

Fixes for eight scanner defects found in an outside review. Each one was
reproduced first and has a regression test with nearby controls:

- **WF010 false positive on new branches.** `git checkout -b "$NEW_BRANCH"` (or
  `-B`, `git switch -c`/`-C`, `--orphan`) with a branch name built from pull
  request data was reported, though it only names a branch at the current
  commit. The name is no longer examined; a pull request start point after it,
  and later commands on the line, still are.
- **`$GITHUB_ENV` writes in composite actions now reach the caller.** A pull
  request value a local composite action writes to `$GITHUB_ENV` was lost when
  the action returned, so a later checkout using it was missed.
- **Input defaults apply.** A composite action's or reusable workflow's input
  `default` is used when the caller omits the input; an explicit input still
  takes precedence.
- **Renamed workflows are compared with their old path.** A workflow renamed
  without changes hid changes to the local actions it uses.
- **`&&` and `||` return an operand, as in GitHub.** `(... == 'push' || 'x') != true`
  was read as excluding pull request runs; it is always true.
- **Local action paths keep `@`.** `./actions/@scope/publish` was read as
  `./actions/`, so another action could stand in for the one that runs.
- **WF013 with several checkouts.** One checkout that kept
  `persist-credentials: false` hid another of the same repository and path
  that dropped it. Checkouts are now counted.
- **Git mode reads paths literally.** Git pathspec syntax (`:/`, `:(glob)`,
  wildcards) in a referenced path could make Remit read a different file than
  directory mode or GitHub would.

## Version 1.1 — 2026-11-05

- **Project security, continued.** CodeQL now analyses the Python code and this
  repository's workflows; coverage-guided fuzzing with Atheris runs on every pull
  request (about 100,000 inputs in two and a half minutes locally, no failures);
  and a published GitHub release gets its package files and Sigstore signatures
  attached by a workflow, so they can be traced to this repository.
- **Two new rules for controls a pull request can remove.** WF012 reports a job
  with write scopes, OIDC, secrets or an environment that newly restores files
  from the Actions cache, including a version bump that turns caching on by
  default (`actions/setup-node` v4 to v5, `actions/setup-go` v3 to v4). WF013
  reports a checkout that stops setting `persist-credentials: false` where the
  token can write or is a custom token, and says where that version keeps it.
- **Fixed: a mixed-type comparison could hide a pwn request.** In a
  `workflow_run` job's `if:`, `... == 'push' || 1 == '1'` was read as ruling out
  pull request runs, but GitHub converts both sides to numbers and the condition
  is always true. Comparisons between different types are now unknown, so they
  never silence WF010 or WF011.
- **Fixed: documentation-only checkouts were trusted too far.** A sparse
  checkout of README or Markdown files from the pull request is now quiet only
  when every later step is `actions/checkout` or `actions/upload-artifact`. Any
  other action, local or external, may render, template or run those files, so
  it is reported.
- **Fewer WF010 false positives from overwritten variables.** Replacing a pull
  request value with a fixed one (`REF: main`, `echo "REF=main" >>
  "$GITHUB_ENV"`, or `github.sha`) clears it; a replacement Remit can't resolve
  keeps it.
- **WF010 says what it saw.** The message reports the pull request content the
  job brings in and what the job has. It says the content can be executed, and
  can write to the branch's Actions cache, only when a later script or local
  action (or the fetching script itself) runs, and names that step (`runBy`).
- **Benchmark scripts: failures are no longer zeros.** The field comparison
  records a tool that crashed or printed unreadable output as failed, leaves
  that commit out of the tool's counts, and keeps Remit findings on such commits
  out of the "Remit only" total. The planted-change test counts a detection only
  when the rule, file, workflow and job all match the planted change.
- **Project security.** An OpenSSF Scorecard workflow checks the repository's
  own practices and publishes a score (README badge), and Dependabot keeps the
  pinned actions and hash-pinned tools current. The README, setup guide and
  security policy now say plainly that Remit helps reviewers and never blocks a
  merge, and recommend a `CODEOWNERS` rule for `.github/`.

From a held-out validation (30 more repositories, planted changes and fuzzing;
see `benchmarks/README.md`):

- **Fixed: slow scans on hostile input.** Three patterns that read script lines
  and expressions backtracked on long, specially shaped text: a 200 KB line in a
  pull request could take minutes, enough to time the Action out. They are now
  linear scans with identical results, checked against the old patterns on
  300,000 random strings; a 1 MB hostile line takes about 1.6 s.
- **Less WF002 noise.** Replacing the default token with a read-only block is
  hardening and no longer reported; a block with a write scope still is. A new
  job in a workflow whose jobs already used the default is quiet; the first such
  job, or a new workflow, is still reported. In the held-out repositories these
  were 41 of 55 WF002 findings.

From running Remit, zizmor, poutine and actionlint on 446 recent workflow
commits in 30 popular repositories (see `benchmarks/README.md`):

- **Less noise.** A new job's `read` scopes are no longer reported as WF001
  increases; they are narrower than any default token. This removed 62 of 279
  findings in that comparison. Six expected WF001 results in the 74-PR replay
  were of this kind and were removed from its labels. A change from an
  unresolvable runner to GitHub-hosted labels is no longer reported as WF005.
- **One finding per shared change.** A change in a shared local action or
  reusable workflow that reaches several jobs is reported once, with the jobs
  listed in a new `jobs` field.
- **Large and deep workflows.** Files up to 1 MiB are analysed (was 256 KiB),
  and a larger file no longer fails the whole run: unchanged, it is ignored;
  changed, only that file is `incomplete`. Local references are followed ten
  levels deep, GitHub's own limit (was four).
- **Checkouts in the workspace.** `uses: ./path` takes earlier
  `actions/checkout` steps into account: this repository checked out into a
  folder is followed, and an action from another checked-out repository is
  reported as third-party code instead of making the analysis incomplete.
- **Own repository by name.** With `--repository-name owner/repo` (the Action
  passes it), `owner/repo/...@branch` is the repository's own code, not WF009.
  Full-SHA self-references are still reported, since the SHA may be a fork's.
- **`workflow_run` conditions.** A job whose `if:` (or a needed job's) rules
  out runs caused by pull requests, such as
  `github.event.workflow_run.event == 'push'`, no longer gets WF010/WF011.

## Version 1 — 2026-11-04

First public release.

- **Ten rules** for privilege changes between a pull request's base and head:
  token scope increases (WF001), jobs relying on or leaving the repository's
  default token permissions (WF002), review-sensitive triggers such as
  `pull_request_target` (WF003), new secret references and forwarding (WF004),
  self-hosted, custom or group runners (WF005), environment changes (WF007),
  runner/environment re-pairing in matrices (WF008), new third-party code in a
  privileged job (WF009), pull request content brought into a
  `pull_request_target`, `workflow_run` or `issue_comment` job (WF010), and
  mutable pull request references checked out after a label, comment or
  environment approval (WF011, time-of-check to time-of-use).
- **Compares from the merge-base.** When the base comes from the pull request
  event, the Action compares from where the PR branched off, as GitHub's Files
  changed view does, so a stale branch doesn't show base-branch changes reversed.
- **Indirect references are followed:** WF010 and WF011 trace pull request
  references through environment variables, `$GITHUB_ENV`, step outputs,
  `needs` job outputs and action inputs, and treat runtime lookups such as
  `gh pr view` as pull request content. Besides checkouts, WF010 recognizes
  clones of the head repository, `gh pr diff | git apply`, archive downloads of
  the head commit, and artifact downloads with `gh run download` or
  `github-script`.
- **Comment commands count as approval only when checked:** an `issue_comment`
  job is treated as gated (WF011) only when it, or a job it needs, checks who
  commented. A check of the comment's text alone is WF010, since anyone can
  type it.
- **`remit audit`** reports WF010 and WF011 in a repository's current state,
  for a directory or any Git commit, as JSON, Markdown or SARIF, with an
  optional `--fail-on-findings` exit code for scheduled checks.
- **Local code is followed:** steps inside local composite actions and local
  reusable workflows (`./path` and `$/path`) count, and a change to them is
  caught even when no workflow file changed. A local file that can't be read or
  parsed makes the analysis `incomplete` for every job that uses it.
- **Reports** as pull request annotations on the line that introduced each
  finding (an incomplete analysis first, then the most serious rules, with a
  job's WF001 scopes combined so GitHub's 10-annotation limit doesn't hide them), a Markdown job summary with a review question per rule, JSON, and
  SARIF for GitHub code scanning.
- **GitHub Action** with `advisory` and `require-complete` modes. Findings never
  fail the step; incomplete or failed analysis is reported explicitly.
- **Safe on untrusted pull requests:** the head is read as Git data and never
  executed, the analysis makes no network calls, and the Action ships a
  hash-verified PyYAML bundle. Git reads ignore caller redirection and
  replacement refs, and YAML anchors are bounded before parsing.
- **CLI** `remit` (`pip install remit-actions`), for directories or local Git commits.
- **Validation:** the test suite on Python 3.11–3.14, an end-to-end Action run
  with networking disabled, a hosted contract of 18 cases in both modes, a
  replay of 74 historical public PRs, and a reproducible comparison with zizmor.
