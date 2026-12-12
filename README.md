<div align="center">

# Remit

**Know when a pull request widens your workflows' authority.**

[![CI](https://github.com/adi271213/remit/actions/workflows/ci.yml/badge.svg)](https://github.com/adi271213/remit/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/remit-actions)](https://pypi.org/project/remit-actions/)
[![Python](https://img.shields.io/pypi/pyversions/remit-actions)](https://pypi.org/project/remit-actions/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/adi271213/remit/blob/main/LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/adi271213/remit/badge)](https://scorecard.dev/viewer/?uri=github.com/adi271213/remit)

</div>

The changes that matter in a workflow PR are often a single line: `contents: read`
becomes `write`, a `pull_request_target` trigger appears, a release job starts
running a new third-party action with your secrets. Remit compares the base and
head of every pull request and puts each of those changes on the line that
introduced it, so reviewers can't miss them.

- **Only what changed.** Unchanged configuration stays quiet; a PR is reported only for what it changes.
- **Flags common pwn-request patterns.** Privileged workflows that start checking out, fetching or downloading pull request content, including the time-of-check to time-of-use trap after a label or comment approval.
- **Right on the diff.** Findings appear as annotations in the PR's *Files changed* tab.
- **Safe on untrusted PRs.** The PR is read as data and never executed; the analysis makes no network calls.
- **Nothing to install.** A SHA-pinned Action with its YAML parser bundled; no secrets, `contents: read` only.

> **Remit helps reviewers; it doesn't replace them.** It points at privilege
> changes so a person can judge them, and findings never fail its check. It can't see
> code outside workflow files (a script a privileged job runs), code inside other
> repositories' actions, or your repository's default token permissions. Script
> and template injection inside `run:` steps, such as
> `run: echo ${{ github.event.comment.body }}`, is out of scope: use
> [zizmor](https://github.com/zizmorcore/zizmor) for it. A pull request can edit
> the workflow that runs Remit, so pair it with a `CODEOWNERS` rule so that
> changes under `.github/` need approval from someone who knows your CI
> ([setup](https://github.com/adi271213/remit/blob/main/SETUP.md#install)). For
> enforcement a PR can't edit, run Remit from a central repository as a workflow
> required by a GitHub repository ruleset.

## What it catches

A PR edits a release workflow:

```diff
 name: Release
-on: push
+on: [push, pull_request_target]
 permissions: {}
 jobs:
   publish:
     runs-on: ubuntu-latest
     permissions:
-      contents: read
+      contents: write
+      id-token: write
     steps:
       - uses: actions/checkout@v4
       - run: make dist
+      - uses: someone/release-action@v1
+        with:
+          token: ${{ secrets.RELEASE_TOKEN }}
```

Remit annotates five lines of that diff:

| Line | Rule | Finding |
|---|---|---|
| 2 | WF003 | Review-sensitive trigger `pull_request_target` introduced. |
| 8 | WF001 | Job publish is newly configured to use `contents: write`. |
| 9 | WF001 | Job publish is newly configured to request an OIDC identity token. |
| 13 | WF009 | Job publish now runs third-party code from `someone/release-action@v1`, which can use `contents: write`; `id-token: write`; secrets: `RELEASE_TOKEN`. |
| 15 | WF004 | Job publish adds a reference or forwarding path to `RELEASE_TOKEN`. |

The job summary groups the same findings by workflow and job, with a question
for the reviewer on each ([sample](https://github.com/adi271213/remit/blob/main/examples/sample-report.md)).
JSON and SARIF reports carry the same data for tooling and GitHub code scanning.

## Quick start

1. Copy [`examples/github-action-template.yml`](https://github.com/adi271213/remit/blob/main/examples/github-action-template.yml)
   to `.github/workflows/remit.yml`.
2. Merge it.
3. Open a pull request that touches a workflow and look at *Files changed*.

The template runs only when a PR touches `.github/` or an `action.yml`. It checks
out the base commit and fetches the PR head without checking it out, both at
depth 1, then deepens both histories only as far as needed (up to about 625
commits) to find the commit the PR branched from, which is what Remit compares
against. It runs the Action pinned to a full commit SHA:

```yaml
- uses: adi271213/remit@c1a73b0619a2bdd737e6a6918bd7351359ffb369 # v1.4.8
  with:
    mode: advisory
```

Use the whole template rather than this step alone: the step needs both commits
in the local clone. The [setup guide](https://github.com/adi271213/remit/blob/main/SETUP.md)
covers inputs, outputs, code scanning and troubleshooting.

## Rules

| Rule | Reports |
|---|---|
| WF001 | A job's token scope increases (`none` → `read` → `write`), including new `id-token: write` (OIDC). A new job's `read` scopes are not reported |
| WF002 | A job starts relying on the repository's default token permissions, or replaces them with permissions that may exceed the default |
| WF003 | A newly added `pull_request_target`, `workflow_run`, `issue_comment`, `issues`, `discussion` or `discussion_comment` trigger, or an existing `pull_request_target`, `workflow_run` or `issue_comment` trigger that runs on more activity types |
| WF004 | A job newly references a secret, or forwards all secrets (`secrets: inherit`, `toJSON(secrets)`) |
| WF005 | A job's runner changes to a self-hosted, custom-label, runner-group or unresolvable selection |
| WF007 | A job's deployment environment is added, removed or changed |
| WF008 | A matrix job pairs a runner with a different environment while the overall runner and environment sets stay the same |
| WF009 | Third-party code newly runs in a job with write scopes, OIDC, secrets or an environment: an action or reusable workflow from another repository, a Docker action (`uses: docker://`), or a job's `container:` or `services.*.image` |
| WF010 | A `pull_request_target`, `workflow_run` or `issue_comment` job newly checks out, fetches or downloads pull request content (the "pwn request"), or keeps doing so after its approval gate is removed or its comment gate starts accepting someone new. A checkout that sets `allow-unsafe-pr-checkout: true` says so |
| WF011 | An approval-gated privileged job checks out a pull request reference that can change after approval: time-of-check to time-of-use |
| WF012 | A job with write scopes, OIDC, secrets or an environment, or in a release workflow, newly restores files from the Actions cache, including caching an action turns on by default in a newer version |
| WF013 | A checkout stops setting `persist-credentials: false` where the token can write or is a custom token |

Rules follow steps into local composite actions and local reusable workflows
(`./` and `$/` references), so a change inside `.github/actions/` is caught even
when no workflow file changed.

[docs/RULES.md](https://github.com/adi271213/remit/blob/main/docs/RULES.md) describes the exact behaviour of each rule.

## Remit and zizmor

[zizmor](https://github.com/zizmorcore/zizmor) audits what your workflows *are*:
dangerous patterns in their current state, including script injection. Remit
reports what a pull request *changed*, including authority increases that never
become a zizmor alert because the end state isn't "bad" by a state rule: a job
gaining `id-token: write`, a new secret reference, a changed environment, or a
new action receiving write access. Run zizmor for what is dangerous, and Remit
for what got wider. [benchmarks/README.md](https://github.com/adi271213/remit/blob/main/benchmarks/README.md)
describes the historical PR replay and the field comparison with zizmor,
poutine and actionlint, with their method and caveats.

## Results

Every run reports an **analysis** status and a **review** status:

| Analysis | Meaning | CLI exit | `require-complete` (default) | `advisory` |
|---|---|---|---|---|
| `complete` | All changed workflows were compared | 0 | pass | pass |
| `incomplete` | Some context is unknown, e.g. a dynamic expression, or pull request data reaching code in a way that can't be followed | 2 | fail | pass with warning |
| `error` | Some input couldn't be parsed or read | 2 | fail | pass with warning |

Review is `suggested` when there are findings, `none` when analysis is complete
with no findings, and (in the Action) `unknown` when analysis is incomplete and
nothing was found. Known findings are reported alongside incomplete or failed parts.

WF010 and WF011 findings carry a `severity`. WF010 is `high` when the pull
request's author can bring content into the privileged job without anyone's
approval, `medium` when the job waits for a gate Remit can't verify (such as an
output of a job it needs), and `low` when the job waits for a label, environment
approval or checked comment command and then uses the approved, immutable
commit. WF011 is `medium`. A job that brings pull request content in more than once gets one
WF010, led by its most severe source. The Markdown summary and `remit audit`
list high findings first, and SARIF reports them as `error`, `warning` and
`note`. Severity orders findings; it never hides one. Other rules have no
severity.

**Findings never fail the step.** Only an `incomplete` or `error` analysis
does, and only in the default `require-complete` mode; the template uses
`advisory`, and should stay out of required status checks. Remit is a review
aid, not a merge gate: a clean report doesn't mean a PR is safe, and a PR can
edit the workflow that runs the check.

<details>
<summary><b>Inherited token permissions</b></summary>

A job without a `permissions` block gets the repository or organization default,
which Remit can't see. When a PR adds such a job, removes a job's `permissions`
block, or renames a job that declared permissions into one that doesn't, WF002
asks the author to declare permissions explicitly.
When a job that used the default starts declaring permissions, only levels above
GitHub's narrowest possible default (`contents: read`, `packages: read`) are
reported, so ordinary hardening PRs stay quiet. To compare against your real
default instead, pass it in:

```yaml
  with:
    default-permissions: '{"contents": "read"}'
```

</details>

<details>
<summary><b>Limitations</b></summary>

- Workflows are read from `.github/workflows/`, and local composite actions and
  reusable workflows are followed. Actions and reusable workflows from other
  repositories, and script files that a step runs, are not analysed. Inline
  `run:` scripts are parsed for commands that bring in pull request content and
  for the shell variables that carry it; they are never executed. The body of a
  quoted heredoc that only writes a file the script never uses again
  (`cat > notes.txt <<'EOF'`) is treated as text.
- Script and template injection, where untrusted event text such as
  `${{ github.event.comment.body }}` is expanded into a `run:` step, is not
  detected. zizmor covers it.
- Repository and organization settings are not visible: default token
  permissions, runner inventory, environment protection rules and secrets.
- WF003 looks at trigger names, and at activity `types:` of existing
  `pull_request_target`, `workflow_run` and `issue_comment` triggers. Branch and
  path filter changes are not analysed.
- Expressions are parsed but not evaluated. Paths are read in any spelling
  (`github.event['pull_request']`, any letter case, `fromJSON(toJSON(...))`), and
  `format()` is expanded. Runner and environment selections resolve only through
  direct `${{ matrix.<field> }}` references into a static matrix of up to 256
  rows, and are otherwise reported as unresolved; a `workflow_run` job's `if:` is
  checked for whether it rules out pull request runs; and when WF010 compares a
  new job with jobs removed in the same change, a step's `if:` is reduced with
  each matrix row's values.
- An approval gate is a job `if:` that requires a named label, an `OWNER`,
  `MEMBER` or `COLLABORATOR` author association, or a named user on every path
  to true; a permission lookup in a step; or an environment. A side of `||`
  that only another event can take (`github.event_name == 'push' || …`) needs
  no label. Negated checks are
  not gates. When a gate is removed, or a comment gate starts accepting someone
  new, an existing pull request checkout is reported again as WF010, with
  `gateRemoved` or `gateChanged`. Environment protection rules themselves are
  not visible.
- YAML merge keys (`<<`) and recursive aliases are rejected as errors.
- A renamed file is matched only if its content is identical; an edited rename
  is treated as a new file and can produce findings for unchanged settings.
- Input limits: 400 workflow files and 16 MiB per commit; per file, 1 MiB and
  60,000 YAML tokens (a very dense file can reach the token limit first). A larger
  workflow file is fingerprinted rather than read: unchanged, it stays quiet;
  changed, it makes that file's analysis `incomplete`.
- WF010 and WF011 follow pull request references through environment variables,
  `$GITHUB_ENV`, step and job outputs, and action inputs within the repository.
  The triggering run's ID (`github.event.workflow_run.id`) is followed the same
  way to the step that downloads that run's artifacts, but not through what a
  command substitution prints.
  Within a script, shell variables are followed line by line. Other string
  manipulation, and files passed between jobs, are not traced. A step's own
  `if:` does not decide whether it is reported: a conditional checkout or
  download counts.
- In a `pull_request_target`, `workflow_run` or `issue_comment` job, new or
  changed configuration makes the analysis `incomplete` rather than `complete`
  when pull request data reaches code in a way that can't be followed:
  - event data used whole (`toJSON(github.event)`), through a computed index,
    or in an expression that can't be parsed, reaching a script, an `env:` or
    an action;
  - a value read from the pull request list of a `workflow_run` event
    (`github.event.workflow_run.pull_requests`) that is not an entry's head,
    and so may be its base, selecting what a step brings in; and, in a
    workflow that reads that list whole, a checkout or fetch of anything, or
    a download or package install from a URL, that is neither a fixed value
    nor a value followed from the list. The list handed to a step that only
    reads it doesn't count, and a value read from an entry's head is followed
    like `github.event.workflow_run.head_sha`;
  - a pull request number passed through `fromJSON()`, or a `format()` whose
    text can't be resolved;
  - pull request content given in an input to an action other than
    `actions/checkout`, `actions/upload-artifact` and `actions/labeler`. The
    pull request's commit SHA as the whole value of an input that can't select
    or run code, such as a test reporter's `commit:`, doesn't count;
  - a script that uses it with `eval`, a command whose name comes from a
    command substitution (`$(printf git) checkout …`), or `${!name}`. A
    substitution that only builds an argument or a value does not count;
  - a `uses:`, `container:` or `services.*.image` chosen by an expression;
  - a GitHub source archive downloaded by a script, or `git` fetch or
    checkout or an archive request from `actions/github-script`, whose
    repository or ref is a value Remit can't see (a variable, a command's
    output, a step output). Literals, the run's own commit, the pull
    request's base and the repository's own name don't count.

  [docs/RULES.md](https://github.com/adi271213/remit/blob/main/docs/RULES.md)
  describes each case.
- WF012 knows the caching defaults of the actions it lists, by major version
  read from the reference. An action pinned to a SHA, or one not listed, is not
  assumed to cache, and `package.json` is not read to see whether setup-node's
  automatic cache applies.

</details>

## Command line

The package is `remit-actions` on PyPI; the command it installs is `remit`.

```sh
pip install remit-actions
remit scan --repo . --base main --head my-branch --format markdown
remit scan --dirs path/to/before path/to/after --format sarif --output remit.sarif
```

Output is JSON by default; `--format markdown` and `--format sarif` are also
available. `--summary FILE` appends the Markdown summary and `--sarif FILE`
also writes SARIF. `--repository-name owner/repo` names the repository being
analysed, so references to it by full name aren't reported as third-party code
(the Action passes this itself). The exit code is 0 for complete analysis and 2 otherwise.

## Audit an existing repository

Pull request checks only see what a PR changes. `remit audit` reports what is
already there: every place a `pull_request_target`, `workflow_run` or
`issue_comment` job brings in pull request content (WF010), and every mutable
checkout after a label, comment or environment approval (WF011), including
through local actions and reusable workflows.

```sh
remit audit --repo .                          # the current commit
remit audit --repo . --ref v2.3.0             # any commit or tag
remit audit --dir path/to/checkout --format markdown
remit audit --repo . --format sarif --output remit-audit.sarif
```

Like `scan`, it reads committed Git objects (or a directory) as data and runs
nothing. The exit code is 0 for a complete audit, 2 when something couldn't be
analysed, and with `--fail-on-findings`, 1 when the audit found something. The
[setup guide](https://github.com/adi271213/remit/blob/main/SETUP.md#scheduled-audit)
has a weekly scheduled audit workflow.

## Verify a release

Each release is built twice from the tagged commit, and each copy can be checked
on its own. The exceptions are older: 1.1 and 1.2 are on PyPI only, 1.4.6 is on
GitHub only, and version 1 on PyPI is an earlier build than the files attached
to the v1 release, whose tag now points at the 1.3 commit.

**PyPI.** `publish.yml` uploads through trusted publishing, so every file on
PyPI carries a provenance attestation from this repository. Check it with
`pypi-attestations` (`pip install pypi-attestations`):

```sh
pypi-attestations verify pypi --repository https://github.com/adi271213/remit \
  pypi:remit_actions-1.4.8-py3-none-any.whl
```

**GitHub release.** When a release is published, `release-signing.yml` builds
the wheel and sdist again, signs them and GitHub's source archives with
Sigstore, and attaches a `.sigstore.json` bundle for each. Check one with
`sigstore` (`pip install sigstore`):

```sh
VERSION=1.4.8
gh release download "v$VERSION" --repo adi271213/remit --pattern "remit_actions-$VERSION-py3-none-any.whl*"
sigstore verify github "remit_actions-$VERSION-py3-none-any.whl" \
  --bundle "remit_actions-$VERSION-py3-none-any.whl.sigstore.json" \
  --cert-identity "https://github.com/adi271213/remit/.github/workflows/release-signing.yml@refs/tags/v$VERSION" \
  --repository adi271213/remit --ref "refs/tags/v$VERSION" --trigger release
```

The same command checks the sdist and the `v$VERSION.tar.gz` and `.zip`
archives. It fails if the file was changed, or was signed by another workflow,
tag or repository. The PyPI and release wheels hold the same files, but their
hashes differ because each build records its own file times.

## Status

Rule IDs, Action inputs and outputs, and the JSON report format stay compatible
within a version; an incompatible change gets a new version number. CI runs the
test suite on Python 3.11–3.14 and the Action end to end with networking
disabled, and the release checklist replays 74 historical public PRs. The replay's expected results
were labelled by the project, so treat it as a regression suite rather than an
accuracy measurement. Feedback from real repositories is the most useful thing
you can send: open a [trial feedback issue](https://github.com/adi271213/remit/issues/new?template=trial_feedback.md).

[Setup](https://github.com/adi271213/remit/blob/main/SETUP.md) ·
[Rules](https://github.com/adi271213/remit/blob/main/docs/RULES.md) ·
[Architecture](https://github.com/adi271213/remit/blob/main/docs/ARCHITECTURE.md) ·
[Contributing](https://github.com/adi271213/remit/blob/main/CONTRIBUTING.md) ·
[Security](https://github.com/adi271213/remit/blob/main/SECURITY.md) ·
[Changelog](https://github.com/adi271213/remit/blob/main/CHANGELOG.md) ·
[MIT license](https://github.com/adi271213/remit/blob/main/LICENSE)
