# Contributing

## Development

Python 3.11+ and Git are required.

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
python scripts/validate.py
python scripts/offline_smoke.py
pip install ruff==0.17.3 && ruff check
```

To run one test file: `python -m unittest discover -s tests -p 'test_contexts.py'`.

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the code is organised.

## Tests

| Command | What it covers |
|---|---|
| `python scripts/validate.py` | The full unit and integration suite: rules, parser limits, source readers, CLI, the Action controller, and the template's fetch step against local Git repositories. Writes `validation-results.json` (git-ignored) with versions and source hashes. |
| `python scripts/offline_smoke.py` | Runs the real Action controller against local Git fixtures in both modes. In CI, `--network-namespace` runs it with networking disabled. |
| `scripts/replay_benchmark.py` | Replays [74 historical public PRs](benchmarks/README.md) and checks the expected WF001/WF003/WF004 findings. |
| `scripts/compare_zizmor.py` | Needs `zizmor` and a replay cache. Measures how many findings zizmor's new-findings view also surfaces. |
| *Action outcome contract* workflow | Manually dispatched. Runs the published, pinned Action against the fixtures in `tests/hosted_cases.json` in both modes. |

CI runs `ruff check`, plus `validate.py` and the network-isolated smoke test on
Python 3.11–3.14. The repository also runs its own Action on every PR
([`privilege-review.yml`](.github/workflows/privilege-review.yml)), loaded from
the PR's base commit.

## Changing behaviour

- Add a regression test that fails without the change, plus a nearby case that
  should stay quiet. Cover `incomplete`/`error` outcomes too.
- Findings already established must survive uncertainty elsewhere in the file.
- Analysis must stay local: no executing workflow content, no network access, no
  querying live repository settings.
- Keep rule IDs stable. Bump `schemaVersion` only for incompatible changes to the
  JSON report.
- Update [docs/RULES.md](docs/RULES.md) and the `Unreleased` section of the
  [changelog](CHANGELOG.md) (add it at the top if there is none).
- If report output changes, regenerate `examples/sample-report.md` and
  `examples/sample-report.json` (a test checks them).
- For rule changes, run the replay and look at any new findings. Don't change an
  expected result just to make the replay pass.
- Changes to the Action controller, template or bundled dependency need the
  offline smoke test, and the hosted contract before release.

## Fuzzing

`fuzz/fuzz_remit.py` fuzzes `compare()` and `audit()` with
[Atheris](https://github.com/google/atheris), seeded from `fuzz/corpus`. CI runs it
for five minutes on every pull request. To run it locally (Linux, Python 3.13):

```sh
pip install --require-hashes -r requirements-fuzz.txt
mkdir -p /tmp/remit-corpus
python fuzz/fuzz_remit.py -max_total_time=300 /tmp/remit-corpus fuzz/corpus
```

A failing input is written as `crash-<hash>`; reproduce it with
`python fuzz/fuzz_remit.py crash-<hash>` and add a test for it.

## Dependencies

GitHub Actions are pinned to commit SHAs and Dependabot proposes updates weekly.
The Python tools in `requirements-lint.txt` and `requirements-release.txt` are
pinned by hash and updated by hand, since Dependabot does not keep their hashes
in step: download the new wheel (`pip download --no-deps --only-binary=:all:
<name>==<version>`), compare its SHA-256 with the one PyPI lists for that file,
and change the version and hash together. PyYAML is vendored; refresh it with
`scripts/vendor_pyyaml.py` as `vendor/README.md` describes.

## Releases

1. On a release branch, set the version in `pyproject.toml`,
   `src/remit/__init__.py` and `tests/test_offline_runtime.py`, and move the
   `Unreleased` entries in the changelog under `## Version X — date`. Record
   the CI run of the changes being released in that entry.
2. Open the release PR. Run the offline smoke test and the replay, and check
   that the built wheel installs as the new version, before merging it.
3. After the merge, run [`publish.yml`](.github/workflows/publish.yml) from the
   Actions tab (Run workflow, branch `main`). It refuses other branches, builds
   with hash-pinned tools, tests the wheel and uploads to PyPI through trusted
   publishing. Check that PyPI lists the new version.
4. Create the tag and GitHub release on the merge commit:
   `gh release create vX --target <merge commit SHA> --title "Remit vX"`.
   Publishing it runs [`release-signing.yml`](.github/workflows/release-signing.yml),
   which attaches the wheel, the sdist and GitHub's source archives with a
   Sigstore bundle for each (eight files).
5. On a pin branch, update the pinned SHA in `README.md` (and its PyPI and
   `VERSION=` verification examples), `examples/github-action-template.yml` and
   the contract workflow. Run the *Action outcome contract* workflow on that
   branch: it tests the published, pinned Action. Record the run in the
   changelog entry, then merge.

PyPI trusted publishing needs a one-time setup on pypi.org: add a pending
publisher for project `remit-actions`, owner `adi271213`, repository
`remit`, workflow `publish.yml`, environment `pypi`.

Tags are never moved or deleted after publication; a ruleset blocks updating or
deleting `v*` tags. One early release doesn't match its tag: `v1` points at the
1.3 commit, while the files attached to the v1 release are the original build.

## Feedback

If you've tried the check on a repository, the *Trial feedback* issue template
is the quickest way to say what was useful, what was noise and what it missed.

## Pull requests

Describe the problem, the new behaviour and the checks you ran. Include a small
public or synthetic example for bugs. Don't include credentials or private logs.
Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

`main` is protected: changes go through a pull request with passing CI on all
four Python versions.
