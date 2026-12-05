"""WF010 for pull request content fetched in ways that used to pass as `complete` with no finding:
git run from an actions/github-script script, `gh api` and codeload.github.com archives, and
commands after a download on the same shell line. The same fetches by a repository or ref the
analysis can't see make it `incomplete`.
"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from remit.scan import audit
from remit.sources import Snapshot

WF = ".github/workflows/target.yml"
HEAD_SHA = "${{ github.event.pull_request.head.sha }}"
HEAD_REPO = "${{ github.event.pull_request.head.repo.full_name }}"
LABEL = "    if: contains(github.event.pull_request.labels.*.name, 'safe to test')\n"


def report(text):
    return audit(Snapshot("test", {WF: text}))


def job(steps, job_extra=""):
    return ("on: pull_request_target\npermissions: {contents: write}\njobs:\n  build:\n"
            f"{job_extra}    runs-on: ubuntu-latest\n    steps:\n{steps}")


def script(body, then="      - run: npm test\n"):
    lines = "".join(f"            {line}\n" for line in body.splitlines())
    return f"      - uses: actions/github-script@v7\n        with:\n          script: |\n{lines}{then}"


def run(command):
    return f"      - run: {command}\n"


def rules(result):
    return [(f["rule"], f.get("severity")) for f in result["findings"]]


class GitFromGithubScript(unittest.TestCase):
    def test_pull_ref_from_the_issue_number_is_high(self):
        body = ("await exec.exec('git', ['fetch', 'origin', `pull/${context.issue.number}/head:pr`]);\n"
                "await exec.exec('git', ['checkout', 'pr']);")
        result = report(job(script(body)))
        self.assertEqual("complete", result["analysis"])
        self.assertEqual([("WF010", "high")], rules(result))
        self.assertIn("pull/", result["findings"][0]["message"])

    def test_each_form_is_reported(self):
        cases = {
            "expression number": "await exec.exec('git', ['fetch', 'origin', "
                                 "'pull/${{ github.event.pull_request.number }}/head']);",
            "expression sha": "await exec.exec('git', ['fetch', 'origin', '" + HEAD_SHA + "']);",
            "payload variable": "const sha = context.payload.pull_request.head.sha;\n"
                                "await exec.exec('git', ['fetch', 'origin', sha]);",
            "execSync": "require('child_process').execSync(`git fetch origin pull/${context.issue.number}/head`);",
            "spawnSync branch": "const ref = context.payload.pull_request.head.ref;\n"
                                "require('child_process').spawnSync('git', ['checkout', ref]);",
            "getExecOutput": "await exec.getExecOutput('git', ['fetch', 'origin', "
                             "`pull/${context.issue.number}/head`]);",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual(["WF010"], [rule for rule, _ in rules(report(job(script(body))))])

    def test_mutable_and_immutable_refs_split_under_a_label_gate(self):
        mutable = "await exec.exec('git', ['fetch', 'origin', `pull/${context.issue.number}/head`]);"
        immutable = "await exec.exec('git', ['fetch', 'origin', '" + HEAD_SHA + "']);"
        self.assertEqual([("WF011", "medium")], rules(report(job(script(mutable), LABEL))))
        self.assertEqual([("WF010", "low")], rules(report(job(script(immutable), LABEL))))

    def test_sha_passed_through_the_step_environment(self):
        body = ("await exec.exec('git', ['fetch', 'origin', process.env.SHA]);\n"
                "await exec.exec('git', ['checkout', 'FETCH_HEAD']);")
        for env, expected in ((HEAD_SHA, [("WF010", "high")]), ("${{ github.sha }}", [])):
            with self.subTest(env):
                step = script(body).replace("        with:\n", f"        env:\n          SHA: {env}\n        with:\n")
                self.assertEqual(expected, rules(report(job(step))))

    def test_git_through_a_shell_and_gh_pr_checkout(self):
        cases = {
            "bash -c": "await exec.exec('bash', ['-c', "
                       "`git fetch origin pull/${context.issue.number}/head && git checkout FETCH_HEAD`]);",
            "gh pr checkout": "await exec.exec('gh', ['pr', 'checkout', String(context.issue.number)]);",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertEqual([("WF010", "high")], rules(report(job(script(body)))))

    def test_archive_requested_by_url(self):
        head = ("const r = await fetch(`https://api.github.com/repos/${context.repo.owner}/${context.repo.repo}"
                "/zipball/${context.payload.pull_request.head.sha}`);")
        base = head.replace("context.payload.pull_request.head.sha", "context.sha")
        self.assertEqual([("WF010", "high")], rules(report(job(script(head)))))
        self.assertEqual([], rules(report(job(script(base)))))

    def test_git_that_does_not_bring_pull_request_content_is_quiet(self):
        cases = {
            "other command, sha read": "const sha = context.payload.pull_request.head.sha;\n"
                                       "await exec.exec('npm', ['ci']);\ncore.setOutput('sha', sha);",
            "git commit, sha read": "const sha = context.payload.pull_request.head.sha;\n"
                                    "await exec.exec('git', ['commit', '-m', sha]);",
            "base branch": "await exec.exec('git', ['fetch', 'origin', 'main']);",
            "git log": "await exec.exec('git', ['log', '-1']);",
            "api only": "await github.rest.issues.addLabels({...context.repo, "
                        "issue_number: context.issue.number, labels: ['triage']});",
            "not git": "await exec.exec('npm', ['ci']);",
        }
        for name, body in cases.items():
            with self.subTest(name):
                result = report(job(script(body)))
                self.assertEqual([], [f for f in result["findings"] if f["rule"] in ("WF010", "WF011")])


class ArchiveDownloads(unittest.TestCase):
    def test_gh_api_zipball_then_build(self):
        command = (f"gh api repos/${{{{ github.repository }}}}/zipball/{HEAD_SHA} > pr.zip"
                   " && unzip pr.zip && ./build.sh")
        result = report(job(run(command)))
        self.assertEqual("complete", result["analysis"])
        self.assertEqual([("WF010", "high")], rules(result))

    def test_codeload_archive_then_build(self):
        url = f"https://codeload.github.com/{HEAD_REPO}/zip/{HEAD_SHA}"
        for command in (f"wget -O pr.zip {url} && unzip pr.zip && ./build.sh",
                        f"curl -sL {url} -o pr.zip && unzip pr.zip && ./build.sh",
                        f"curl -sLO {url}"):
            with self.subTest(command.split()[0] + " " + command.split()[1]):
                self.assertEqual([("WF010", "high")], rules(report(job(run(command)))))

    def test_archive_downloaded_by_a_one_line_script(self):
        url = f"https://codeload.github.com/{HEAD_REPO}/zip/{HEAD_SHA}"
        cases = {
            "python": f"python3 -c \"import urllib.request; urllib.request.urlretrieve('{url}', 'pr.zip')\"",
            "node": f"node -e \"require('https').get('{url}', r => r.pipe(process.stdout))\" > pr.zip",
            "powershell": f"iwr {url} -OutFile pr.zip",
        }
        for name, command in cases.items():
            with self.subTest(name):
                self.assertEqual([("WF010", "high")], rules(report(job(run(command) + run("unzip pr.zip && make")))))

    def test_archive_link_that_is_only_printed_is_quiet(self):
        command = f"echo 'Source: https://github.com/{HEAD_REPO}/archive/{HEAD_SHA}.zip' >> comment.md"
        self.assertEqual([], rules(report(job(run(command)))))

    def test_archive_saved_apart_and_never_opened_stays_quiet(self):
        url = f"https://codeload.github.com/{HEAD_REPO}/zip/{HEAD_SHA}"
        for command in (f"curl -sL {url} -o pr.zip", f"wget -O pr.zip {url}"):
            with self.subTest(command.split()[0]):
                self.assertEqual([], rules(report(job(run(command)))))

    def test_extracting_on_a_later_step_is_reported(self):
        url = f"https://codeload.github.com/{HEAD_REPO}/zip/{HEAD_SHA}"
        steps = run(f"curl -sL {url} -o pr.zip") + run("unzip pr.zip && ./build.sh")
        self.assertEqual([("WF010", "high")], rules(report(job(steps))))

    def test_base_archive_is_quiet(self):
        url = "https://codeload.github.com/${{ github.repository }}/zip/${{ github.sha }}"
        self.assertEqual([], rules(report(job(run(f"curl -sL {url} -o base.zip && unzip base.zip && ./build.sh")))))


class UnseenRefs(unittest.TestCase):
    """A source archive or a git fetch named by a value the analysis can't see is incomplete,
    never complete and never a finding; fixed and known values stay complete."""

    def assertIncomplete(self, text):
        result = report(text)
        self.assertEqual(("incomplete", []), (result["analysis"], rules(result)))
        self.assertIn("repository or ref this analysis can't see", result["diagnostics"][0]["reason"])

    def assertComplete(self, text):
        result = report(text)
        self.assertEqual(("complete", []), (result["analysis"], rules(result)))

    def test_archive_downloads_with_an_unseen_ref(self):
        cases = {
            "gh api variable": "gh api repos/o/r/tarball/$REF | tar xz && make",
            "gh api command output": "gh api repos/{owner}/{repo}/zipball/$(cat ref.txt) > s.zip && unzip s.zip && make",
            "codeload step output": "wget -qO- https://codeload.github.com/${{ github.repository }}/tar.gz/"
                                    "${{ steps.meta.outputs.sha }} | tar xz && make",
            "archive of an unseen repository": "curl -sL https://github.com/$OWNER/$NAME/archive/main.tar.gz | tar xz",
        }
        for name, command in cases.items():
            with self.subTest(name):
                self.assertIncomplete(job(run(command)))

    def test_github_script_with_an_unseen_ref(self):
        cases = {
            "git, unset env": "await exec.exec('git', ['fetch', 'origin', process.env.REF]);",
            "git, variable": "const ref = core.getInput('x');\nawait exec.exec('git', ['fetch', 'origin', ref]);",
            "execSync concatenation": "require('child_process').execSync('git fetch origin ' + branch);",
            "bash -c template": "await exec.exec('bash', ['-c', `git fetch origin ${r} && git checkout FETCH_HEAD`]);",
            "archive download": "await github.rest.repos.downloadZipballArchive({...context.repo, ref: sha});",
            "archive URL template": "await fetch(`https://api.github.com/repos/${context.repo.owner}/"
                                    "${context.repo.repo}/tarball/${ref}`);",
            "archive URL concatenation": "await fetch('https://codeload.github.com/o/r/zip/' + ref);",
            "archive route": "await github.request('GET /repos/{owner}/{repo}/zipball/{ref}', "
                             "{...context.repo, ref: someRef});",
        }
        for name, body in cases.items():
            with self.subTest(name):
                self.assertIncomplete(job(script(body)))

    def test_fixed_and_known_values_stay_complete(self):
        runs = {
            "base sha": "gh api repos/${{ github.repository }}/tarball/${{ github.event.pull_request.base.sha }}"
                        " | tar xz && make",
            "default variables": "gh api repos/$GITHUB_REPOSITORY/tarball/$GITHUB_SHA | tar xz && make",
            "pinned tag": "curl -sL https://codeload.github.com/o/r/zip/v1.2.3 -o b.zip && unzip b.zip && make",
            "script literal": "REF=main; gh api repos/{owner}/{repo}/tarball/$REF | tar xz && make",
            "a file named tarball": "curl -sL https://example.com/x.tgz -o $DIR/tarball.tgz && tar xzf $DIR/tarball.tgz",
            "saved apart, never opened": "curl -sL https://codeload.github.com/o/r/zip/$REF -o $RUNNER_TEMP/s.zip",
        }
        for name, command in runs.items():
            with self.subTest(name):
                self.assertComplete(job(run(command)))
        tool = run("curl -sL https://github.com/foo/bar/archive/v${BAR}.tar.gz | tar xz && make")
        self.assertComplete(job(tool, job_extra="    env:\n      BAR: 1.2.3\n"))
        scripts = {
            "base sha": "await exec.exec('git', ['fetch', 'origin', context.payload.pull_request.base.sha]);",
            "run's commit, with options": "await exec.exec('git', ['fetch', 'origin', context.sha], {cwd: dir});",
            "new branch names": "await exec.exec('git', ['checkout', '-b', `bot/${n}`]);\n"
                                "await exec.exec('git', ['switch', '-c', name]);",
            "archive at the run's commit": "await github.rest.repos.downloadZipballArchive({...context.repo, "
                                           "ref: context.sha});",
            "fixed URL, token header": "await fetch(`https://api.github.com/repos/${context.repo.owner}/"
                                       "${context.repo.repo}/zipball/${context.sha}`, "
                                       "{headers: {authorization: `token ${token}`}});",
        }
        for name, body in scripts.items():
            with self.subTest(name):
                self.assertComplete(job(script(body)))
        known = script("await exec.exec('git', ['fetch', 'origin', process.env.REF]);").replace(
            "        with:\n", "        env:\n          REF: ${{ github.base_ref }}\n        with:\n")
        self.assertComplete(job(known))

    def test_only_privileged_jobs_are_incomplete(self):
        text = job(run("gh api repos/o/r/tarball/$REF | tar xz && make")).replace(
            "on: pull_request_target", "on: pull_request")
        self.assertComplete(text)

    def test_pull_request_head_is_still_a_finding(self):
        text = job(run(f"gh api repos/o/r/tarball/{HEAD_SHA} | tar xz && make"))
        self.assertEqual([("WF010", "high")], rules(report(text)))


if __name__ == "__main__":
    unittest.main()
