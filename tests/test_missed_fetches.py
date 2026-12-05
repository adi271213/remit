"""WF010 for pull request content fetched in ways that used to pass as `complete` with no finding:
git run from an actions/github-script script, `gh api` and codeload.github.com archives, and
commands after a download on the same shell line.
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

    def test_git_that_does_not_bring_pull_request_content_is_quiet(self):
        cases = {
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


if __name__ == "__main__":
    unittest.main()
