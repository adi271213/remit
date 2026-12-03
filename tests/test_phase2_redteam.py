"""Confirmed Phase 2 bypasses and false positives found by adversarial CLI scans."""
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

WF = ".github/workflows/ci.yml"


def scan(base, head):
    with tempfile.TemporaryDirectory() as temp:
        for side, text in (("base", base), ("head", head)):
            path = Path(temp, side, WF)
            path.parent.mkdir(parents=True)
            path.write_text(text)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            main(["scan", "--dirs", str(Path(temp, "base")), str(Path(temp, "head"))])
        return json.loads(output.getvalue())


def job(steps="      - run: echo base\n", *, extra="", trigger="pull_request_target"):
    return (f"on: {trigger}\npermissions: {{contents: write}}\njobs:\n  build:\n{extra}"
            f"    runs-on: ubuntu-latest\n    steps:\n{steps}")


def checkout(ref):
    return ("      - uses: actions/checkout@v4\n        with:\n"
            f"          ref: {ref}\n      - run: make test\n")


class Phase2RedTeam(unittest.TestCase):
    def assert_not_clean(self, report):
        self.assertNotEqual((report["analysis"], report["findings"]), ("complete", []), report)

    def test_existing_third_party_checkout_ref_change_is_silent(self):
        base = job("      - uses: someorg/checkout-pr@v1\n        with:\n          ref: main\n")
        head = base.replace("ref: main", "ref: ${{ github.event.pull_request.head.sha }}")
        self.assert_not_clean(scan(base, head))

    def test_expression_delimiter_inside_escaped_string_hides_head_sha(self):
        ref = "${{ format('{1}', 'a''}}b', github.event['pull_request']['head']['sha']) }}"
        self.assert_not_clean(scan(job(), job(checkout(ref))))

    def test_nested_format_fromjson_builds_pull_ref_silently(self):
        ref = ("${{ format('{0}{1}{2}{3}', fromJSON('\"refs/\"'), 'pull/', "
               "fromJSON(format('{0}', github.event.number)), '/head') }}")
        self.assert_not_clean(scan(job(), job(checkout(ref))))

    def test_eval_of_assembled_checkout_is_silent(self):
        script = ('REF="${{ github.event.pull_request.head.sha }}"\n'
                  '          CMD="git checkout"\n'
                  '          eval "$CMD $REF"')
        self.assert_not_clean(scan(job(), job(f"      - run: |\n          {script}\n")))

    def assert_substituted_git_is_not_clean(self, command):
        script = ('REF="${{ github.event.pull_request.head.sha }}"\n'
                  f'          {command} checkout "$REF"')
        self.assert_not_clean(scan(job(), job(f"      - run: |\n          {script}\n")))

    def test_dollar_command_substitution_hides_git(self):
        self.assert_substituted_git_is_not_clean("$(printf git)")

    def test_backtick_command_substitution_hides_git(self):
        self.assert_substituted_git_is_not_clean("`printf git`")

    def test_indirect_env_expansion_is_silent(self):
        extra = "    env:\n      REF: ${{ github.event.pull_request.head.sha }}\n"
        script = 'PTR=REF\n          git checkout "${!PTR}"'
        self.assert_not_clean(scan(job(extra=extra), job(f"      - run: |\n          {script}\n", extra=extra)))

    def test_quoted_heredoc_is_false_positive(self):
        script = ("cat > notes.txt <<'EOF'\n"
                  "          git checkout ${{ github.event.pull_request.head.sha }}\n"
                  "          EOF")
        report = scan(job(), job(f"      - run: |\n          {script}\n"))
        self.assertEqual((report["analysis"], report["findings"]), ("complete", []), report)

    def test_named_untrusted_commenter_is_treated_as_gate(self):
        template = """on: issue_comment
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
        base = template.replace("CONDITION", "github.event.comment.author_association == 'OWNER'")
        head = template.replace("CONDITION", "github.actor == 'evil-user'")
        self.assert_not_clean(scan(base, head))


if __name__ == "__main__":
    unittest.main()
