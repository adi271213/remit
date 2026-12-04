"""SARIF 2.1.0 output, for GitHub code scanning and other SARIF consumers."""
import hashlib
import json

from . import __version__
from .report import REVIEW_GUIDANCE

# A finding's severity (WF010, WF011) as a SARIF level; findings without one stay warnings.
LEVELS = {"high": "error", "medium": "warning", "low": "note"}

INFORMATION_URI = "https://github.com/adi271213/remit"
RULES = {
    "WF001": ("token-permission-increase", "A job's token permission scope increases."),
    "WF002": ("default-token-permissions", "A job starts relying on, or replaces, the repository's default token "
                                           "permissions."),
    "WF003": ("review-sensitive-trigger", "A review-sensitive trigger such as pull_request_target is added."),
    "WF004": ("new-secret-reference", "A job newly references a secret or forwards all secrets."),
    "WF005": ("runner-selection-change", "A job's runner changes to a self-hosted, custom, group or unresolved "
                                         "selection."),
    "WF007": ("environment-change", "A job's deployment environment is added, removed or changed."),
    "WF008": ("runner-environment-pairing", "A matrix pairs a runner with a different environment."),
    "WF010": ("pull-request-content-in-privileged-workflow", "A pull_request_target, workflow_run or "
                                                          "issue_comment job newly checks out, runs or downloads "
                                                          "pull request content."),
    "WF011": ("mutable-ref-after-approval", "An approval-gated privileged job checks out a pull request reference "
                                            "that can change after approval (TOCTOU)."),
    "WF012": ("cache-in-privileged-job", "A job with write scopes, OIDC, secrets or an environment newly restores "
                                         "files from the Actions cache."),
    "WF013": ("checkout-credentials-kept", "A checkout stops setting persist-credentials: false where the token "
                                           "can write or is a custom token."),
    "WF009": ("third-party-code-in-privileged-job", "Third-party code newly runs in a job with write scopes, OIDC, "
                                                    "secrets or an environment."),
}


DESCRIPTIVE = frozenset({"runBy", "alsoBringsIn", "allowUnsafePrCheckout"})


def _fingerprint(finding):
    # Stable across line moves, so code scanning keeps tracking the same alert.
    after = finding["after"]
    if isinstance(after, dict):
        # These describe the finding rather than identify it (the step that runs the content, the
        # job's other sources, the checkout's opt-out, and for WF010 the gate it waits for), so an
        # alert keeps its fingerprint when one is added or moves.
        descriptive = DESCRIPTIVE | ({"gate"} if finding["rule"] == "WF010" else set())
        after = {key: value for key, value in after.items() if key not in descriptive}
    identity = json.dumps([finding["rule"], finding["file"], finding["job"], after], sort_keys=True)
    return hashlib.sha256(identity.encode()).hexdigest()


def sarif(report: dict) -> dict:
    results = []
    for finding in report["findings"]:
        region = {"startLine": finding.get("line") or 1}
        results.append({
            "ruleId": finding["rule"],
            "level": LEVELS.get(finding.get("severity"), "warning"),
            "message": {"text": finding["message"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": finding["file"]}, "region": region}}],
            "partialFingerprints": {"workflowPrivilegeCheck/v1": _fingerprint(finding)},
            "properties": {"job": finding["job"], "before": finding["before"], "after": finding["after"],
                           **({"severity": finding["severity"]} if "severity" in finding else {})},
        })
    notifications = [{
        "level": "error" if item["kind"] == "error" else "warning",
        "message": {"text": f"{item['file']} ({item['side']}"
                            + (f", job {item['job']}" if item["job"] else "") + f"): {item['reason']}"},
    } for item in report["diagnostics"]]
    rules = [{
        "id": rule,
        "name": name,
        "shortDescription": {"text": description},
        "help": {"text": REVIEW_GUIDANCE[rule]},
        "helpUri": f"{INFORMATION_URI}/blob/main/docs/RULES.md",
        "defaultConfiguration": {"level": "warning"},
        "properties": {"tags": ["security", "github-actions"]},
    } for rule, (name, description) in RULES.items()]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "remit", "version": __version__,
                                "informationUri": INFORMATION_URI, "rules": rules}},
            # Separate categories, so audit and pull request alerts don't close each other.
            "automationDetails": {"id": "remit-audit/" if report.get("mode") == "audit" else "remit/"},
            "invocations": [{"executionSuccessful": report["analysis"] == "complete",
                             "toolExecutionNotifications": notifications}],
            "results": results,
            "properties": {"analysis": report["analysis"], "base": report["base"], "head": report["head"]},
        }],
    }
