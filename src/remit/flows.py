"""What code a job runs: third-party actions and fetches of pull request code.

Steps are followed into local composite actions (`uses: ./path`) and local
reusable workflows (`uses: ./.github/workflows/x.yml`), with bounded depth.
GitHub's same-repository form (`uses: $/path`) is followed the same way.
Nothing is executed; files are read through the snapshot's bounded reader.
"""
import bisect
from dataclasses import dataclass, field
import hashlib
import json
import re

import yaml

from .checkouts import Checkout
from .conditions import FORK_TRIGGERS, blocking_outputs
from .expr import analyze, expression_spans, requires_label, requires_trusted_commenter, trusted_commenters
from .artifacts import default_destination, inline, lands_apart, stays_data
from .shell import (MAX_SUBSTITUTION_DEPTH, commands, dynamic_code, git_subcommands, shell_assignments,
                    without_comments, without_data_heredocs, without_new_branch_names)
from .sources import Snapshot, safe_relative

# Triggers whose runs hold the base repository's secrets and write token while
# being caused by people outside the repository.
PRIVILEGED_TRIGGERS = ("pull_request_target", "workflow_run", "issue_comment")
FIRST_PARTY_OWNERS = {"actions", "github"}
MAX_DEPTH = 10  # GitHub allows 10 levels of nested reusable workflows and composite actions
LOCAL_WORKFLOW = re.compile(r"\.github/workflows/[^/]+\.ya?ml")
# ./ resolves in the runner's workspace and $/ in the workflow's own repository at the running
# commit; for an analysis of one commit both name a file in this snapshot.
LOCAL_PREFIXES = ("./", "$/")
FULL_SHA = re.compile(r"[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")

# Pull request content addressed by commit: fixed once the event fires.
IMMUTABLE_REF = re.compile(
    r"github\s*\.\s*event\s*\.\s*(?:pull_request\s*\.\s*(?:head\s*\.\s*sha|merge_commit_sha)"
    r"|workflow_run\s*\.\s*head_sha)", re.IGNORECASE)
# Pull request content addressed by a name the author can move by pushing.
MUTABLE_REF = re.compile(
    r"github\s*\.\s*(?:head_ref|event\s*\.\s*(?:pull_request\s*\.\s*head\s*\.\s*(?:ref|repo)"
    r"|workflow_run\s*\.\s*(?:head_branch|head_repository)))|refs/pull/", re.IGNORECASE)
# Commands that always bring in the pull request as it is when the job runs. Each part is
# searched for on its own, one after the other, so a long line is read once: a single pattern
# with "anything" between the parts rescans the line from every place it could start.
GH_PR_CHECKOUT = re.compile(r"\bgh\s+pr\s+checkout\b", re.IGNORECASE)
PULL_REF = re.compile(r"\bpull/", re.IGNORECASE)
GH_PR_DIFF = re.compile(r"\bgh\s+pr\s+diff\b", re.IGNORECASE)
# The pull request's diff applied to the workspace.
APPLIES_PATCH = re.compile(r"\|\s*(?:git\s+apply|git\s+am|patch)\b", re.IGNORECASE)
GH_REPO_CLONE = re.compile(r"\bgh\s+repo\s+clone\b", re.IGNORECASE)
# git subcommands that put the content a reference names into the workspace. The reference (or
# a variable carrying it) must be on the same line.
CHECKOUT_SUBCOMMANDS = frozenset({"checkout", "switch", "reset", "fetch", "clone", "pull", "worktree"})
# git subcommands that bring in what a named remote holds.
REMOTE_SUBCOMMANDS = frozenset({"fetch", "pull", "checkout", "switch", "reset", "merge", "worktree", "rebase",
                                "cherry-pick"})
# git remote add NAME URL / git remote set-url NAME URL: the name and the URL.
REMOTE_URL = re.compile(r"\bremote\s+(?:add|set-url)\s+(?:-\S+\s+)*([A-Za-z0-9_.-]+)\s+(\S+)", re.IGNORECASE)
# Package installs that fetch code from a Git URL or a GitHub archive.
PACKAGE_INSTALL = re.compile(r"\b(?:pip3?|pipx|uv\s+pip|poetry|npm|pnpm|yarn|bun|gem|go|cargo)\s+"
                             r"(?:install|i|add|get)\b", re.IGNORECASE)
CODE_URL = re.compile(r"git\+|github:|github\.com|\.git\b|tarball|zipball|/archive/|codeload\.", re.IGNORECASE)
# Writing a download or a pull request diff to a file, and commands that apply or unpack one.
OUTPUT_FILE = re.compile(r"(?:(?<![<>&0-9])>|\btee\s+(?:-a\s+)?|\s-o\s*|\s--output[=\s]|\s-O\s+)\s*"
                         r"[\"']?([A-Za-z0-9_./${}-]+)", re.IGNORECASE)
APPLIES_FILE = re.compile(r"\b(?:git\s+(?:apply|am)|patch|tar|unzip)\b", re.IGNORECASE)
JS_ARCHIVE_DOWNLOAD = re.compile(r"\bdownload(?:Tarball|Zipball)?Archive\s*\(", re.IGNORECASE)
JS_PULL_REQUEST = re.compile(r"pull_request|workflow_run|head_ref|pulls\s*\.\s*get|issue\s*\.\s*number",
                             re.IGNORECASE)
# Reading the pull request's commit or branch from the event payload file.
EVENT_FILE = re.compile(r"GITHUB_EVENT_PATH", re.IGNORECASE)
EVENT_FILE_HEAD = re.compile(r"pull_request\s*\.\s*head\s*\.\s*(sha|ref)|workflow_run\s*\.\s*head_(sha|branch)",
                             re.IGNORECASE)


def script_fetch(line: str, subcommands=None) -> bool:
    """True when a script line fetches the pull request itself: gh pr checkout, git fetch or
    pull of a pull/ ref, or gh pr diff piped into git apply, git am or patch."""
    if GH_PR_CHECKOUT.search(line):
        return True
    subcommands = git_subcommands(line) if subcommands is None else subcommands
    fetch = next((end for name, end in subcommands if name in ("fetch", "pull")), None)
    if fetch is not None and PULL_REF.search(line, fetch):
        return True
    diff = GH_PR_DIFF.search(line)
    return diff is not None and APPLIES_PATCH.search(line, diff.end()) is not None


def script_checkout(line: str, subcommands=None) -> bool:
    """True when a script line runs a git command that checks out or fetches what it names."""
    subcommands = git_subcommands(line) if subcommands is None else subcommands
    return any(name in CHECKOUT_SUBCOMMANDS for name, _ in subcommands) or GH_REPO_CLONE.search(line) is not None


# Downloads count only when they fetch an archive or patch, or feed one to an unpacker:
# a curl of the pull request API for its labels or title is metadata, not content.
# curl and wget, and the downloads a one-line script makes (python -c, node -e, PowerShell).
DOWNLOAD = re.compile(r"\b(?:curl|wget|aria2c|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|urlretrieve|urlopen"
                      r"|requests\s*\.\s*get|https?['\"`)\s]*\.\s*get|fetch\s*\()", re.IGNORECASE)
# codeload.github.com serves only source archives (/zip/REF, /tar.gz/REF, /legacy.zip/REF).
ARCHIVE = re.compile(r"tarball|zipball|/archive/|codeload\.github|\.(?:tar(?:\.gz)?|tgz|zip|diff|patch)\b"
                     r"|\|\s*(?:tar|unzip|git\s+apply|git\s+am|patch|sh|bash)\b", re.IGNORECASE)
# Steps that check who wrote a comment command.
PERMISSION_LOOKUP = re.compile(r"getCollaboratorPermissionLevel|collaborators/[^\s'\"]+/permission|checkCollaborator",
                               re.IGNORECASE)
# Inputs of slash-command actions that reject commenters below a permission level.
PERMISSION_INPUTS = {"permission", "permission-level"}
# Artifacts uploaded by the run that triggered a workflow_run, downloaded by run ID.
RUN_DOWNLOAD = re.compile(r"\bgh\s+run\s+download\b", re.IGNORECASE)
# A script that looks up a run's artifacts through the REST API and downloads one.
ARTIFACT_API = re.compile(r"/actions/runs/[^\s/]+/artifacts|/actions/artifacts/|archive_download_url", re.IGNORECASE)
JS_ARTIFACT_DOWNLOAD = re.compile(r"\bdownloadArtifact\s*\(", re.IGNORECASE)
# The id of the run that triggered a workflow_run workflow. It is not pull request content: it
# selects that run's artifacts, so it is followed (through environment variables, outputs and
# inputs) only to the step that downloads them.
RUN_ID = ("github", "event", "workflow_run", "id")
RUN_ID_REF = re.compile(r"github\s*\.\s*event\s*\.\s*workflow_run\s*\.\s*id\b", re.IGNORECASE)
JS_RUN_ID = re.compile(r"payload\s*\.\s*workflow_run\s*\.\s*id\b")
# The id of the run the job itself is part of: the other run a variable is commonly given.
CURRENT_RUN = re.compile(r"\$\{\{\s*(?i:github\s*\.\s*run_id)\s*\}\}|\$\{GITHUB_RUN_ID\}"
                         r"|\$GITHUB_RUN_ID(?![A-Za-z0-9_])")
# The run whose artifacts a REST request lists: /actions/runs/<run>/artifacts. The run is
# made of ${{ }} expressions, which may hold spaces, and other characters but a space or a
# slash. The three alternatives never match the same text (a $ starts an expression or is
# a character alone), so a line that is not such a request is rejected in linear time.
RUN_ARTIFACTS = re.compile(r"/actions/runs/((?:\$\{\{[^}]*\}\}|\$(?!\{\{)|[^\s/$])+)/artifacts", re.IGNORECASE)
# A request that deletes: never a download.
HTTP_DELETE = re.compile(r"(?:-X\s*|--request[=\s]+|--method[=\s]+)['\"]?DELETE\b", re.IGNORECASE)
# gh run download's options that take a value: the word after one is not the run.
GH_DOWNLOAD_VALUE_OPTIONS = frozenset({"-n", "--name", "-p", "--pattern", "-D", "--dir", "-R", "--repo"})
# run_id: <value> in a github-script script.
JS_RUN_PROPERTY = re.compile(r"\brun_id\s*:\s*([^,}\n]+)")
# { run_id } or { ..., run_id, ... }: the property given the variable of the same name.
JS_RUN_SHORTHAND = re.compile(r"[{,]\s*run_id\s*(?=[,}])")
JS_NAME = re.compile(r"[A-Za-z_$][\w$]*")


@dataclass(frozen=True)
class Code:
    """Third-party code a job runs."""
    target: str  # normalized owner/repo[/path], without the ref
    uses: str    # as written
    file: str
    line: int | None


@dataclass(frozen=True)
class Control:
    """A step whose settings decide what the job trusts: a cache it restores. Carried in the
    codes list."""
    kind: str    # cache
    key: str     # what is compared between base and head
    detail: str  # how it is shown
    file: str
    line: int | None


@dataclass(frozen=True)
class Fetch:
    """A step that brings pull request content into the job."""
    kind: str    # checkout | script | artifact
    ref: str     # the expression or command that selects the content
    mutable: bool
    file: str
    line: int | None
    # A later step in the same steps list that can execute what was brought in: a script or
    # a local action, as "a script (line 40)". None when no such step was seen.
    runner: str | None = field(default=None, compare=False)
    # Every later step that could be that runner, in order, with its if: condition, so a step
    # whose condition rules out the job's trigger is not cited.
    runners: tuple = field(default=(), compare=False)
    # actions/checkout's allow-unsafe-pr-checkout: "true", "expression" (set by one), or None.
    unsafe: str | None = field(default=None, compare=False)
    # For an artifact: whether the download lands apart from the job's code (see artifacts.py).
    # A reported one that does is reported for what a later step may do with it. None when the
    # steps around the download can't be seen, and for other kinds.
    apart: bool | None = field(default=None, compare=False)
    # For an artifact: True when a download action was given no path:, so the artifact is in the
    # workspace. False for a path that is not apart or can't be read, and for other downloads.
    default: bool = field(default=False, compare=False)
    # For an artifact: True when the run it is downloaded from is known to be the triggering one
    # only because its id was followed there through a variable, an output or an input.
    followed: bool = field(default=False, compare=False)
    # The step's own if:, as written. Only for telling a job that moved from one that changed.
    when: str | None = field(default=None, compare=False)


@dataclass(frozen=True)
class Unresolved:
    """Event data that reaches code in a way this analysis can't follow. Carried in the codes
    list; in a privileged job it makes the analysis incomplete."""
    reason: str
    key: str     # equal for the same step on both sides of a change
    file: str
    line: int | None


# Actions known to treat their inputs as data, not code or a reference to fetch.
DATA_ACTIONS = frozenset({"actions/upload-artifact", "actions/labeler"})


def _digest(value) -> str:
    try:
        text = json.dumps(value, sort_keys=True, default=str)
    except (TypeError, ValueError, RecursionError):
        text = repr(value)
    return hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16]


def unresolved_event_data(values) -> str | None:
    """Why event data in these strings can't be followed, if it can't: the event (or a part of
    it that holds pull request content) used whole, indexed by a computed value, or in an
    expression that can't be parsed."""
    for text in values:
        for expression in expressions(text) if isinstance(text, str) else ():
            reason = analyze(expression).unresolved
            if reason:
                return reason
    return None


def step_unresolved(step: dict) -> str | None:
    """Why event data reaching this step's script, inputs or env can't be followed, if it can't."""
    uses = step.get("uses") if isinstance(step.get("uses"), str) else ""
    if "${{" in uses:
        return "the action a step uses is chosen by an expression"
    name = uses.split("@", 1)[0].strip().casefold()
    if "run" not in step and (not uses or name in DATA_ACTIONS):
        return None
    reason = unresolved_event_data([step.get("run"), *_strings(step.get("with")), *_strings(step.get("env"))])
    if reason:
        where = "a script" if "run" in step else f"action {uses.strip()}"
        return f"Event data reaches {where}, but {reason}, so whether it is pull request content can't be told."
    return None


def step_unresolved_in(step: dict, ctx: "Context") -> str | None:
    """Why pull request content reaching this step can't be followed, given what it sees: an
    action this analysis can't read that is passed pull request content, or a script that uses
    it with eval, a command named by a command substitution or an indirect expansion. Called
    for steps that don't already bring the content in."""
    uses = step.get("uses") if isinstance(step.get("uses"), str) else ""
    name = uses.split("@", 1)[0].strip().casefold()
    if uses and not uses.startswith(LOCAL_PREFIXES) and name not in DATA_ACTIONS | {"actions/checkout"}:
        options = step.get("with") if isinstance(step.get("with"), dict) else {}
        for key, value in options.items():
            taint = taint_of(value, ctx)
            if taint and not _commit_label(name, key, value, taint):
                return (f"Action {uses.strip()} is given pull request content ({taint.source}) in its {key} "
                        f"input, and what it does with it can't be seen.")
    run = step.get("run")
    if isinstance(run, str) and (dynamic := dynamic_code(run)):
        taint = taint_of(run, ctx, shell=True)
        if taint is None and "${!" in run:
            taint = next((t for t in ctx.env.values() if t), None)  # any variable can be named
        if taint:
            return (f"A script uses pull request content ({taint.source}) and {dynamic}, so which "
                    f"command runs with it can't be told.")
    return None


# Input names that select or run code: a SHA given to one of these can be checked out or executed.
CODE_INPUT_WORDS = frozenset({"ref", "refs", "sha", "branch", "rev", "revision", "checkout", "fetch", "clone",
                              "repository", "repo", "script", "run", "command", "cmd", "args", "shell", "code",
                              "entrypoint", "path", "pr", "pull", "patch", "diff", "tree", "worktree", "target"})
# Actions whose name says they fetch or change Git content.
CODE_ACTION = re.compile(r"checkout|fetch|clone|download|patch|apply|merge|rebase|cherry|worktree"
                         r"|(?:^|[/_-])git(?:$|[_-])")
_SHA_SOURCE = re.compile(r"(?:head[._]sha|merge_commit_sha|head_commit\.id)$")


def _commit_label(action: str, key: str, value, taint: "Taint") -> bool:
    """True when an action is given only the pull request's commit SHA as a label (a reporter's
    commit:, a coverage tool's override_commit:): an immutable identifier, in an input whose name
    doesn't select or run code, of an action whose name doesn't say it fetches code. A SHA is not
    code; what matters is whether the action checks it out, and these inputs don't name that."""
    if taint.mutable or not _SHA_SOURCE.search(taint.source) or CODE_ACTION.search(action):
        return False
    words = set(re.split(r"[^a-z0-9]+", str(key).casefold()))
    if words & CODE_INPUT_WORDS:
        return False
    # The whole value is the expression: no other text that could make it a command or a path.
    return isinstance(value, str) and bool(re.fullmatch(r"\s*\$\{\{[^}]*\}\}\s*", value))


def third_party_target(value: str, repository: str | None = None) -> str | None:
    """owner/repo[/path] for code from outside the repository, else None.

    repository (owner/repo) is the repository being analysed, when known: references to
    it by full name and a branch or tag (owner/repo/.github/workflows/x.yml@main) are its
    own code.
    """
    if not isinstance(value, str) or value.startswith(LOCAL_PREFIXES) or "${{" in value:
        return None
    if value.startswith("docker://"):
        return container_target(value)
    target = value.split("@", 1)[0].strip().casefold()
    if "/" not in target or target.split("/", 1)[0] in FIRST_PARTY_OWNERS:
        return None
    own = repository.casefold() if repository else None
    ref = value.split("@", 1)[1].strip() if "@" in value else ""
    # A full SHA can name a commit that exists only in a fork (an impostor commit), so
    # only branch and tag references count as the repository's own code.
    if own and (target == own or target.startswith(own + "/")) and not FULL_SHA.fullmatch(ref):
        return None
    return target


def container_target(value: str) -> str | None:
    """A stable image repository key for a job, service or docker action container."""
    if not isinstance(value, str) or "${{" in value:
        return None
    image = value.strip()
    if image.startswith("docker://"):
        image = image[len("docker://"):]
    if not image:
        return None
    image = image.split("@", 1)[0]
    slash = image.rfind("/")
    colon = image.rfind(":")
    if colon > slash:
        image = image[:colon]
    return "docker://" + image.casefold() if image else None


@dataclass(frozen=True)
class Mount:
    """What an actions/checkout step put at a workspace path."""
    repository: str | None  # owner/repo of another repository; None for this one
    ref: str


def checkout_mount(step: dict, repository: str | None) -> tuple[str, Mount] | None:
    """(workspace path, Mount) for a checkout with literal inputs, else None."""
    uses = step.get("uses")
    if not isinstance(uses, str) or not uses.casefold().startswith("actions/checkout@"):
        return None
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    values = {key: options.get(key, "") for key in ("repository", "ref", "path")}
    if not all(isinstance(value, str) for value in values.values()):
        return None
    other, path = values["repository"].strip(), values["path"].strip().strip("/")
    if other == "${{ github.repository }}" or (repository and other.casefold() == repository.casefold()):
        other = ""
    # Where the code comes from needs a literal repository and path; the ref is only shown.
    if "${{" in other or "${{" in path:
        return None
    path = safe_relative(path) if path else ""
    if path is None:
        return None
    return path, Mount(other.casefold() or None, values["ref"].strip())


def _key(node, name):
    """(line, value node) for a mapping key, else (None, None)."""
    if isinstance(node, yaml.nodes.MappingNode):
        for key, value in node.value:
            if isinstance(key, yaml.nodes.ScalarNode) and key.value == name:
                return key.start_mark.line + 1, value
    return None, None


def _strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)


# Pull request data looked up while the job runs, after any approval.
GH_PR_VIEW = re.compile(r"\bgh\s+pr\s+view\b", re.IGNORECASE)
GH_API = re.compile(r"\bgh\s+api\b", re.IGNORECASE)
PULLS = re.compile(r"\bpulls\b", re.IGNORECASE)
API_URL = "api.github.com/repos/"
JS_IMMUTABLE = re.compile(r"payload\s*\.\s*(?:pull_request\s*\.\s*head\s*\.\s*sha|workflow_run\s*\.\s*head_sha)",
                          re.IGNORECASE)
JS_MUTABLE = re.compile(r"payload\s*\.\s*(?:pull_request\s*\.\s*head\s*\.\s*ref|workflow_run\s*\.\s*head_branch)",
                        re.IGNORECASE)
# A command run from a github-script script: exec.exec('git', [...]), execSync('git ...'),
# spawn('bash', ['-c', 'git ...']).
JS_EXEC_CALL = re.compile(r"""\b(?:exec(?:Sync|File(?:Sync)?)?|spawn(?:Sync)?|getExecOutput)\s*(\()""")
JS_GIT = re.compile(r"(?<![\w./-])git\b")
JS_GIT_FETCH = re.compile(r"""[\s`'"\[,](?:fetch|pull|checkout|switch|reset|clone|worktree)\b""")
JS_GH_CHECKOUT = re.compile(r"""(?<![\w./-])gh[\s`'",\[\]]+pr[\s`'",\[\]]+checkout\b""")
# A source archive of a repository, requested by URL from a script (fetch, https.get, github.request).
JS_ARCHIVE_URL = re.compile(r"/(?:zipball|tarball)\b|codeload\.github|/archive/", re.IGNORECASE)
# An environment variable read in a script: process.env.NAME or process.env['NAME'].
JS_ENV = re.compile(r"""process\s*\.\s*env\s*(?:\.\s*|\[\s*['"`])([A-Za-z_][A-Za-z0-9_]*)""")
# The pull request's commit, branch or ref read anywhere in the script.
JS_HEAD = re.compile(r"pull_request\s*\.\s*head\s*\.\s*(?:sha|ref)\b|workflow_run\s*\.\s*head_(?:sha|branch)\b"
                     r"|\bhead_ref\b|\bpull/", re.IGNORECASE)
MAX_JS_CALL = 4000
MAX_JS_CALLS = 256  # each call is scanned up to MAX_JS_CALL characters
# A GitHub source archive, by URL or REST endpoint: zipball, tarball, codeload.github.com or
# github.com/OWNER/REPO/archive/. Not a file merely named tarball.tgz.
GITHUB_ARCHIVE = re.compile(r"/(?:zipball|tarball)(?=[/?#\s'\"`)]|$)|codeload\.github\.com/"
                            r"|github\.com/[^/\s'\"`]+/[^/\s'\"`]+/archive/", re.IGNORECASE)
# What a github-script script reads that never comes from the pull request: the run's own commit
# and ref, this repository's names, and the pull request's base.
JS_FIXED = re.compile(r"\b(?:github\s*\.\s*)?context\s*\.\s*(?:sha|ref|repo(?:\s*\.\s*(?:owner|repo))?"
                      r"|payload\s*\.\s*(?:pull_request\s*\.\s*base\s*\.\s*(?:sha|ref)"
                      r"|repository\s*\.\s*(?:default_branch|full_name|name|owner\s*\.\s*login)))\b")
# A branch that git checkout -b / switch -c creates is named, not fetched: the name is dropped.
JS_NEW_BRANCH = re.compile(
    r"""(?:(['"`])(?:-b|-B|--orphan)\1\s*,\s*|(?<![\w-])(?:-b|-B|--orphan)\s+"""
    r"""|(['"`])switch\2\s*,\s*(['"`])(?:-c|-C|--create|--force-create)\3\s*,\s*"""
    r"""|\bswitch\s+(?:-c|-C|--create|--force-create)\s+)"""
    r"""(?:'[^'\n]*'|"[^"\n]*"|`[^`\n]*`|\$\{[^}\n]*\}|[\w$.]+)""")
# A value joined to the end of a string with +: a literal or a name, property or call chain.
JS_JOINED = re.compile(r"\s*\+\s*(?:'(?:[^'\\\n]|\\.)*'|\"(?:[^\"\\\n]|\\.)*\"|`[^`]*`"
                       r"|[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*|\[[^\]\n]*\]|\([^()\n]*\))*)")
JS_CODE_LEFT = re.compile(r"(?<![\w$.?])[A-Za-z_$][\w$]*\s*:(?!:)|\.\.\.|\b(?:true|false|null|undefined|await"
                          r"|String|Number)\b")
# The regular expressions below are applied to repository-controlled text, so each scan is
# linear in its input: an attacker's pull request can make a line as long as a workflow file.
ENV_REF = re.compile(r"\benv\s*\.\s*([A-Za-z_][A-Za-z0-9_]*)")
STEP_OUTPUT_REF = re.compile(r"\bsteps\s*\.\s*([A-Za-z_][\w-]*)\s*\.\s*outputs\s*\.\s*([A-Za-z_][\w-]*)")
NEEDS_OUTPUT_REF = re.compile(r"\bneeds\s*\.\s*([A-Za-z_][\w-]*)\s*\.\s*outputs\s*\.\s*([A-Za-z_][\w-]*)")
INPUT_REF = re.compile(r"\binputs\s*\.\s*([A-Za-z_][\w-]*)")
SHELL_VAR = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?")
# The target of echo "name=value" >> "$GITHUB_OUTPUT" / $GITHUB_ENV, matched where a >> starts.
FILE_TARGET = re.compile(r""">>\s*["']?\$\{?(GITHUB_OUTPUT|GITHUB_ENV)\}?""")
NAME_START = frozenset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")
SET_OUTPUT = re.compile(r"""setOutput\(\s*['"]([\w-]+)['"]\s*,\s*([^)\n]*)\)""")


@dataclass(frozen=True)
class Taint:
    """A value that carries pull request content, and where it came from."""
    source: str
    mutable: bool
    # The pull request list of a workflow_run event (or an entry of it, or an entry's head) used
    # whole. It holds each pull request's head and base alike, so a value read from it is pull
    # request content only when the head is what was read: see _narrowed.
    whole: bool = False


def expressions(text: str) -> list[str]:
    """The contents of each ${{ ... }} in text. A }} inside a quoted string does not close one."""
    return [text[start + 3:end - 2] for start, end in expression_spans(text)]


def without_expressions(text: str) -> str:
    """text with every complete ${{ ... }} removed."""
    parts, position = [], 0
    for start, end in expression_spans(text):
        parts.append(text[position:start])
        position = end
    parts.append(text[position:])
    return "".join(parts)


def pull_request_lookup(text: str) -> bool:
    """gh pr view, gh api ... pulls on one line, or an api.github.com/repos/.../pulls URL."""
    if GH_PR_VIEW.search(text):
        return True
    # gh and api may be split across lines (\s+), but pulls must follow on the line where api ends.
    pulls = [found.start() for found in PULLS.finditer(text)]
    for found in GH_API.finditer(text):
        line_end = text.find("\n", found.end())
        line_end = len(text) if line_end < 0 else line_end
        after = bisect.bisect_left(pulls, found.end())
        if after < len(pulls) and pulls[after] < line_end:
            return True
    lowered = text.casefold()
    for token in re.split(r"[\s'\"]+", lowered):
        index = token.find(API_URL)
        if index >= 0 and "/pulls" in token[index + len(API_URL):]:
            return True
    return False


def file_writes(line: str) -> list[tuple[str, str, str]]:
    """(name, value, GITHUB_OUTPUT | GITHUB_ENV) for each echo "name=value" >> target on a line."""
    writes, segment_start, position = [], 0, 0
    while (arrow := line.find(">>", position)) >= 0:
        target = FILE_TARGET.match(line, arrow)
        if not target:
            position = arrow + 1
            continue
        segment = line[segment_start:arrow]
        equals = -1
        while (equals := segment.find("=", equals + 1)) >= 0:
            start = equals
            while start > 0 and (segment[start - 1].isalnum() or segment[start - 1] in "_-"):
                start -= 1
            first = next((i for i in range(start, equals) if segment[i] in NAME_START), None)
            if first is not None:
                value = segment[equals + 1:].rstrip()
                if value[-1:] in ("'", '"'):
                    value = value[:-1]
                writes.append((segment[first:equals], value, target.group(1)))
                break
        position = segment_start = target.end()
    return writes


def _combine(taints):
    taints = [t for t in taints if t is not None]
    if not taints:
        return None
    named = [t for t in taints if not t.whole]
    if not named:
        return Taint(taints[0].source, True, True)
    # A named reference decides: the list beside it adds nothing that is known to be content.
    return Taint(named[0].source, any(t.mutable for t in named))


# .head, ["head"] or ['head'] read from a parsed pull request list, and the field read from it.
HEAD_READ = re.compile(r"""(?:\.|\[\s*['"])head\b['"]?\s*\]?(?:\s*(?:\.|\[\s*['"])\s*([A-Za-z_]+))?""")
BASE_READ = re.compile(r"""(?:\.|\[\s*['"])base\b""")


def _narrowed(taint: "Taint | None", text) -> "Taint | None":
    """taint, or what is left of it once text is known to read one field out of the pull request
    list: a value read from the list's head (jq '.[0].head.sha', prs[0].head.ref) is pull request
    content like github.event.workflow_run.head_sha, immutable when only the commit is read.
    Anything else read from the list stays the list: it may be the base. So does a value whose
    text names both ends (select(.head.ref == "x") | .base.sha): which one it holds is not read."""
    if taint is None or not taint.whole or not isinstance(text, str):
        return taint
    fields = [match.group(1) for match in HEAD_READ.finditer(text)]
    if not fields or BASE_READ.search(text):
        return taint
    commit = all(name == "sha" for name in fields)
    return Taint(f"{LIST_SOURCE}: head.sha" if commit else f"{LIST_SOURCE}: head", not commit)


LIST_SOURCE = "github.event.workflow_run.pull_requests"


def list_read(document) -> str | None:
    """The pull request list (its source) when an expression anywhere in a workflow or action
    file uses it whole."""
    for text in _strings(document):
        if "pull_requests" in text.casefold():
            for expression in expressions(text):
                whole = analyze(expression).whole
                if whole:
                    return whole[0]
    return None


def _untraced(source: str, shown: str) -> tuple:
    """What fetch_of answers for a step that brings in something that is neither a fixed value
    nor followed from the pull request, where the pull request list is read whole: not a fetch
    that can be reported, but a reason the analysis is incomplete."""
    return ("unresolved", f"{source} is read whole in this workflow, and a step brings in something that is "
            f"neither a fixed value nor a value followed from it ({' '.join(shown.split())[:200]}), so whether "
            "it is a pull request's head can't be told.", False)


# A word that names where a download or a package install fetches from: a URL.
URL_WORD = re.compile(r"://|^git\+|^github:", re.IGNORECASE)


def _unseen_source(line: str, checkout: bool, fetches: bool, known) -> bool:
    """True when a script line brings in something this analysis can't trace: a git command
    that checks out or fetches a word that is not a fixed value, or a download or package
    install from a URL that is not one."""
    words = _words(without_new_branch_names(line))
    if checkout and not all(_fixed(word, known) for word in words):
        return True
    return fetches and any(URL_WORD.search(word.strip("'\"")) and not _fixed(word, known) for word in words)


def _from_list(taint: "Taint") -> bool:
    """True for a value read from the head of the pull request list (see _narrowed): content
    1.4.7 did not follow, which must not take the lead of a job's finding from a source it did."""
    return f"{LIST_SOURCE}: head" in taint.source


def _unknown_field(shown: str, taint: "Taint") -> tuple:
    """What fetch_of answers for a step whose content is selected by a value read from the pull
    request list without naming its head: not a fetch that can be reported, but a reason the
    analysis is incomplete."""
    return ("unresolved", f"A value read from {taint.source} selects what a step brings in "
            f"({' '.join(shown.split())[:200]}), but whether it is a pull request's head or its base can't be "
            "told.", False)


KNOWN = object()
UNRESOLVED = object()


@dataclass
class Context:
    """What a step can see: environment variables, earlier step outputs, needs outputs and inputs."""
    env: dict = field(default_factory=dict)      # name -> Taint
    outputs: dict = field(default_factory=dict)  # (step id, name), casefolded -> Taint
    needs: dict = field(default_factory=dict)    # (job, name), casefolded -> Taint
    inputs: dict = field(default_factory=dict)   # name, casefolded -> Taint
    mounts: dict = field(default_factory=dict)   # workspace path ("" = root) -> Mount
    # Variables set to a value known not to come from the pull request (a literal or a trusted
    # expression). A name in neither env nor known has a value this analysis can't see.
    known: set = field(default_factory=set)
    # $GITHUB_ENV writes made by the steps run in this context, in order: name -> a Taint, KNOWN
    # or UNRESOLVED. A composite action's writes are applied to its caller from this record,
    # not from a comparison of scoped values, which a step's own env: can make look unchanged.
    exports: dict = field(default_factory=dict)
    forgot: bool = False  # a step ran that may have set variables without this analysis seeing it
    # What was given the id of the run that triggered a workflow_run workflow: ("env", NAME),
    # ("steps", id, output), ("needs", job, output) and ("inputs", name), the last three
    # casefolded. Kept apart from the taints above: the id is not pull request content, and only
    # the steps that download a run's artifacts look at it.
    runs: set = field(default_factory=set)
    # What each $GITHUB_ENV write recorded in exports says about the triggering run's id: True
    # (the value written carries it), False (a value known to be something else) or None.
    run_exports: dict = field(default_factory=dict)
    # The pull request list of a workflow_run event (its source) when the workflow, or local
    # code it calls, uses it whole somewhere. A value may then be taken from the list in a way
    # that is not followed (a file, a loop, a script file's output), so a step that brings in
    # something that is neither fixed nor followed may bring in a commit taken from it.
    listed: str | None = None

    def forget_known(self):
        """After a step that can write $GITHUB_ENV unseen (an action that isn't followed, a
        script whose writes can't all be read), no variable's value is known any more."""
        self.known.clear()
        self.forgot = True

    def copy(self):
        return Context(dict(self.env), dict(self.outputs), dict(self.needs), dict(self.inputs), dict(self.mounts),
                       set(self.known), runs=set(self.runs), listed=self.listed)

    def run_reference(self, parts: tuple) -> bool:
        """True when a canonical env, steps, needs or inputs path names a value that was given
        the triggering run's id."""
        if len(parts) >= 2 and parts[0] == "env":
            # Context property names are case-insensitive in expressions.
            return any(key[0] == "env" and key[1].casefold() == parts[1].casefold() for key in self.runs)
        if len(parts) >= 4 and parts[0] in ("steps", "needs") and parts[2] == "outputs":
            return (parts[0], parts[1].casefold(), parts[3].casefold()) in self.runs
        if len(parts) >= 2 and parts[0] == "inputs":
            return ("inputs", parts[1].casefold()) in self.runs
        return False

    def set_variable(self, name: str, effect):
        """Apply one assignment: a Taint, KNOWN (a value that clears an earlier taint) or
        UNRESOLVED (a value that can't be read, which leaves an earlier taint in place)."""
        if effect is KNOWN:
            self.env.pop(name, None)
            self.known.add(name)
        elif effect is UNRESOLVED:
            self.known.discard(name)
        else:
            self.env[name] = effect
            self.known.discard(name)

    def env_expression(self, name):
        # Context property names are case-insensitive in expressions.
        return self.env.get(name) or next((t for k, t in self.env.items() if k.casefold() == name.casefold()), None)


def taint_of(value, ctx: Context, shell: bool = False) -> Taint | None:
    """Whether a string carries pull request content, directly or through ctx."""
    if not isinstance(value, str):
        return None
    found = []
    if IMMUTABLE_REF.search(value) or MUTABLE_REF.search(value):
        match = IMMUTABLE_REF.search(value) or MUTABLE_REF.search(value)
        found.append(Taint(match.group(0), bool(MUTABLE_REF.search(value)) and not IMMUTABLE_REF.search(value)))
    direct = bool(found)
    for expression in expressions(value):
        found += [ctx.env_expression(m.group(1)) for m in ENV_REF.finditer(expression)]
        found += [ctx.outputs.get((m.group(1).casefold(), m.group(2).casefold()))
                  for m in STEP_OUTPUT_REF.finditer(expression)]
        found += [ctx.needs.get((m.group(1).casefold(), m.group(2).casefold()))
                  for m in NEEDS_OUTPUT_REF.finditer(expression)]
        found += [ctx.inputs.get(m.group(1).casefold()) for m in INPUT_REF.finditer(expression)]
        # The parsed expression catches the spellings the patterns above don't: index syntax
        # (github.event['pull_request']), fromJSON(toJSON(...)), format() and array elements.
        analysis = analyze(expression)
        if not direct:
            found += [Taint(source, mutable, source in analysis.whole) for source, mutable in analysis.content]
        found += [_context_taint(parts, ctx) for parts in analysis.paths]
    if shell:
        found += [ctx.env.get(m.group(1)) for m in SHELL_VAR.finditer(without_expressions(value))]
        if pull_request_lookup(value):
            found.append(Taint("pull request data looked up while the job runs", True))
        if EVENT_FILE.search(value) and (head := EVENT_FILE_HEAD.search(value)):
            found.append(Taint("the event payload in $GITHUB_EVENT_PATH",
                               (head.group(1) or head.group(2) or "").casefold() in ("ref", "branch")))
    return _narrowed(_combine(found), value)


def _context_taint(parts: tuple, ctx: Context) -> Taint | None:
    """The taint of a canonical env, steps, needs or inputs path, if it has one."""
    if len(parts) >= 2 and parts[0] == "env":
        return ctx.env_expression(parts[1])
    if len(parts) >= 4 and parts[0] in ("steps", "needs") and parts[2] == "outputs":
        table = ctx.outputs if parts[0] == "steps" else ctx.needs
        return table.get((parts[1], parts[3]))
    if len(parts) >= 2 and parts[0] == "inputs":
        return ctx.inputs.get(parts[1])
    return None


def run_of(value, ctx: Context, shell: bool = False) -> bool:
    """Whether a string carries the id of the run that triggered a workflow_run workflow: named
    in an expression (github.event.workflow_run.id), or read from an environment variable, an
    output or an input that ctx knows was given it. In a script, what a command substitution
    prints is not the id it was given (select(.id != $RUN_ID) picks another run)."""
    if not isinstance(value, str) or (not ctx.runs and "workflow_run" not in value.casefold()):
        return False
    if shell:
        value = _without_substitutions(value)
    for expression in expressions(value):
        analysis = analyze(expression)
        # An expression that can't be parsed is searched for the same references as text.
        read = analysis.paths if analysis.parsed else _run_references(expression)
        if any(parts == RUN_ID or ctx.run_reference(parts) for parts in read):
            return True
    if shell:
        return any(("env", m.group(1)) in ctx.runs for m in SHELL_VAR.finditer(without_expressions(value)))
    return False


def _without_substitutions(text: str) -> str:
    """Shell text with the body of each command substitution ($(...) and backquotes) removed."""
    spans = sorted(span for command in commands(text) for _, _, substitutions in command for span in substitutions)
    kept, position = [], 0
    for start, end in spans:
        if start >= position:
            kept.append(text[position:start])
            position = end
    return "".join(kept) + text[position:]


def _run_references(expression: str) -> list[tuple]:
    """The run id and the env, steps, needs and inputs values that an expression's text names,
    as canonical paths."""
    return ([RUN_ID] if RUN_ID_REF.search(expression) else []) \
        + [("env", m.group(1)) for m in ENV_REF.finditer(expression)] \
        + [("steps", m.group(1), "outputs", m.group(2)) for m in STEP_OUTPUT_REF.finditer(expression)] \
        + [("needs", m.group(1), "outputs", m.group(2)) for m in NEEDS_OUTPUT_REF.finditer(expression)] \
        + [("inputs", m.group(1)) for m in INPUT_REF.finditer(expression)]


def _run_state(value, ctx: Context, shell: bool = False) -> bool | None:
    """What a value says about the triggering run's id: True when it carries it, False when it
    is known to be something else (a fixed value, or the id of the run the job itself is part
    of), None when it can't be read."""
    if run_of(value, ctx, shell=shell):
        return True
    other = CURRENT_RUN.sub("0", value) if isinstance(value, str) else value
    return False if known_value(other, shell=shell, known=ctx.known if shell else frozenset()) else None


def _note_run(target: Context, name: str, value, ctx: Context, shell: bool = False,
              declared: bool = False) -> bool | None:
    """Record in target whether the variable name, given value (read in ctx), holds the
    triggering run's id, and return what the value says about it (see _run_state). A value that
    carries the id marks the name and a value known to be something else clears it. One that
    can't be read clears it too when it is declared in an env: mapping, which replaces whatever
    the name held; assigned in a script, where the assignment may not be reached, it leaves the
    name as it was, as for a pull request value."""
    state = _run_state(value, ctx, shell)
    key = ("env", name)
    if state:
        target.runs.add(key)
    elif declared or state is False:
        target.runs.discard(key)
    return state


def _run_inputs(options: dict, declared, ctx: Context) -> set:
    """("inputs", name) for each input of a local action or reusable workflow that is given the
    triggering run's id: by the caller's with:, or by the declared default of an input the
    caller did not pass."""
    found = {("inputs", name.casefold()) for name, value in options.items()
             if isinstance(name, str) and run_of(value, ctx)}
    if isinstance(declared, dict):
        passed = {name.casefold() for name in options if isinstance(name, str)}
        found |= {("inputs", name.casefold()) for name, spec in declared.items()
                  if isinstance(name, str) and name.casefold() not in passed and isinstance(spec, dict)
                  and run_of(spec.get("default"), ctx)}
    return found


def _other_run(options: dict, ctx: Context) -> bool:
    """True when actions/download-artifact's run-id input is given the triggering run's id
    through ctx. Without a run-id the action downloads the current run's own artifacts."""
    return any(isinstance(name, str) and name.strip().casefold() == "run-id" and run_of(value, ctx)
               for name, value in options.items())


def _js_run(script: str, ctx: Context) -> bool:
    """True when a github-script script passes the triggering run's id as a run_id: written
    there (run_id: Number(process.env.RUN_ID)), or through a variable the script sets from it
    (const id = process.env.RUN_ID; ... run_id: id, or the shorthand { run_id }). The id read
    anywhere else in the script (a log line, a comparison) does not make a download the
    triggering run's."""
    if not run_of(script, ctx) and not any(("env", m.group(1)) in ctx.runs for m in JS_ENV.finditer(script)):
        return False
    given = [match.group(1).strip() for match in JS_RUN_PROPERTY.finditer(script)]
    given += ["run_id"] * len(JS_RUN_SHORTHAND.findall(script))
    return any(_js_carries_run(value, script, ctx) for value in given)


def _js_carries_run(value: str, script: str, ctx: Context, depth: int = 0) -> bool:
    """True when a script value is the triggering run's id: it reads it, or names a variable
    the script declares from a value that does."""
    if run_of(value, ctx) or any(("env", m.group(1)) in ctx.runs for m in JS_ENV.finditer(value)):
        return True
    if depth >= MAX_SUBSTITUTION_DEPTH:
        return False
    for name in set(JS_NAME.findall(without_expressions(value))):
        for match in re.finditer(r"\b(?:const|let|var)\s+" + re.escape(name) + r"\s*=\s*([^;\n]+)", script):
            if _js_carries_run(match.group(1), script, ctx, depth + 1):
                return True
    return False


def _downloads(text: str, depth: int = 0) -> bool:
    """True when a command in text runs a download tool (curl, wget and the like) for anything
    but an HTTP DELETE. Each command is judged by itself, without the commands substituted into
    it: a line that deletes one thing and downloads another downloads."""
    if not DOWNLOAD.search(text):
        return False
    if not HTTP_DELETE.search(text) or depth > MAX_SUBSTITUTION_DEPTH:
        return True
    for command in commands(text):
        inner = [span for _, _, substitutions in command for span in substitutions]
        own, position = "", command[0][0]
        for start, end in inner:
            own, position = own + text[position:start], end
        own += text[position:command[-1][1]]
        if (DOWNLOAD.search(own) and not HTTP_DELETE.search(own)) \
                or any(_downloads(text[start:end], depth + 1) for start, end in inner):
            return True
    return False


def _downloaded_runs(text: str, depth: int = 0) -> list[str]:
    """The run named by each `gh run download` in text: the first word after it that is neither
    an option nor an option's value. A command that names no run adds nothing."""
    found = []
    for command in commands(text):
        words = [text[start:end] for start, end, _ in command]
        lowered = [word.casefold() for word in words]
        for index in range(len(words) - 2):
            if lowered[index:index + 3] != ["gh", "run", "download"]:
                continue
            skip = False
            for word in words[index + 3:]:
                if skip:
                    skip = False
                elif word in GH_DOWNLOAD_VALUE_OPTIONS:
                    skip = True
                elif not word.startswith("-"):
                    found.append(word)
                    break
            break
        if depth < MAX_SUBSTITUTION_DEPTH:
            for _, _, substitutions in command:
                for start, end in substitutions:
                    found += _downloaded_runs(text[start:end], depth + 1)
    return found


# Expressions whose value never comes from the pull request in the privileged triggers.
TRUSTED_EXPRESSIONS = frozenset({"github.sha", "github.ref", "github.ref_name", "github.base_ref",
                                 "github.event.repository.default_branch",
                                 "github.event.pull_request.base.sha", "github.event.pull_request.base.ref"})
# Expressions and default variables that a source archive's URL or a git command can be built
# from without naming anything the pull request controls. A step can't change GITHUB_*
# variables: GitHub ignores $GITHUB_ENV writes to them.
FIXED_EXPRESSIONS = TRUSTED_EXPRESSIONS | {"github.repository", "github.repository_owner", "github.server_url",
                                           "github.api_url", "github.event.repository.full_name",
                                           "github.event.repository.name", "github.event.repository.owner.login"}
FIXED_VARIABLES = frozenset({"GITHUB_REPOSITORY", "GITHUB_REPOSITORY_OWNER", "GITHUB_SHA", "GITHUB_REF",
                             "GITHUB_REF_NAME", "GITHUB_BASE_REF", "GITHUB_SERVER_URL", "GITHUB_API_URL"})


# One $NAME or ${NAME} reference at the start of the text after a dollar sign.
_SHELL_NAME = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*)")


def known_value(value, shell: bool = False, known=frozenset()) -> bool:
    """True when value is a fixed literal, or built only from trusted expressions.

    A value that refers to anything else (another variable, an input, a command) is unknown:
    replacing a pull request reference with it does not show the reference is gone. In a
    script, $NAME and ${NAME} are fine when NAME itself holds a known value.
    """
    if isinstance(value, (bool, int, float)):
        return True
    if not isinstance(value, str):
        return False
    if any(" ".join(e.split()).casefold() not in TRUSTED_EXPRESSIONS for e in expressions(value)):
        return False
    rest = without_expressions(value)
    if "${{" in rest:
        return False
    if not shell:
        return True
    # In a script, $X, ${X}, $(...) and `...` are expanded by the shell.
    if "`" in rest:
        return False
    position = rest.find("$")
    while position >= 0:
        match = _SHELL_NAME.match(rest, position + 1)
        if match is None or (match.group(1) or match.group(2)) not in known:
            return False
        position = rest.find("$", match.end())
    return True


def _effect(value, ctx: Context, shell: bool = False):
    """What assigning value does to a variable: a Taint, KNOWN or UNRESOLVED."""
    taint = taint_of(value, ctx, shell=shell)
    if taint is not None:
        return taint
    return KNOWN if known_value(value, shell=shell, known=ctx.known if shell else frozenset()) else UNRESOLVED


def _apply_env(target: Context, env, ctx: Context):
    """Set target's variables from an env: mapping, with values read in ctx: a pull request
    value taints the name, a known value replaces (clears) an earlier taint, and an unknown
    value leaves it as it was."""
    if not isinstance(env, dict):
        return
    for name, value in env.items():
        if isinstance(name, str):
            target.set_variable(name, _effect(value, ctx))
            _note_run(target, name, value, ctx, declared=True)


def logical_lines(script: str) -> list[str]:
    """The script's lines, with a line that ends in a backslash joined to the one after it,
    as the shell reads them: a command continued on the next line is one command."""
    lines, pending = [], []
    for line in script.splitlines():
        backslashes = len(line) - len(line.rstrip("\\"))
        if backslashes % 2:
            pending.append(line[:-1])
        else:
            lines.append(" ".join([*pending, line]) if pending else line)
            pending = []
    if pending:
        lines.append(" ".join(pending))
    return lines


def _shown(text: str, taint: Taint) -> str:
    text = " ".join(text.split())
    return text if taint.source in text else f"{text} (from {taint.source})"


def condition_text(value) -> str | None:
    """An if: as two jobs' conditions are compared: its text, without a ${{ }} around all of it."""
    if value is None:
        return None
    text = " ".join(str(value).split())
    if text.startswith("${{") and text.endswith("}}") and "${{" not in text[3:]:
        text = text[3:-2].strip()
    return text


def fetch_of(step: dict, ctx: Context | None = None) -> tuple | None:
    """(kind, selector, mutable) when the step brings pull request content in. A fourth item,
    True, marks an artifact download known to be from the triggering run only because the run's
    id was followed there. ("unresolved", reason, False) when what the step brings in is selected
    by a value read from the pull request list without naming its head: no fetch to report, but
    a reason the analysis is incomplete."""
    ctx = ctx or Context()
    uses = step.get("uses")
    uses = uses.casefold() if isinstance(uses, str) else ""
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    if uses.startswith("actions/checkout@") or uses == "actions/checkout":
        ref = options.get("ref") if isinstance(options.get("ref"), str) else ""
        repository = options.get("repository") if isinstance(options.get("repository"), str) else ""
        ref_taint, repository_taint = taint_of(ref, ctx), taint_of(repository, ctx)
        if not ref_taint and not repository_taint:
            # allow-unsafe-pr-checkout only matters for a fork's pull request: with a ref this
            # analysis can't read (a job or step output, an input), the step says it checks one out.
            if unsafe_checkout(step) and _opaque_ref(ref, ctx):
                return "checkout", " ".join(ref.split()), False
            if ctx.listed and (_opaque_ref(ref, ctx) or _opaque_ref(repository, ctx)):
                return _untraced(ctx.listed, ref if _opaque_ref(ref, ctx) else repository)
            return None
        if ref_taint:
            if ref_taint.whole:
                return _unknown_field(ref, ref_taint)
            return "checkout", _shown(ref, ref_taint), ref_taint.mutable, _from_list(ref_taint)
        if repository_taint.whole:
            return _unknown_field(repository, repository_taint)
        # The head repository at its default branch, or at a branch name: both can move.
        return "checkout", _shown(ref or repository, repository_taint), True, _from_list(repository_taint)
    if uses.startswith("dawidd6/action-download-artifact@"):
        # Compare by action, not version: a ref bump is not a new download.
        return "artifact", step["uses"].split("@", 1)[0], False
    if uses.startswith("actions/download-artifact@"):
        if any("workflow_run" in text for text in _strings(options)):
            return "artifact", step["uses"].split("@", 1)[0], False
        if _other_run(options, ctx):
            return "artifact", step["uses"].split("@", 1)[0], False, True
    if uses.startswith("actions/github-script@") and isinstance(options.get("script"), str):
        script = options["script"]
        if JS_ARTIFACT_DOWNLOAD.search(script):
            if "workflow_run" in script:
                return "artifact", "github.rest.actions.downloadArtifact", False
            if _js_run(script, ctx):
                return "artifact", "github.rest.actions.downloadArtifact", False, True
        taint = _js_taint(script, ctx)
        # The list read whole says nothing by itself: what the script's text names decides, and
        # when that is nothing, whatever the script fetches is selected by an unknown field. The
        # list written into the script as an expression is not the script naming a pull request.
        listed, taint = (taint, None) if taint is not None and taint.whole else (None, taint)
        named = _without_list(script)
        archive = JS_ARCHIVE_DOWNLOAD.search(script)
        if archive and (taint or JS_PULL_REQUEST.search(named)):
            return ("script", "github.rest.repos." + archive.group(0).rstrip("( "), _js_mutable(script, taint),
                    bool(taint) and _from_list(taint))
        url = JS_ARCHIVE_URL.search(script)
        if url and (taint or JS_HEAD.search(named)):
            line = script[script.rfind("\n", 0, url.start()) + 1:].split("\n", 1)[0]
            return "script", " ".join(line.split())[:200], _js_mutable(script, taint), bool(taint) and _from_list(taint)
        git = _js_git_fetch(script, ctx)
        if git:
            return _unknown_field(git[0], listed) if git[2] else ("script", git[0], git[1], git[3])
        if listed and (archive or url):
            return _unknown_field(archive.group(0).rstrip("( ") if archive else url.group(0), listed)
    run = step.get("run")
    if isinstance(run, str):
        lines = logical_lines(without_comments(without_data_heredocs(run)))
        subcommands = [git_subcommands(line) for line in lines]  # read once, used by both checks
        fetching = next((line for line, found in zip(lines, subcommands) if script_fetch(line, found)), None)
        if fetching is not None:
            return "script", " ".join(fetching.split()), True
        step_env = " ".join(_strings(step.get("env")))
        return _script_fetch(lines, subcommands, ctx, step_env)
    return None


def _js_call(script: str, start: int, end: int) -> str:
    """The call starting at start, up to the parenthesis that closes its argument list (opened
    at end - 1), at most MAX_JS_CALL characters."""
    depth, quote = 1, None
    for index in range(end, min(len(script), end + MAX_JS_CALL)):
        char = script[index]
        if quote:
            if char == quote and script[index - 1] != "\\":
                quote = None
        elif char in "'\"`":
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if not depth:
                return script[start:index + 1]
    return script[start:end + MAX_JS_CALL]


def _js_taint(text: str, ctx: Context) -> Taint | None:
    """taint_of for script text, also following process.env.NAME to the step's environment."""
    return _narrowed(_combine([taint_of(text, ctx)] + [ctx.env.get(m.group(1)) for m in JS_ENV.finditer(text)]),
                     text)


def _js_mutable(script: str, taint: Taint | None) -> bool:
    """Whether the pull request content a script reads can move: anything but its commit SHA."""
    return bool(PULL_REF.search(script) or JS_MUTABLE.search(script) or (taint and taint.mutable)) \
        or not (JS_IMMUTABLE.search(script) or (taint and not taint.mutable))


def _js_git_fetch(script: str, ctx: Context) -> tuple[str, bool, bool, bool] | None:
    """(the call, mutable, listed, from the list) when a github-script script runs git, directly
    or through a shell, to fetch or check out pull request content: a pull/ ref or the pull
    request's commit or branch in the call, or read elsewhere in the same script (a variable
    this does not follow counts as pull request content). gh pr checkout always does. listed is
    True when all that ties the call to the pull request is the pull request list read whole,
    with no head named: what is fetched may then be the base. from the list: what ties it is a
    value read from the list's head (see _from_list)."""
    for count, match in enumerate(JS_EXEC_CALL.finditer(script)):
        if count == MAX_JS_CALLS:
            break
        call = _js_call(script, match.start(), match.end())
        shown = " ".join(call.split())
        if JS_GH_CHECKOUT.search(call):
            return shown, True, False, False
        git = JS_GIT.search(call, match.end() - match.start())
        if not git or not JS_GIT_FETCH.search(call, git.end()):
            continue
        taint = _js_taint(call, ctx)
        if taint and not taint.whole:
            return _shown(shown, taint), taint.mutable, False, _from_list(taint)
        if PULL_REF.search(call) or JS_MUTABLE.search(call):
            return shown, True, False, False
        if JS_IMMUTABLE.search(call):
            return shown, False, False, False
        taint = _js_taint(script, ctx)
        named = taint is not None and not taint.whole
        if named or JS_HEAD.search(_without_list(script)):
            return shown, _js_mutable(script, taint if named else None), False, named and _from_list(taint)
        if taint:
            return shown, True, True, False
    return None


def _without_list(text: str) -> str:
    """text without the expressions in it that use the pull request list whole."""
    spans = [(start, end) for start, end in expression_spans(text) if analyze(text[start + 3:end - 2]).whole]
    for start, end in reversed(spans):
        text = text[:start] + text[end:]
    return text


def unseen_fetch(step: dict, ctx: Context) -> tuple[str, str] | None:
    """(why, the download line) when a step that brings no pull request content in by what this
    analysis can see still fetches code by a repository or ref it can't see: a GitHub source
    archive downloaded by a script, or git or an archive request run from a github-script script,
    built from a variable, a command's output or an expression that isn't a fixed value. In a
    privileged job that makes the analysis incomplete; it is never a finding."""
    uses = step.get("uses").casefold() if isinstance(step.get("uses"), str) else ""
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    if uses.startswith("actions/github-script@") and isinstance(options.get("script"), str):
        found = _js_unseen(options["script"], ctx)
        return (f"A github-script script {found[0]} ({found[1]}) naming a repository or ref this analysis "
                "can't see, so whether it brings in pull request content can't be told.", "") if found else None
    run = step.get("run")
    if not isinstance(run, str):
        return None
    local = ctx.copy()
    for line in logical_lines(without_comments(without_data_heredocs(run))):
        for name, value in shell_assignments(line):
            effect = (taint_of(line, local, shell=True) or UNRESOLVED) if value is None \
                else _effect(value, local, shell=True)
            local.set_variable(name, effect)
        if not (DOWNLOAD.search(line) or GH_API.search(line)) or not GITHUB_ARCHIVE.search(line):
            continue
        for word in _words(line):
            if GITHUB_ARCHIVE.search(word) and not _fixed(word, local.known):
                shown = " ".join(line.split())
                return (f"A script downloads a source archive ({shown[:200]}) naming a repository or ref this "
                        "analysis can't see, so whether it brings in pull request content can't be told.", shown)
    return None


def _words(line: str) -> list[str]:
    """The line split at spaces, quotes and shell operators, each ${{ }} expression kept whole."""
    expressions, parts, position = [], [], 0
    for start, end in expression_spans(line):
        parts.append(line[position:start] + f"__remit_expression_{len(expressions)}__")
        expressions.append(line[start:end])
        position = end
    parts.append(line[position:])
    return [re.sub(r"__remit_expression_(\d+)__", lambda m: expressions[int(m.group(1))], word)
            for word in re.split(r"[\s'\"<>|;&()]+", "".join(parts)) if word]


def _fixed(text: str, known) -> bool:
    """True when a shell word is a literal or built only from fixed expressions and variables
    that hold a known value."""
    parts, position = [], 0
    for start, end in expression_spans(text):
        if " ".join(text[start + 3:end - 2].split()).casefold() not in FIXED_EXPRESSIONS:
            return False
        parts.append(text[position:start])
        position = end
    parts.append(text[position:])
    rest = "x".join(parts)
    return "${{" not in rest and known_value(rest, shell=True, known=set(known) | FIXED_VARIABLES)


def _js_unseen(script: str, ctx: Context) -> tuple[str, str] | None:
    """(what it does, the call) for git that fetches or checks out, an archive download or an
    archive URL in a github-script script whose repository or ref isn't a fixed value."""
    for count, match in enumerate(JS_EXEC_CALL.finditer(script)):
        if count == MAX_JS_CALLS:
            break
        call = _js_call(script, match.start(), match.end())
        git = JS_GIT.search(call, match.end() - match.start())
        if not git or not JS_GIT_FETCH.search(call, git.end()):
            continue
        command = ", ".join(arg for arg in _js_args(call)[:2] if not arg.startswith("{"))
        if not _js_fixed(JS_NEW_BRANCH.sub("", command), ctx):
            return "runs git", " ".join(call.split())[:200]
    for count, match in enumerate(JS_ARCHIVE_DOWNLOAD.finditer(script)):
        if count == MAX_JS_CALLS:
            break
        call = _js_call(script, match.start(), match.end())
        if not _js_fixed(", ".join(_js_args(call)), ctx):
            return "downloads a source archive", " ".join(call.split())[:200]
    for count, (start, end, _) in enumerate(literal for literal in _js_literals(script)
                                            if JS_ARCHIVE_URL.search(script, literal[0], literal[1])):
        if count == MAX_JS_CALLS:
            break
        # The URL, what is joined to it with +, and the parameters of a route such as
        # github.request('GET /repos/{owner}/{repo}/zipball/{ref}', {...}).
        url, position, limit = [script[start:end]], end, min(len(script), end + MAX_JS_CALL)
        while (joined := JS_JOINED.match(script, position, limit)) and joined.end() > position:
            url.append(joined.group(0))
            position = joined.end()
        paren = start - 1
        while paren >= 0 and script[paren].isspace():
            paren -= 1
        if paren >= 0 and script[paren] == "(" and re.search(r"(?<!\$)\{\w+\}", script[start:end]):
            url += _js_args(_js_call(script, paren, paren + 1))[1:]
        if not _js_fixed(", ".join(url), ctx):
            return "requests a source archive", " ".join(script[start:position].split())[:200]
    return None


def _js_literals(text: str) -> list[tuple[int, int, list[str]]]:
    """(start, end, interpolations) for each string and template literal in text, read once from
    left to right; the interpolations are the ${...} parts of a template literal."""
    found, index, size = [], 0, len(text)
    while index < size:
        char = text[index]
        if char in "'\"":
            end = index + 1
            while end < size and text[end] not in (char, "\n"):
                end += 2 if text[end] == "\\" else 1
            found.append((index, min(end + 1, size), []))
            index = end + 1
        elif char == "`":
            end, parts = index + 1, []
            while end < size and text[end] != "`":
                if text[end] == "\\":
                    end += 2
                elif text.startswith("${", end):
                    depth, inner = 1, end + 2
                    while inner < size and depth:
                        depth += {"{": 1, "}": -1}.get(text[inner], 0)
                        inner += 1
                    parts.append(text[end + 2:inner - 1])
                    end = inner
                else:
                    end += 1
            found.append((index, min(end + 1, size), parts))
            index = end + 1
        else:
            index += 1
    return found


def _js_args(call: str) -> list[str]:
    """The top-level arguments of a call's text, name(...)."""
    inner = call[call.find("(") + 1:]
    inner = inner[:-1] if inner.endswith(")") else inner
    args, depth, quote, start = [], 0, None, 0
    for index, char in enumerate(inner):
        if quote:
            if char == quote and inner[index - 1] != "\\":
                quote = None
        elif char in "'\"`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            args.append(inner[start:index].strip())
            start = index + 1
    args.append(inner[start:].strip())
    return [arg for arg in args if arg]


def _js_fixed(text: str, ctx: Context) -> bool:
    """True when script text uses only literals, fixed expressions, the fixed values JS_FIXED
    names and environment variables that hold a known value: no other name, call or ${...}."""
    parts, position = [], 0
    for start, end in expression_spans(text):
        if " ".join(text[start + 3:end - 2].split()).casefold() not in FIXED_EXPRESSIONS:
            return False
        parts.append(text[position:start] + "0")
        position = end
    parts.append(text[position:])
    text = "".join(parts)
    if "${{" in text:
        return False
    known = set(ctx.known) | FIXED_VARIABLES
    text = JS_ENV.sub(lambda m: " " if m.group(1) in known else m.group(0), text)
    code, position = [], 0
    for start, end, interpolations in _js_literals(text):
        code.append(text[position:start])
        code.extend(interpolations)
        position = end
    code.append(text[position:])
    rest = JS_CODE_LEFT.sub(" ", JS_FIXED.sub(" ", " ".join(code)))
    return not re.search(r"[A-Za-z_$]", rest)


def _reads_list(text: str, ctx: Context) -> str | None:
    """The pull request list (its source) when script text reads it whole: through a variable
    that holds it, or in an expression."""
    for match in SHELL_VAR.finditer(without_expressions(text)):
        taint = ctx.env.get(match.group(1))
        if taint is not None and taint.whole:
            return taint.source
    for expression in expressions(text):
        analysis = analyze(expression)
        if analysis.whole:
            return analysis.whole[0]
        for parts in analysis.paths:
            taint = _context_taint(parts, ctx)
            if taint is not None and taint.whole:
                return taint.source
    return None


def _script_fetch(lines, subcommands, ctx: Context, step_env: str):
    """Pull request content a script brings in, following the script's own variables, the
    remotes it adds and the files it downloads to, line by line. See fetch_of for the result."""
    local = ctx.copy()
    remotes, files = {}, {}  # remote name -> Taint; file name -> Taint
    whole = "\n".join(lines)
    # The run whose artifacts are downloaded is the triggering one when the script or the step's
    # env: names workflow_run, or when the run it asks for (gh run download <run>, or
    # /actions/runs/<run>/artifacts) is read from a variable, output or input that holds that
    # run's id: followed, below.
    named = "workflow_run" in whole or "workflow_run" in step_env
    artifact_api = bool(ARTIFACT_API.search(whole)) and named
    followed = False
    # Where the pull request list is read whole (by this script, or elsewhere in the workflow), a
    # field may be taken from it in a way that is not followed (a pipe into a loop, a file): a
    # checkout of something that is not a fixed value may be of a commit taken from the list.
    listed = _reads_list(whole, ctx) or ctx.listed
    # Why what a line brings in can't be told, for the first such line. A later line may still
    # bring in pull request content that can be: that is the answer then.
    unknown = None
    for line, found in zip(lines, subcommands):
        for name, value in shell_assignments(line):
            effect = (taint_of(line, local, shell=True) or UNRESOLVED) if value is None \
                else _effect(value, local, shell=True)
            local.set_variable(name, effect)
            if value is not None:
                _note_run(local, name, value, local, shell=True)
            elif run_of(line, local, shell=True):
                local.runs.add(("env", name))
        if RUN_DOWNLOAD.search(line):
            if "workflow_run" in line or "workflow_run" in step_env:
                return "artifact", " ".join(line.split()), False
            if any(run_of(word, local, shell=True) for word in _downloaded_runs(line)):
                return "artifact", " ".join(line.split()), False, True
        if not artifact_api and any(run_of(match.group(1), local, shell=True)
                                    for match in RUN_ARTIFACTS.finditer(line)):
            artifact_api = followed = True
        if artifact_api and _downloads(line):
            return ("artifact", " ".join(line.split()), False, True) if followed \
                else ("artifact", " ".join(line.split()), False)
        names = {name for name, _ in found}
        taint = None
        checkout = script_checkout(line, found)
        archive = bool((DOWNLOAD.search(line) or GH_API.search(line)) and ARCHIVE.search(line))
        package = bool(PACKAGE_INSTALL.search(line) and CODE_URL.search(line))
        if checkout or archive:
            taint = taint_of(without_new_branch_names(line), local, shell=True)
        if taint is None and package:
            taint = taint_of(line, local, shell=True)
        if taint is None and names & REMOTE_SUBCOMMANDS:
            words = set(re.split(r"[\s'\"]+", line))
            taint = next((t for remote, t in remotes.items()
                          if remote in words or any(w.startswith(remote + "/") for w in words)), None)
        if taint is None and APPLIES_FILE.search(line):
            words = set(re.split(r"[\s'\"<]+", line))
            taint = next((t for file, t in files.items() if file in words), None)
        if taint is not None and not taint.whole:
            return "script", _shown(line, taint), taint.mutable, _from_list(taint)
        if taint is not None:
            unknown = unknown or _unknown_field(line, taint)
        elif listed and _unseen_source(line, checkout, archive or package, local.known):
            unknown = unknown or _untraced(listed, line)
        if "remote" in names and (remote := REMOTE_URL.search(line)):
            # The URL runs to the end of the command: an expression in it may hold spaces.
            url_taint = taint_of(line[remote.start(2):], local, shell=True)
            if url_taint:
                remotes[remote.group(1)] = url_taint
        diff = GH_PR_DIFF.search(line)
        source = Taint("gh pr diff", True) if diff else (
            taint_of(line, local, shell=True) if DOWNLOAD.search(line) or GH_API.search(line) else None)
        if source is not None:
            for output in OUTPUT_FILE.finditer(line, diff.end() if diff else 0):
                files[output.group(1).strip("\"'")] = source
    return unknown


# Files that are read, not executed or used as build configuration. Not .txt: requirements.txt
# and CMakeLists.txt are build input.
DOCUMENT = re.compile(r"(?:[\w.-]+/)*(?:[\w.-]+\.(?:md|markdown|rst|adoc)"
                      r"|README|LICENSE|COPYING|NOTICE|AUTHORS|CHANGELOG)", re.IGNORECASE)


# Values a ref can be read from that this analysis does not see: outputs, inputs, variables.
OPAQUE_REF = re.compile(r"\b(needs|steps|env|inputs|vars|jobs|fromjson)\b(?:\s*\.\s*([\w-]+))?", re.IGNORECASE)


def _opaque_ref(ref: str, ctx: Context) -> bool:
    """True when an expression in ref reads a value this analysis can't follow; an env variable
    known to hold a fixed value (REF: main, or github.sha) is not one."""
    for start, end in expression_spans(ref):
        for match in OPAQUE_REF.finditer(ref[start:end]):
            if match.group(1).casefold() != "env" or match.group(2) not in ctx.known:
                return True
    return False


def unsafe_checkout(step: dict) -> str | None:
    """"true" when actions/checkout sets allow-unsafe-pr-checkout, "expression" when an expression
    may set it, else None. Without it, current actions/checkout releases refuse to check out a
    fork's pull request under pull_request_target and workflow_run."""
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    value = options.get("allow-unsafe-pr-checkout")
    if _on(value):
        return "true"
    if isinstance(value, str) and "${{" in value:
        return "expression"
    return None


def documents_only(step: dict) -> bool:
    """True when a checkout puts only documentation files in the workspace.

    That needs a sparse checkout in non-cone mode listing plain file paths: in cone mode,
    Git always includes every file at the repository root (package.json, Makefile, ...).
    """
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    patterns = options.get("sparse-checkout")
    cone = options.get("sparse-checkout-cone-mode")
    if not isinstance(patterns, str) or not (cone is False or str(cone).strip().lower() == "false"):
        return False
    lines = [line.strip().lstrip("/") for line in patterns.splitlines() if line.strip()]
    return bool(lines) and all(DOCUMENT.fullmatch(line) for line in lines)


# Actions known to read workspace files without executing them. Any other action may
# run what is in the workspace (a README can be a script's input, a config file or a
# template), so its behaviour is treated as unknown.
INERT_ACTIONS = frozenset({"actions/checkout", "actions/upload-artifact"})


def inert(step) -> bool:
    """A later step that cannot execute or interpret what is in the workspace."""
    if not isinstance(step, dict) or "run" in step:
        return False
    uses = step.get("uses")
    if not isinstance(uses, str) or uses.startswith(LOCAL_PREFIXES) or "@" not in uses:
        return False
    return uses.split("@", 1)[0].strip().lower() in INERT_ACTIONS


def _with_defaults(inputs: dict, options: dict, declared, ctx: Context) -> dict:
    """inputs plus the declared defaults of inputs the caller did not pass."""
    if not isinstance(declared, dict):
        return inputs
    passed = {name.casefold() for name in options if isinstance(name, str)}
    result = dict(inputs)
    for name, spec in declared.items():
        if isinstance(name, str) and name.casefold() not in passed and isinstance(spec, dict):
            taint = taint_of(spec.get("default"), ctx)
            if taint is not None:
                result[name.casefold()] = taint
    return result


def _runner(steps, nodes) -> str | None:
    """The first step that can execute workspace files: a script or a local action."""
    runners = _runners(steps, nodes)
    return runners[0][0] if runners else None


def _runners(steps, nodes) -> tuple:
    """Every step that can execute workspace files, in order, as (description, if: condition)."""
    found = []
    for step, node in zip(steps, nodes):
        if not isinstance(step, dict):
            continue
        uses = step.get("uses") if isinstance(step.get("uses"), str) else ""
        condition = step.get("if") if isinstance(step.get("if"), (str, bool)) else None
        if "run" in step:
            line = _key(node, "run")[0]
            found.append(("a script" + (f" (line {line})" if line else ""), condition))
        elif uses.startswith(LOCAL_PREFIXES):
            line = _key(node, "uses")[0]
            found.append((f"local action {uses}" + (f" (line {line})" if line else ""), condition))
    return tuple(found)


def _major(uses: str) -> int | None:
    """The major version in an action reference such as owner/name@v5.1.0, or None (SHA, branch)."""
    ref = uses.split("@", 1)[1] if "@" in uses else ""
    match = re.fullmatch(r"v?(\d+)(?:\.\d+){0,2}", ref.strip())
    return int(match.group(1)) if match else None


def _off(value) -> bool:
    return value is False or (isinstance(value, str) and value.strip().lower() == "false")


def _on(value) -> bool:
    return value is True or (isinstance(value, str) and value.strip().lower() == "true")


def cache_use(step: dict) -> str | None:
    """How a step restores files from the Actions cache, if it does.

    Defaults that depend on the action's version are applied: setup-go caches unless told not
    to from v4, setup-node caches npm from v5 (when package.json names npm as its
    packageManager). A version that can't be read from the reference is not assumed to cache.
    """
    uses = step.get("uses") if isinstance(step.get("uses"), str) else ""
    name = uses.split("@", 1)[0].strip().lower()
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    major = _major(uses)
    if name in ("actions/cache", "actions/cache/restore"):
        return name
    if name in ("actions/setup-node", "actions/setup-python", "actions/setup-java"):
        cache = options.get("cache")
        if isinstance(cache, str) and cache.strip():
            return f"{name} cache: {cache.strip()}"
        if name == "actions/setup-node" and major is not None and major >= 5 \
                and not _off(options.get("package-manager-cache")):
            return f"{name} v{major} automatic npm cache, used when package.json names npm as its packageManager"
        return None
    if name == "actions/setup-go":
        cache = options.get("cache")
        if _on(cache) or (cache is None and major is not None and major >= 4):
            return f"{name} cache" + ("" if cache is not None else f" (on by default in v{major})")
        return None
    if name == "actions/setup-dotnet" and _on(options.get("cache")):
        return f"{name} cache"
    if name == "ruby/setup-ruby" and _on(options.get("bundler-cache")):
        return f"{name} bundler-cache"
    if name == "astral-sh/setup-uv" and _on(options.get("enable-cache")):
        return f"{name} enable-cache"
    if name == "swatinem/rust-cache":
        return name
    if name == "gradle/actions/setup-gradle" and not _on(options.get("cache-disabled")):
        return f"{name} cache"
    return None


def credential_checkout(step: dict) -> tuple[str, bool, int | None] | None:
    """(checkout key, persists credentials, major version) for an actions/checkout step.

    From v2 the token is kept for later Git commands unless persist-credentials is false; a
    value that is an expression may be true.
    """
    uses = step.get("uses") if isinstance(step.get("uses"), str) else ""
    if uses.split("@", 1)[0].strip().lower() != "actions/checkout":
        return None
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    major = _major(uses)
    key = " ".join(" ".join(str(options.get(name) or "").split()) for name in ("repository", "path"))
    persists = not _off(options.get("persist-credentials")) and (major is None or major >= 2)
    return key, persists, major


def step_signatures(steps: list) -> tuple:
    """One short signature per step, equal for the same step on both sides of a change.

    A step with an id is that id. A checkout is its repository and path, so that a change to
    its other inputs, persist-credentials included, leaves it the same step. Any other step is
    a digest of its content.
    """
    found = []
    for step in steps:
        if not isinstance(step, dict):
            found.append("?")
            continue
        step_id = step.get("id")
        checkout = credential_checkout(step)
        if isinstance(step_id, str) and step_id.strip():
            found.append("id:" + step_id.strip())
        elif checkout:
            found.append("checkout:" + checkout[0])
        else:
            try:
                text = json.dumps(step, sort_keys=True, default=str)
            except (TypeError, ValueError, RecursionError):
                text = "?"
            found.append(hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()[:16])
    return tuple(found)



# Commands that move or show Git data without executing files from the working tree.
_INERT_COMMANDS = {"git", "gh", "cd", "echo", "printf", "set", "export", "true", "pwd", "ls", "cat"}


def _runs_more(run) -> bool:
    """True when a script that fetches pull request content also runs another kind of command."""
    if not isinstance(run, str):
        return False
    for command in re.split(r"\n|&&|\|\||;", run):
        words = command.strip().split()
        if words and not words[0].startswith("#") and words[0] not in _INERT_COMMANDS:
            return True
    return False


def _record_writes(step: dict, ctx: Context, later: Context):
    """Outputs a step sets (into ctx) and its $GITHUB_ENV writes (into later, the context the
    following steps see, and into later's record of exports)."""
    step_id = step.get("id") if isinstance(step.get("id"), str) else None
    run = step.get("run")
    if isinstance(run, str):
        read = 0
        for line in run.splitlines():
            for name, value, target in file_writes(line):
                read += target == "GITHUB_ENV"
                if target == "GITHUB_ENV":
                    effect = _effect(value, ctx, shell=True)
                    later.set_variable(name, effect)
                    later.exports.pop(name, None)  # the last write to a name is the one that counts
                    later.exports[name] = effect
                    later.run_exports[name] = _note_run(later, name, value, ctx, shell=True)
                    continue
                taint = taint_of(value, ctx, shell=True)
                if taint is not None and step_id:
                    ctx.outputs[(step_id.casefold(), name.casefold())] = taint
                if step_id and run_of(value, ctx, shell=True):
                    ctx.runs.add(("steps", step_id.casefold(), name.casefold()))
        if run.count("GITHUB_ENV") > read or _runs_more(run):
            # A write in a form that isn't read (tee, a heredoc, a loop), or a program that
            # can write the file itself.
            later.forget_known()
    uses = step.get("uses") if isinstance(step.get("uses"), str) else ""
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    if step_id and uses.casefold().startswith("actions/github-script@") and isinstance(options.get("script"), str):
        for name, value in SET_OUTPUT.findall(options["script"]):
            taint = taint_of(value, ctx)
            if taint is None and (JS_IMMUTABLE.search(value) or JS_MUTABLE.search(value)):
                taint = Taint(value.strip(), bool(JS_MUTABLE.search(value)))
            if taint is not None:
                ctx.outputs[(step_id.casefold(), name.casefold())] = taint
            if run_of(value, ctx) or JS_RUN_ID.search(value):
                ctx.runs.add(("steps", step_id.casefold(), name.casefold()))


def _text_env(env) -> dict:
    """An env: mapping's literal values, by name."""
    return {name: value for name, value in env.items() if isinstance(name, str) and isinstance(value, str)} \
        if isinstance(env, dict) else {}


def _ordered_jobs(jobs: dict) -> list:
    """Job names with each job after the jobs it needs (cycles and unknowns at the end)."""
    def needs(job):
        value = job.get("needs") if isinstance(job, dict) else None
        value = [value] if isinstance(value, str) else value if isinstance(value, list) else []
        return [n for n in value if isinstance(n, str) and n in jobs]
    order, done = [], set()
    pending = sorted(jobs)
    while pending:
        ready = [name for name in pending if all(n in done for n in needs(jobs[name]))]
        if not ready:
            ready = pending[:1]
        for name in ready:
            order.append(name)
            done.add(name)
        pending = [name for name in pending if name not in done]
    return order


class LocalCode:
    """Follows local actions and reusable workflows within one snapshot."""

    def __init__(self, snapshot: Snapshot, load_yaml, repository: str | None = None):
        self.snapshot = snapshot
        self.load_yaml = load_yaml
        self.repository = repository
        self.cache = {}
        self.texts = {}
        self.issues = []    # reasons a local reference could not be followed
        self.touched = set()
        self._env = {}      # the literal env: values the job being walked sees
        self._listed = None  # the pull request list's source, once a file being walked reads it whole

    def text(self, path: str) -> str | None:
        if path in self.snapshot.files:
            return self.snapshot.files[path]
        if path not in self.texts:
            self.texts[path] = self.snapshot.read(path) if self.snapshot.read else None
        return self.texts[path]

    def _load(self, path: str, kind: str):
        if path not in self.cache:
            text = self.text(path)
            loaded, issue = None, None
            if text is None:
                # Without a reader (for example the historical replay) local code is not followed.
                if self.snapshot.read is not None or path.startswith(".github/workflows/"):
                    issue = f"Local {kind} {path} could not be read."
            else:
                try:
                    document, node = self.load_yaml(text)
                    if isinstance(document, dict):
                        loaded = document, node
                    else:
                        issue = f"Local {kind} {path} is not a mapping."
                except (ValueError, yaml.YAMLError, RecursionError):
                    issue = f"Local {kind} {path} is invalid or exceeds analysis limits."
            self.cache[path] = loaded, issue
        loaded, issue = self.cache[path]
        # Report a failure on every lookup, not only the first. The first lookup often comes from
        # dependencies(), whose issues are discarded, and every job that reaches the file is affected.
        if issue is not None:
            self.issues.append(issue)
        # Unreadable files are dependencies too, so a change to one is still noticed.
        self.touched.add(path)
        return loaded

    def workflow(self, file: str, document: dict, root=None, inputs=None, depth: int = 0,
                 seen: frozenset = frozenset(), runs=None, listed: str | None = None) -> dict:
        """{job name: (codes, fetches, issues)}, following env, step outputs and job outputs.

        runs: the ("inputs", name) keys of a reusable workflow's inputs that its caller gave the
        triggering run's id. listed: see Context.listed; found here for the workflow walked
        first, and handed on to the local code it calls."""
        if depth or listed:
            return self._jobs(file, document, root, inputs, depth, seen, runs, listed)
        own = self._listed = list_read(document)
        known = len(self.issues)
        results = self._jobs(file, document, root, inputs, depth, seen, runs, own)
        if own is None and self._listed is not None:
            # Local code the workflow calls reads the list: that changes what an untraced
            # checkout means in every job, also in those walked before it was known.
            del self.issues[known:]
            results = self._jobs(file, document, root, inputs, depth, seen, runs, self._listed)
        return results

    def _jobs(self, file, document, root, inputs, depth, seen, runs, listed) -> dict:
        jobs = document.get("jobs") if isinstance(document.get("jobs"), dict) else {}
        jobs_node = _key(root, "jobs")[1]
        base = Context(inputs=dict(inputs or {}), runs=set(runs or ()), listed=listed)
        _apply_env(base, document.get("env"), base.copy())
        job_outputs, job_runs, results = {}, {}, {}
        outer_env = self._env  # a reusable workflow is walked inside its caller's job
        for name in _ordered_jobs(jobs):
            job = jobs[name]
            if not isinstance(job, dict):
                continue
            ctx = base.copy()
            needs = job.get("needs")
            for needed in [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []:
                if isinstance(needed, str):
                    for output, taint in job_outputs.get(needed.casefold(), {}).items():
                        ctx.needs[(needed.casefold(), output)] = taint
                    for output in job_runs.get(needed.casefold(), ()):
                        ctx.runs.add(("needs", needed.casefold(), output))
            _apply_env(ctx, job.get("env"), ctx.copy())
            self._env = {**_text_env(document.get("env")), **_text_env(job.get("env"))}
            known = len(self.issues)
            codes, fetches = self.job(file, job, _key(jobs_node, name)[1], depth, seen, ctx, name=name)
            outputs = job.get("outputs") if isinstance(job.get("outputs"), dict) else {}
            job_outputs[name.casefold()] = {output.casefold(): taint for output, value in outputs.items()
                                            if isinstance(output, str) and (taint := taint_of(value, ctx))}
            job_runs[name.casefold()] = {output.casefold() for output, value in outputs.items()
                                         if isinstance(output, str) and run_of(value, ctx)}
            results[name] = (codes, fetches, self.issues[known:])
        self._env = outer_env
        return results

    def job(self, file: str, job: dict, node=None, depth: int = 0, seen: frozenset = frozenset(),
            ctx: Context | None = None, name: str = ""):
        """(codes, fetches) for one job, including code reached through local references.

        ctx is updated with the outputs and environment the job's steps set. name tells this
        job's steps list from the other jobs' in the same file.
        """
        ctx = ctx if ctx is not None else Context()
        codes, fetches = [], []
        container_line, container_node = _key(node, "container")
        container = job.get("container")
        image = (container if isinstance(container, str)
                 else container.get("image") if isinstance(container, dict) else None)
        image_line = container_line if isinstance(container, str) else _key(container_node, "image")[0]
        target = container_target(image)
        if target:
            codes.append(Code(target, image, file, image_line))
        elif isinstance(image, str) and "${{" in image:
            codes.append(Unresolved("The job's container image is chosen by an expression.",
                                    f"{file}|container|{image.strip()}", file, image_line))
        job_env = unresolved_event_data(list(_strings(job.get("env"))))
        if job_env:
            codes.append(Unresolved(f"Event data reaches the job's environment, but {job_env}, so whether "
                                    "it is pull request content can't be told.",
                                    f"{file}|env|{_digest(job.get('env'))}", file, _key(node, "env")[0]))
        services = job.get("services")
        services_node = _key(node, "services")[1]
        if isinstance(services, dict):
            for service_name, service in services.items():
                if not isinstance(service, dict):
                    continue
                service_node = _key(services_node, service_name)[1]
                service_image = service.get("image")
                target = container_target(service_image)
                if target:
                    codes.append(Code(target, service_image, file, _key(service_node, "image")[0]))
                elif isinstance(service_image, str) and "${{" in service_image:
                    codes.append(Unresolved(f"Service {service_name}'s image is chosen by an expression.",
                                            f"{file}|service|{service_name}|{service_image.strip()}", file,
                                            _key(service_node, "image")[0]))
        if isinstance(job.get("uses"), str):
            self._uses(job, job["uses"], file, _key(node, "uses")[0], codes, fetches, depth, seen, True, ctx)
        self._steps(file, job.get("steps"), _key(node, "steps")[1], codes, fetches, depth, seen, ctx,
                    job_steps=True, sequence=f"{file}|{name}")
        return codes, fetches

    def composite_action(self, path: str) -> dict | None:
        """A local action's parsed action.yml, for following data into it. Unlike _load, a file
        that cannot be read is not an issue here: the caller then stays conservative."""
        base = f"{path}/" if path and path != "." else ""
        for candidate in (base + "action.yml", base + "action.yaml"):
            text = self.text(candidate)
            if text is None:
                continue
            try:
                document, _ = self.load_yaml(text)
            except (ValueError, yaml.YAMLError, RecursionError):
                return None
            return document if isinstance(document, dict) else None
        return None

    def present(self, path: str) -> bool | None:
        return self.snapshot.present(path) if self.snapshot.present is not None else None

    def _steps(self, file, steps, steps_node, codes, fetches, depth, seen, ctx, job_steps=False, sequence=None,
               frame=None):
        """frame: for the steps of a composite action that a job's step calls, (the job's steps,
        that step's index, that step, the action's document), so a download inside the action is
        judged with the job's other steps around it."""
        if not isinstance(steps, list):
            return

        def judged(test, index, kind, selector):
            """test (stays_data or lands_apart) for the download made by steps[index], read with
            the job's other steps around it; None when those can't be seen."""
            if job_steps:
                return test(steps, index, kind, selector, self._env, self)
            if frame is not None:
                caller_steps, at, owner, document = frame
                inner = inline(owner, document)
                if inner is not None and len(inner) == len(steps):
                    return test(caller_steps[:at] + inner + caller_steps[at + 1:], at + index, kind, selector,
                                self._env, self)
            return None

        def stays(index, kind, selector):
            return bool(judged(stays_data, index, kind, selector))
        sequence = f"{file}|" if sequence is None else sequence
        signatures = None  # computed when the list turns out to hold a checkout
        nodes = steps_node.value if isinstance(steps_node, yaml.nodes.SequenceNode) else []
        nodes = nodes if len(nodes) == len(steps) else [None] * len(steps)
        for index, (step, node) in enumerate(zip(steps, nodes)):
            if not isinstance(step, dict):
                continue
            step_ctx = ctx.copy()
            _apply_env(step_ctx, step.get("env"), ctx)
            found = fetch_of(step, step_ctx)
            unknown = None
            if found and found[0] == "unresolved":
                unknown, found = found[1], None
            reason = step_unresolved(step) or unknown or (None if found else step_unresolved_in(step, step_ctx))
            if not reason and not found and (unseen := unseen_fetch(step, step_ctx)):
                # As for a pull request download: one saved apart and never opened is data.
                if not stays(index, "script", unseen[1]):
                    reason = unseen[0]
            if reason:
                line = _key(node, "uses")[0] or _key(node, "run")[0]
                codes.append(Unresolved(reason, f"{file}|{_digest(step)}", file, line))
            # Only a job's own steps are all visible: inside a composite action, the calling
            # job's later steps could still run what was checked out.
            if found and job_steps and found[0] == "checkout" and documents_only(step) \
                    and all(inert(later) for later in steps[index + 1:]):
                found = None
            # An artifact saved apart from the job's code and only read as data.
            if found and found[0] in ("artifact", "script") and stays(index, found[0], found[1]):
                found = None
            if found:
                line = _key(node, "uses")[0] or _key(node, "run")[0]
                runners = _runners(steps[index + 1:], nodes[index + 1:])
                if found[0] == "script" and _runs_more(step.get("run")):
                    runners = (("the same script" + (f" (line {line})" if line else ""), None),)
                fetches.append(Fetch(found[0], found[1], found[2], file, line, runners[0][0] if runners else None,
                                     runners, unsafe_checkout(step) if found[0] == "checkout" else None,
                                     judged(lands_apart, index, *found[:2]) if found[0] == "artifact" else None,
                                     found[0] == "artifact" and default_destination(step),
                                     len(found) > 3 and bool(found[3]), condition_text(step.get("if"))))
            if isinstance(step.get("uses"), str):
                uses_line = _key(node, "uses")[0]
                cache = cache_use(step)
                if cache:
                    codes.append(Control("cache", cache.split()[0].casefold(), cache, file, uses_line))
                checkout = credential_checkout(step)
                if checkout:
                    key, persists, major = checkout
                    token = (step.get("with") or {}).get("token") if isinstance(step.get("with"), dict) else None
                    shown = f"{step['uses'].strip()}" + (" with a custom token" if isinstance(token, str) else "")
                    step_id = step.get("id") if isinstance(step.get("id"), str) and step["id"].strip() else None
                    signatures = step_signatures(steps) if signatures is None else signatures
                    codes.append(Checkout(sequence, index, key, step_id and step_id.strip(), persists, shown,
                                          file, uses_line, signatures))
                followed = self._uses(step, step["uses"], file, uses_line, codes, fetches, depth, seen, False,
                                      step_ctx, later=ctx, frame=(steps, index) if job_steps else None)
                if not followed:
                    ctx.forget_known()
            mount = checkout_mount(step, self.repository)
            if mount:
                ctx.mounts[mount[0]] = mount[1]
            # Outputs and $GITHUB_ENV writes are visible to later steps.
            # A step's own env: applies to that step only; its $GITHUB_ENV writes reach later steps.
            _record_writes(step, step_ctx, ctx)
            ctx.outputs.update(step_ctx.outputs)
            ctx.runs.update(key for key in step_ctx.runs if key[0] == "steps")

    def _uses(self, owner, value, file, line, codes, fetches, depth, seen, job_level, ctx, later=None, frame=None):
        """later: the context the caller's following steps see, for a composite's $GITHUB_ENV writes.
        frame: (the job's steps, this step's index) when a job's own step calls the action."""
        if not value.startswith(LOCAL_PREFIXES):
            target = third_party_target(value, self.repository)
            if target:
                codes.append(Code(target, value, file, line))
            return
        if value.startswith("./") and not job_level:
            # ./ is the workspace: an earlier checkout may have put another repository,
            # or this one in a subdirectory, where the action is read from.
            # A local path takes no @ref: GitHub reads all of it, so an @ is part of the path.
            path = value[2:].strip().strip("/")
            mounted = sorted((p for p in ctx.mounts if not p or path == p or path.startswith(p + "/")),
                             key=len, reverse=True)
            if mounted:
                where, mount = mounted[0], ctx.mounts[mounted[0]]
                rest = path[len(where):].strip("/")
                if mount.repository:
                    target = f"{mount.repository}/{rest}".rstrip("/")
                    shown = f"{target}@{mount.ref}" if mount.ref else f"{target} (default branch)"
                    codes.append(Code(target, shown, file, line))
                    return
                value = "./" + rest
        if depth >= MAX_DEPTH:
            self.issues.append(f"Local references nest deeper than {MAX_DEPTH} levels at {file}.")
            return
        path = value[2:].strip()
        relative = safe_relative(path) if path else ""
        if relative is None:
            self.issues.append(f"Local reference {value} in {file} is outside the repository.")
            return
        options = owner.get("with") if isinstance(owner.get("with"), dict) else {}
        inputs = {name.casefold(): taint for name, value_ in options.items()
                  if isinstance(name, str) and (taint := taint_of(value_, ctx))}
        if job_level:
            if not LOCAL_WORKFLOW.fullmatch(relative) or relative in seen:
                return
            loaded = self._load(relative, "workflow")
            if loaded is None:
                return
            document, node = loaded
            self._listed = self._listed or list_read(document)
            on = document.get("on") if isinstance(document.get("on"), dict) else {}
            call = on.get("workflow_call") if isinstance(on.get("workflow_call"), dict) else {}
            inputs = _with_defaults(inputs, options, call.get("inputs"), ctx)
            run_inputs = _run_inputs(options, call.get("inputs"), ctx)
            for called_codes, called_fetches, _ in self.workflow(
                    relative, document, node, inputs, depth + 1, seen | {relative}, run_inputs,
                    ctx.listed).values():
                codes.extend(called_codes)
                fetches.extend(called_fetches)
            return
        base = f"{relative}/" if relative else ""
        for candidate in (base + "action.yml", base + "action.yaml"):
            if candidate in seen:
                return
            text = self.text(candidate)
            if text is None:
                continue
            loaded = self._load(candidate, "action")
            if loaded is None:
                return
            document, node = loaded
            self._listed = self._listed or list_read(document)
            runs = document.get("runs")
            if isinstance(runs, dict) and str(runs.get("using", "")).casefold() == "composite":
                inputs = _with_defaults(inputs, options, document.get("inputs"), ctx)
                # The action sees the caller's environment, and the inputs it was given.
                inner = Context(env=dict(ctx.env), inputs=inputs, known=set(ctx.known),
                                runs={key for key in ctx.runs if key[0] == "env"}
                                | _run_inputs(options, document.get("inputs"), ctx), listed=ctx.listed)
                runs_node = _key(node, "runs")[1]
                self._steps(candidate, runs.get("steps"), _key(runs_node, "steps")[1],
                            codes, fetches, depth + 1, seen | {candidate}, inner,
                            frame=(*frame, owner, document) if frame is not None else None)
                # $GITHUB_ENV writes inside the action reach the caller's later steps, and count
                # as the caller's own exports when the caller is itself a composite action. A
                # step's own env: inside the action is never an export.
                if later is not None:
                    for name, effect in inner.exports.items():
                        later.set_variable(name, effect)
                        later.exports.pop(name, None)
                        later.exports[name] = effect
                        # What the write said about the run id, not what inner holds: the calling
                        # step's own env: is in inner, and ends with the step.
                        state = inner.run_exports.get(name)
                        later.run_exports[name] = state
                        if state:
                            later.runs.add(("env", name))
                        elif state is False:
                            later.runs.discard(("env", name))
                    if inner.forgot:
                        later.forget_known()
                # The action's declared outputs become the calling step's outputs.
                step_id = owner.get("id") if isinstance(owner.get("id"), str) else None
                declared = document.get("outputs") if isinstance(document.get("outputs"), dict) else {}
                for name, spec in declared.items():
                    value = spec.get("value") if isinstance(spec, dict) else None
                    taint = taint_of(value, inner)
                    if step_id and isinstance(name, str) and taint:
                        ctx.outputs[(step_id.casefold(), name.casefold())] = taint
                    if step_id and isinstance(name, str) and run_of(value, inner):
                        ctx.runs.add(("steps", step_id.casefold(), name.casefold()))
                return True  # followed: its effect on the environment is in inner.exports
            return
        if self.snapshot.read is not None:
            self.issues.append(f"Local action {relative or '.'} has no readable action.yml.")

    def dependencies(self, document: dict) -> set[str]:
        """Local files reachable from a workflow's jobs."""
        self.touched = set()
        self.workflow("", document)
        return set(self.touched)


def gate(document: dict, job: dict, triggers: set[str]) -> str | None:
    """How the workflow waits for a person before running, if it does.

    Conditions are parsed, not searched for words: a label gate needs the condition to require
    a named label (github.event.label.name == 'x', or contains(...labels.*.name, 'x')) on every
    path to true, and a comment gate needs it to require an owner, member or collaborator, or a
    named user. A negated check (!=, !contains) lets everyone else through and is no gate.
    """
    on = document.get("on")
    if isinstance(on, dict) and set(triggers) == {"pull_request_target"}:
        target = on.get("pull_request_target")
        types = target.get("types") if isinstance(target, dict) else None
        types = [types] if isinstance(types, str) else types
        # Only a run started by a label waits for one: [labeled, opened] also runs on open.
        if isinstance(types, list) and types and all(t == "labeled" for t in types):
            return "a label"
    if requires_label(job.get("if"), triggers):
        return "a label"
    if job.get("environment"):
        return "environment approval"
    # Anyone who can see a public repository can comment, and a check of the comment's text
    # (contains(github.event.comment.body, '/ok-to-test')) does not limit who. A comment is a
    # gate only when the job, or a job it needs, checks who wrote it.
    if "issue_comment" in triggers and any(_checks_commenter(item) for item in [job, *_needed(document, job)]):
        return "a comment command"
    return None


# Words that name an approval, label or permission check: in a needed job's name, step ids and
# names, the reusable workflow it calls and its inputs, or the output a job waits on.
# A word must start there (pr-gate, isMaintainer), so preview and aggregate are not review and gate.
GATE_WORDS = re.compile(r"(?<![a-z])(?:approv|label|gate|gating|permission|authori[sz]|opt[-_ ]?in|maintainer"
                        r"|collaborator|association|review|ok[-_]to[-_]test|safe[-_]to[-_]test)", re.IGNORECASE)


def unverified_gate(document: dict, job: dict, triggers: set[str]) -> str | None:
    """A check the job waits for that this analysis cannot read: an output of a job it needs, which
    with some value keeps a fork's pull request out (needs.pr-gate.outputs.opted-in != 'false'), and
    which by its name, the needed job's steps or the reusable workflow it calls looks like an approval
    or label check. How the output is computed is not read, so the check is named, never trusted;
    a paths filter or build matrix output is not a gate."""
    needs = job.get("needs")
    needs = [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []
    needed = {n.casefold() for n in needs if isinstance(n, str)}
    jobs = document.get("jobs") if isinstance(document.get("jobs"), dict) else {}
    by_name = {str(key).casefold(): value for key, value in jobs.items()}
    for name, output in blocking_outputs(job.get("if"), triggers & set(FORK_TRIGGERS)):
        other = by_name.get(name)
        if name not in needed or not isinstance(other, dict):
            continue
        evidence = [name, output, other.get("uses"), *_strings(other.get("with"))]
        if isinstance(other.get("with"), dict):
            evidence.extend(str(key) for key in other["with"])
        for step in _job_steps(other):
            evidence.extend(str(step.get(key)) for key in ("id", "name", "run", "uses") if step.get(key))
            evidence.extend(_strings(step.get("with")))  # a github-script body, an action's inputs
        if any(isinstance(text, str) and GATE_WORDS.search(re.sub(r"(?<=[a-z])(?=[A-Z])", " ", text))
               for text in evidence):
            return f"job {name}'s {output} output (a check Remit can't verify)"
    return None


def _checks_permission(job: dict) -> bool:
    """A step of the job looks up the commenter's permission on the repository."""
    for step in _job_steps(job):
        options = step.get("with") if isinstance(step.get("with"), dict) else {}
        if PERMISSION_INPUTS & set(options) or any(PERMISSION_LOOKUP.search(text) for text in _strings(step)):
            return True
    return False


def _checks_commenter(job: dict) -> bool:
    return _checks_permission(job) or requires_trusted_commenter(job.get("if"))


def gate_principals(document: dict, job: dict, triggers: set[str]) -> frozenset | None:
    """Who can start a job gated by a comment command: the associations and named users its
    conditions (and those of the jobs it needs) let through, and a step's permission lookup.
    None for a job with another gate, or none."""
    if gate(document, job, triggers) != "a comment command":
        return None
    found = set()
    for item in [job, *_needed(document, job)]:
        if _checks_permission(item):
            found.add("a repository permission check")
        found |= trusted_commenters(item.get("if")) or set()
    return frozenset(found)


def _needed(document: dict, job: dict) -> list:
    jobs = document.get("jobs") if isinstance(document.get("jobs"), dict) else {}
    needs = job.get("needs")
    names = [needs] if isinstance(needs, str) else needs if isinstance(needs, list) else []
    return [jobs[name] for name in names if isinstance(name, str) and isinstance(jobs.get(name), dict)]


def _job_steps(job: dict) -> list:
    steps = job.get("steps")
    return [step for step in steps if isinstance(step, dict)] if isinstance(steps, list) else []
