"""Whether a job's if: condition rules out runs that carry untrusted pull request content.

GitHub expressions are parsed into a small tree and evaluated with three-valued logic:
anything this module cannot know (functions, other properties) is UNKNOWN, and a
condition only rules a case out when it is definitely false. Unparseable conditions
rule nothing out.
"""
import json
import re

UNKNOWN = object()
# A value that cannot be known but whose truthiness can, as when one side of && is unknown
# and the other is false. Such values are never compared.
FALSY_UNKNOWN = object()
TRUTHY_UNKNOWN = object()
_UNKNOWNS = (UNKNOWN, FALSY_UNKNOWN, TRUTHY_UNKNOWN)
# workflow_run.event values whose triggering run can carry pull request content.
PULL_REQUEST_EVENTS = ("pull_request", "pull_request_target", "pull_request_review",
                       "pull_request_review_comment", "issue_comment", "merge_group", "workflow_run")
WORKFLOW_RUN_EVENT = "github.event.workflow_run.event"


class _Repository:
    """A repository property whose value is unknown but whose identity is: the repository the
    workflow runs in, or a fork. Two such values compare equal only when both the side and the
    property (name, id, owner) match; a fork's value never equals the base's, and never null."""
    __slots__ = ("side", "part")

    def __init__(self, side, part):
        self.side, self.part = side, part


_BASE = {part: _Repository("base", part) for part in ("name", "id", "owner")}
_FORK = {part: _Repository("fork", part) for part in ("name", "id", "owner")}
# The repository a workflow runs in, wherever a condition can name it.
BASE_FACTS = {
    "github.repository": _BASE["name"], "github.event.repository.full_name": _BASE["name"],
    "github.repository_id": _BASE["id"], "github.event.repository.id": _BASE["id"],
    "github.repository_owner": _BASE["owner"], "github.event.repository.owner.login": _BASE["owner"],
    "github.event.pull_request.base.repo.full_name": _BASE["name"],
    "github.event.pull_request.base.repo.id": _BASE["id"],
    "github.event.pull_request.base.repo.owner.login": _BASE["owner"],
}


def _fork_facts(prefix: str) -> dict:
    """What a fork's head repository looks like under prefix (…head.repo or …head_repository)."""
    return {f"{prefix}.full_name": _FORK["name"], f"{prefix}.id": _FORK["id"],
            f"{prefix}.owner.login": _FORK["owner"], f"{prefix}.fork": True}


# A run that brings in untrusted content: one caused by a pull request from a fork. A branch of
# the repository itself can only be pushed by someone with write access. For workflow_run the
# triggering run's pull_requests list is empty for a fork, so any head repository read from it
# is not the base repository.
FORK_FACTS = {
    "workflow_run": {**_fork_facts("github.event.workflow_run.head_repository"),
                     **_fork_facts("github.event.workflow_run.pull_requests[0].head.repo")},
    # An unmerged pull request: a merged one was accepted by someone with write access.
    "pull_request_target": {**_fork_facts("github.event.pull_request.head.repo"),
                            "github.event.pull_request.merged": False},
}
# An index such as a['b'] is read up to 200 characters: without a bound, every unclosed "["
# would be scanned to the end of the condition.
TOKEN = re.compile(r"\s*(?:(?P<str>'(?:[^']|'')*')|(?P<num>-?\d+(?:\.\d+)?)|(?P<op>==|!=|<=|>=|&&|\|\||[!<>(),\[\]])"
                   r"|(?P<name>[A-Za-z_][A-Za-z0-9_.*-]*(?:\[[^\]]{0,200}\])*[A-Za-z0-9_.*-]*))")
STATUS_FUNCTIONS = {"always", "failure", "cancelled"}
# Budgets. A condition beyond them is not evaluated and rules nothing out. Chains of ||, && and
# comparisons are held as flat lists and folded in a loop, so their length costs no stack;
# only parentheses, ! and function arguments nest.
MAX_TOKENS = 20_000
MAX_NESTING = 50


class _Unsupported(Exception):
    pass


def _tokens(text):
    position, out = 0, []
    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    while position < len(text.rstrip()):
        match = TOKEN.match(text, position)
        if not match or match.end() == position:
            raise _Unsupported
        kind = match.lastgroup
        if len(out) >= MAX_TOKENS:
            raise _Unsupported
        out.append((kind, match.group(kind)))
        position = match.end()
    return out


class _Parser:
    def __init__(self, tokens):
        self.tokens, self.i, self.nesting = tokens, 0, 0

    def peek(self):
        return self.tokens[self.i] if self.i < len(self.tokens) else (None, None)

    def take(self, value=None):
        token = self.peek()
        if token[0] is None or (value is not None and token[1] != value):
            raise _Unsupported
        self.i += 1
        return token

    def parse(self):
        tree = self.disjunction()
        if self.i != len(self.tokens):
            raise _Unsupported
        return tree

    def nested(self, parse):
        """parse() one level deeper, within the nesting budget."""
        self.nesting += 1
        if self.nesting > MAX_NESTING:
            raise _Unsupported
        node = parse()
        self.nesting -= 1
        return node

    def disjunction(self):
        operands = [self.conjunction()]
        while self.peek()[1] == "||":
            self.take()
            operands.append(self.conjunction())
        return operands[0] if len(operands) == 1 else ("or", operands)

    def conjunction(self):
        operands = [self.comparison()]
        while self.peek()[1] == "&&":
            self.take()
            operands.append(self.comparison())
        return operands[0] if len(operands) == 1 else ("and", operands)

    def comparison(self):
        first, rest = self.unary(), []
        while self.peek()[1] in ("==", "!=", "<", ">", "<=", ">="):
            operator = self.take()[1]
            rest.append((operator, self.unary()))
        return ("cmp", first, rest) if rest else first

    def unary(self):
        negations = 0
        while self.peek()[1] == "!":
            self.take()
            negations += 1
        node = self.primary()
        # !!x is x's truth value, !x its opposite: more than two say nothing new.
        for _ in range(2 - negations % 2 if negations > 1 else negations):
            node = ("not", node)
        return node

    def primary(self):
        kind, value = self.take()
        if value == "(":
            node = self.nested(self.disjunction)
            self.take(")")
            return node
        if kind == "str":
            return ("lit", value[1:-1].replace("''", "'"))
        if kind == "num":
            return ("lit", float(value))
        if kind == "name":
            if value in ("true", "false"):
                return ("lit", value == "true")
            if value == "null":
                return ("lit", None)
            if self.peek()[1] == "(":
                self.take("(")
                args = []
                while self.peek()[1] != ")":
                    args.append(self.nested(self.disjunction))
                    if self.peek()[1] == ",":
                        self.take(",")
                self.take(")")
                return ("call", value.casefold(), args)
            return ("prop", value.casefold())
        raise _Unsupported


def _truth(value):
    if value is UNKNOWN:
        return UNKNOWN
    if value is FALSY_UNKNOWN:
        return False
    if value is TRUTHY_UNKNOWN or isinstance(value, _Repository):
        return True
    if isinstance(value, tuple):
        return True  # an array
    return bool(value) if not isinstance(value, float) else value != 0


def _kind(value):
    """The GitHub type of a value: null, boolean, number or string (bool is not a number)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    return "string" if isinstance(value, str) else "other"


def _evaluate(node, facts):
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "prop":
        return facts.get(node[1], UNKNOWN)
    if kind == "call":
        return _call(node[1], [_evaluate(arg, facts) for arg in node[2]])
    if kind == "not":
        value = _truth(_evaluate(node[1], facts))
        return UNKNOWN if value is UNKNOWN else not value
    if kind in ("and", "or"):
        # Like GitHub, && and || return one of their operands, not a boolean:
        # a || b is a if a is truthy, else b; a && b is a if a is falsy, else b.
        decisive = kind == "or"  # a truthy left decides an or; a falsy left decides an and.
        result = _evaluate(node[1][0], facts)
        for operand in node[1][1:]:
            truth = _truth(result)
            if truth is decisive:
                break  # the rest is never evaluated, and cannot change the result
            right = _evaluate(operand, facts)
            if truth is not UNKNOWN:
                result = right
            elif _truth(right) is decisive:
                # The left side is unknown: the result is the left value or the right one.
                result = TRUTHY_UNKNOWN if decisive else FALSY_UNKNOWN
            else:
                result = UNKNOWN
        return result
    if kind == "cmp":
        left = _evaluate(node[1], facts)
        for operator, operand in node[2]:  # a == b == c is (a == b) == c
            left = _compare(operator, left, _evaluate(operand, facts))
        return left
    return UNKNOWN


def _call(name, args):
    """The few functions whose result is known from known arguments: fromJSON of a literal
    array of strings, contains() over such an array or a string, and startsWith() / endsWith()
    of strings. Anything else is UNKNOWN."""
    if name in ("startswith", "endswith") and len(args) == 2 and all(isinstance(a, str) for a in args):
        text, part = args[0].casefold(), args[1].casefold()
        return text.startswith(part) if name == "startswith" else text.endswith(part)
    if name == "fromjson" and len(args) == 1 and isinstance(args[0], str):
        try:
            value = json.loads(args[0])
        except ValueError:
            return UNKNOWN
        if isinstance(value, list) and all(isinstance(item, str) for item in value):
            return tuple(value)
        return value if isinstance(value, str) else UNKNOWN
    if name == "contains" and len(args) == 2 and isinstance(args[1], str):
        haystack, needle = args
        if isinstance(haystack, tuple):
            return any(item.casefold() == needle.casefold() for item in haystack)
        if isinstance(haystack, str):
            return needle.casefold() in haystack.casefold()
    return UNKNOWN


def _compare(operator, left, right):
    if isinstance(left, _Repository) or isinstance(right, _Repository):
        if operator not in ("==", "!="):
            return UNKNOWN
        if isinstance(left, _Repository) and isinstance(right, _Repository):
            if left.part != right.part:
                return UNKNOWN
            equal = left.side == right.side
        elif (left is None and right.side == "fork") or (right is None and left.side == "fork"):
            equal = False  # an empty pull_requests list: the base repository is never null
        else:
            return UNKNOWN  # a literal could be either repository's name
        return equal if operator == "==" else not equal
    if left in _UNKNOWNS or right in _UNKNOWNS or operator not in ("==", "!="):
        return UNKNOWN
    if isinstance(left, tuple) or isinstance(right, tuple):
        return UNKNOWN  # arrays compare by reference
    if _kind(left) != _kind(right):
        # GitHub converts mismatched operands to numbers ('1' == 1, null == '' and
        # '0x1' == 1 are all true). Rather than reproduce those rules, a comparison
        # across types is unknown, so it can never rule a run out.
        return UNKNOWN
    if isinstance(left, str):
        equal = left.casefold() == right.casefold()
    else:
        equal = left == right
    return equal if operator == "==" else not equal


def _parse(condition):
    if isinstance(condition, bool):
        return ("lit", condition)
    if not isinstance(condition, str) or not condition.strip():
        return None
    try:
        return _Parser(_tokens(condition)).parse()
    except (_Unsupported, RecursionError):
        return None


def _calls(node) -> set:
    """The names of the functions called anywhere in a parsed condition."""
    found, pending = set(), [node]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, tuple):
            if current and current[0] == "call":
                found.add(current[1])
            pending.extend(part for part in current[1:] if isinstance(part, (tuple, list)))
    return found


def _untrusted_runs(trigger: str) -> list[dict]:
    """The facts of every kind of run of trigger that can carry untrusted pull request content."""
    common = {**BASE_FACTS, "github.event_name": trigger}
    if trigger == "workflow_run":
        return [{**common, **FORK_FACTS["workflow_run"], WORKFLOW_RUN_EVENT: event} for event in PULL_REQUEST_EVENTS]
    return [{**common, **FORK_FACTS.get(trigger, {})}]


def _false_for_all(condition, runs: list[dict]) -> bool:
    tree = _parse(condition)
    if tree is None:
        return False
    try:
        return all(_truth(_evaluate(tree, facts)) is False for facts in runs)
    except RecursionError:  # not expected within the budgets; never a reason to hide a finding
        return False


def excludes_pull_request_runs(condition, trigger: str = "workflow_run") -> bool:
    """True when the condition is false for every run of trigger that can carry untrusted pull
    request content: for workflow_run, a triggering run caused by a pull request event from a
    fork; for pull_request_target, an unmerged pull request from a fork."""
    return _false_for_all(condition, _untrusted_runs(trigger))


def excludes_events(condition, events) -> bool:
    """True when a step's condition is false for every one of the events (github.event_name)."""
    events = list(events)
    return bool(events) and _false_for_all(condition, [{"github.event_name": event} for event in events])


STATUS_CHECKS = STATUS_FUNCTIONS | {"success"}
ALWAYS, NEVER = "true", "false"
_STEP_ID = re.compile(r"steps\.([a-z0-9_-]+)(?=\.|$)")
_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{(\d+)\}")


def _formatted(args) -> str | None:
    """format() of settled arguments that are all text, or None when it is not worked out here."""
    if not args or any(arg[0] != "lit" or not isinstance(arg[1], str) for arg in args):
        return None
    values = [arg[1] for arg in args[1:]]
    try:
        return _PLACEHOLDER.sub(lambda m: m.group(0)[0] if m.group(1) is None else values[int(m.group(1))],
                                args[0][1])
    except IndexError:
        return None


def _reads(node, names) -> bool:
    """True when the parsed condition reads one of the named properties."""
    pending = [node]
    while pending:
        current = pending.pop()
        if isinstance(current, list):
            pending.extend(current)
        elif isinstance(current, tuple):
            if current and current[0] == "prop" and current[1] in names:
                return True
            pending.extend(part for part in current[1:] if isinstance(part, (tuple, list)))
    return False


def _settle(node, facts, absent, positions, truth: bool):
    """node with everything the facts decide worked out, and the rest as written.

    truth: only whether the value is truthy matters (the condition itself, an operand of !, and
    the operands of && and || under such a place). There a decided operand of && or || is
    dropped or decides it, and nested chains are one chain. Elsewhere a value is replaced only
    by the literal it is known to be. A property in absent is null, which the facts hold as an
    empty text: it behaves the same in every comparison, but it is never written as one.
    """
    value = _evaluate(node, facts)
    if truth:
        known = _truth(value)
        if known is not UNKNOWN:
            return ("lit", known)
    elif not any(value is unknown for unknown in _UNKNOWNS) and _kind(value) != "other":
        if node[0] == "prop" and node[1] in absent:
            return ("absent",)
        if value != "" or not _reads(node, absent):
            return ("lit", value)
    kind = node[0]
    if kind == "prop":
        match = _STEP_ID.match(node[1])
        if match and match.group(1) in positions:
            return ("prop", f"steps.#{positions[match.group(1)]}{node[1][match.end():]}")
        return node
    if kind == "call":
        args = [_settle(arg, facts, absent, positions, False) for arg in node[2]]
        text = _formatted(args) if node[1] == "format" else None
        return ("call", node[1], args) if text is None else ("lit", text)
    if kind == "not":
        inner = _settle(node[1], facts, absent, positions, True)
        return ("lit", not inner[1]) if inner[0] == "lit" else ("not", inner)
    if kind in ("and", "or"):
        if not truth:
            return (kind, [_settle(operand, facts, absent, positions, False) for operand in node[1]])
        decisive, parts = kind == "or", []
        for operand in node[1]:
            part = _settle(operand, facts, absent, positions, True)
            if part[0] == "lit":
                if part[1] is decisive:
                    return part
            else:
                parts += part[1] if part[0] == kind else [part]
        return ("lit", not decisive) if not parts else parts[0] if len(parts) == 1 else (kind, parts)
    if kind == "cmp":
        return ("cmp", _settle(node[1], facts, absent, positions, False),
                [(operator, _settle(operand, facts, absent, positions, False)) for operator, operand in node[2]])
    return node


def remaining(condition, facts: dict | None = None, absent=(), positions: dict | None = None) -> str:
    """What is left of a step's if: once the facts are known, as text that is the same for two
    conditions only when the steps run in the same cases: NEVER for a step that can't run,
    ALWAYS for one that runs whatever happened before it, otherwise the condition with every
    part the facts decide worked out.

    facts: context path (casefolded, as in matrix.os) to value. absent: the paths among them
    that are null. positions: step id (casefolded) to the step's place in the job, so that a
    condition that reads an earlier step is the same under another id. A condition that names
    no status function has GitHub's success() added, so no condition and `true` are the same.
    A condition that can't be read is compared as it is written.
    """
    tree = ("lit", True) if condition is None or condition == "" else _parse(condition)
    if tree is None:
        return json.dumps(["raw", " ".join(str(condition).split())])
    if not _calls(tree) & STATUS_CHECKS:
        tree = ("and", [("call", "success", []), tree])
    try:
        left = _settle(tree, facts or {}, frozenset(absent), positions or {}, True)
    except RecursionError:  # not expected within the parser's budgets
        return json.dumps(["raw", " ".join(str(condition).split())])
    return json.dumps(left[1] if left[0] == "lit" else left)


def merged_only(document: dict, name: str) -> bool:
    """True when a pull_request_target job is excluded for forks only because it requires the
    pull request to be merged: then the content is trusted only at the commit that was merged."""
    facts = [{**BASE_FACTS, "github.event_name": "pull_request_target",
              **_fork_facts("github.event.pull_request.head.repo")}]
    return not excludes_untrusted_runs(document, name, "pull_request_target", facts)


# The triggers that start a job for a fork's pull request. pull_request runs get no secrets and
# a read-only token, but its payload is pull_request_target's, so a condition that keeps forks
# out reads the same on both.
FORK_TRIGGERS = ("issue_comment", "pull_request", "pull_request_target", "workflow_run")
# Triggers whose events carry the same payload, so a condition on one reads the same on the other.
PAYLOADS = {"pull_request": "pull request", "pull_request_target": "pull request", "workflow_run": "workflow run",
            "issue_comment": "comment"}


def excludes_fork_runs(document: dict, name: str, trigger: str) -> bool:
    """excludes_untrusted_runs for any of FORK_TRIGGERS, pull_request included."""
    if trigger == "pull_request":
        facts = [{**BASE_FACTS, "github.event_name": "pull_request", **FORK_FACTS["pull_request_target"]}]
        return excludes_untrusted_runs(document, name, trigger, facts)
    return excludes_untrusted_runs(document, name, trigger)


def workflow_run_excludes_pull_requests(document: dict, name: str) -> bool:
    """True when job name, or a job it needs, only runs for workflow_run runs not caused by pull requests."""
    return excludes_untrusted_runs(document, name, "workflow_run")


def excludes_untrusted_runs(document: dict, name: str, trigger: str, runs: list[dict] | None = None) -> bool:
    """True when job name, or a job it needs, never runs for a run of trigger that carries
    untrusted pull request content."""
    runs = _untrusted_runs(trigger) if runs is None else runs
    jobs = document.get("jobs") if isinstance(document.get("jobs"), dict) else {}
    seen, pending = set(), [name]
    while pending:
        current = pending.pop()
        job = jobs.get(current)
        if current in seen or not isinstance(job, dict):
            continue
        seen.add(current)
        if _false_for_all(job.get("if"), runs):
            return True
        # A job that needs another runs only after it succeeds, unless its own
        # condition overrides that with a status function.
        tree = _parse(job.get("if"))
        if tree is not None and _calls(tree) & STATUS_FUNCTIONS:
            continue
        if tree is None and isinstance(job.get("if"), str) and job["if"].strip():
            continue
        needs = job.get("needs")
        pending.extend([needs] if isinstance(needs, str) else [n for n in needs if isinstance(n, str)]
                       if isinstance(needs, list) else [])
    return False


def untrusted_facts(trigger: str) -> list[dict]:
    """The facts of every run of trigger that a fork's pull request can start: for pull_request,
    the same payload as pull_request_target (with a read-only token and no secrets)."""
    if trigger == "pull_request":
        return [{**BASE_FACTS, "github.event_name": "pull_request", **FORK_FACTS["pull_request_target"]}]
    return _untrusted_runs(trigger)


# Functions that always return a boolean, whatever their arguments.
_BOOLEAN_CALLS = frozenset({"contains", "startswith", "endswith", "success", "always", "failure", "cancelled"})


class Symbol:
    """The unknown value of a property, such as vars.runner: equal only to the same property, and
    either truthy or falsy."""
    __slots__ = ("name",)

    def __init__(self, name):
        self.name = name

    def __eq__(self, other):
        return isinstance(other, Symbol) and other.name == self.name

    def __hash__(self):
        return hash(("symbol", self.name))

    def __repr__(self):
        return f"Symbol({self.name!r})"


def possible_values(expression, facts: dict | None = None) -> set | None:
    """Every value an expression can take under facts, or None when some part of it could be any
    value. Built for selectors such as runs-on: ${{ cond && 'a' || 'b' }} can be 'a' or 'b' (or the
    falsy result of cond, never a usable label). A value that is some unknown falsy value is
    FALSY_UNKNOWN; a property's unknown value is its Symbol."""
    tree = _parse(expression)
    if tree is None:
        return None
    try:
        return _values(tree, facts or {})
    except RecursionError:
        return None


def _values(node, facts) -> set | None:
    kind = node[0]
    if kind == "lit":
        return {node[1]}
    if kind == "prop":
        return {facts[node[1]]} if node[1] in facts else {Symbol(node[1])}
    if kind in ("cmp", "not") or (kind == "call" and node[1] in _BOOLEAN_CALLS):
        value = _evaluate(node, facts)
        return {value} if isinstance(value, bool) else {True, False}
    if kind in ("and", "or"):
        # a && b is a when a is falsy, else b; a || b is a when a is truthy, else b.
        decisive = kind == "or"
        result = set()
        operands = node[1]
        for position, operand in enumerate(operands):
            values = _values(operand, facts)
            if position == len(operands) - 1:
                if values is None:
                    return None
                result |= values
                break
            if values is None:
                if decisive:
                    return None  # a truthy unknown value would be the result
                result.add(FALSY_UNKNOWN)  # a falsy one is the result; a truthy one moves on
                continue
            moves_on = False
            for value in values:
                if isinstance(value, Symbol):
                    # Either: as the result when it decides, or moving on when it does not.
                    result.add(value if decisive else FALSY_UNKNOWN)
                    moves_on = True
                elif _truth(value) is decisive:
                    result.add(value)
                else:
                    moves_on = True
            if not moves_on:
                break
        return result
    return None


_NEEDED_OUTPUT = re.compile(r"needs\.([A-Za-z0-9_-]+)\.outputs\.([A-Za-z0-9_-]+)")


def blocking_outputs(condition, triggers) -> list[tuple[str, str]]:
    """The outputs of needed jobs (needs.<job>.outputs.<name>) that can stop a job: with some value,
    the condition is false for every run of the triggers that a fork's pull request can start.
    Values tried are the literals each output is compared with and a value it is not compared with."""
    tree = _parse(condition)
    if tree is None:
        return []
    runs = [facts for trigger in sorted(triggers) for facts in untrusted_facts(trigger)]
    if not runs:
        return []
    found = []
    for prop in sorted({node[1] for node in _nodes(tree) if node[0] == "prop" and _NEEDED_OUTPUT.fullmatch(node[1])}):
        literals = {other[1] for node in _nodes(tree) if node[0] == "cmp"
                    for other in _compared_with(node, prop) if other[0] == "lit"}
        for value in sorted(literals | {"", "remit-unmatched-value"}, key=str):
            try:
                blocked = all(_truth(_evaluate(tree, {**facts, prop: value})) is False for facts in runs)
            except RecursionError:
                blocked = False
            if blocked:
                match = _NEEDED_OUTPUT.fullmatch(prop)
                found.append((match.group(1), match.group(2)))
                break
    return found


def _nodes(tree):
    pending = [tree]
    while pending:
        node = pending.pop()
        if isinstance(node, list):
            pending.extend(node)
        elif isinstance(node, tuple) and node and isinstance(node[0], str):
            yield node
            for part in node[1:]:
                if isinstance(part, (tuple, list)):
                    pending.append(part)


def _compared_with(node, prop):
    """The operands compared with prop in a comparison chain."""
    operands = [node[1], *(operand for _, operand in node[2])]
    for position, operand in enumerate(operands):
        if operand == ("prop", prop):
            yield from (other for index, other in enumerate(operands) if index != position)
