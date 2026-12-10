"""A parser for GitHub Actions expressions, and what an expression can carry.

`parse` reads the text inside one `${{ ... }}` into a small tree. Property access is
canonical: `github.event['pull_request']['head']['sha']`, `GitHub.Event.Pull_Request.Head.SHA`
and `fromJSON(toJSON(github.event)).pull_request.head.sha` are all the path
("github", "event", "pull_request", "head", "sha"). A numeric index or `.*` / `[*]` filter
is "*", so `pull_requests[0].head.sha` and `pull_requests.*.head.sha` are the same path.

`analyze` says whether an expression selects pull request content (a commit, a branch or the
head repository), and whether it uses event data whole or through a computed index, so that
what it selects cannot be known. Nothing is evaluated.

The tokenizer and parser are linear in their input and bounded in nesting: expressions come
from repository-controlled files.
"""
from dataclasses import dataclass, field
import json
import re

MAX_TOKENS = 20_000
MAX_NESTING = 50

_TOKEN = re.compile(
    r"\s*(?:"
    r"(?P<str>'(?:[^']|'')*')"
    r"|(?P<num>0x[0-9A-Fa-f]+|-?(?:\d+\.?\d*|\.\d+)(?:[eE][-+]?\d+)?)"
    r"|(?P<op>==|!=|<=|>=|&&|\|\||[!<>(),\[\].*])"
    r"|(?P<name>[A-Za-z_][A-Za-z0-9_-]*)"
    r")")


def expression_end(text: str, start: int) -> int:
    """The index of the }} that closes the ${{ at `start`, or -1 when it is not closed.

    A }} inside a single-quoted string literal ('a}}b', with '' as an escaped quote) is part of
    the string, as in GitHub's own reading. Each character is looked at once.
    """
    position, close = start + 3, -1
    while True:
        if close < position:  # each search resumes past the last, so the text is read once
            close = text.find("}}", position)
            if close < 0:
                return -1
        quote = text.find("'", position, close)
        if quote < 0:
            return close
        # Skip the string literal: '' inside it is an escaped quote.
        position = quote + 1
        while True:
            quote = text.find("'", position)
            if quote < 0:
                return -1
            if text.startswith("''", quote):
                position = quote + 2
                continue
            position = quote + 1
            break


def expression_spans(text: str):
    """(start, end) of each complete ${{ ... }} in text, end just past the closing }}."""
    position = 0
    while (start := text.find("${{", position)) >= 0:
        end = expression_end(text, start)
        if end < 0:
            return
        yield start, end + 2
        position = end + 2


class Unsupported(ValueError):
    """The text is not an expression this parser can read."""


# Tree nodes. Paths are tuples of lower-case names; "*" is any element.
@dataclass(frozen=True)
class Literal:
    value: object


@dataclass(frozen=True)
class Path:
    parts: tuple


@dataclass(frozen=True)
class Index:
    """A computed index into a value: base[expression]."""
    base: object
    index: object


@dataclass(frozen=True)
class Member:
    """Property access on something that is not a context path (a function result)."""
    base: object
    name: str


@dataclass(frozen=True)
class Call:
    name: str
    args: tuple


@dataclass(frozen=True)
class Not:
    operand: object


@dataclass(frozen=True)
class Binary:
    op: str
    left: object
    right: object


def _tokens(text: str) -> list[tuple[str, str]]:
    out, position, end = [], 0, len(text.rstrip())
    while position < end:
        match = _TOKEN.match(text, position)
        if not match or match.end() == position:
            raise Unsupported("Unreadable expression.")
        if len(out) >= MAX_TOKENS:
            raise Unsupported("Expression is too long.")
        kind = match.lastgroup
        out.append((kind, match.group(kind)))
        position = match.end()
    return out


class _Parser:
    # Lowest to highest precedence, as in GitHub's expression grammar.
    LEVELS = (("||",), ("&&",), ("==", "!="), ("<", "<=", ">", ">="))

    def __init__(self, tokens):
        self.tokens, self.i, self.depth = tokens, 0, 0

    def peek(self, offset=0):
        index = self.i + offset
        return self.tokens[index] if index < len(self.tokens) else (None, None)

    def take(self, value=None):
        token = self.peek()
        if token[0] is None or (value is not None and token[1] != value):
            raise Unsupported("Unexpected end or token in expression.")
        self.i += 1
        return token

    def deeper(self):
        self.depth += 1
        if self.depth > MAX_NESTING:
            raise Unsupported("Expression nests too deeply.")

    def parse(self):
        if not self.tokens:
            raise Unsupported("Empty expression.")
        node = self.binary(0)
        if self.i != len(self.tokens):
            raise Unsupported("Trailing tokens in expression.")
        return node

    def binary(self, level):
        if level == len(self.LEVELS):
            return self.unary()
        node = self.binary(level + 1)
        while self.peek()[0] == "op" and self.peek()[1] in self.LEVELS[level]:
            op = self.take()[1]
            node = Binary(op, node, self.binary(level + 1))
        return node

    def unary(self):
        if self.peek() == ("op", "!"):
            self.take()
            self.deeper()
            node = Not(self.unary())
            self.depth -= 1
            return node
        return self.postfix(self.primary())

    def primary(self):
        kind, value = self.take()
        if kind == "str":
            return Literal(value[1:-1].replace("''", "'"))
        if kind == "num":
            return Literal(float(int(value, 16)) if value.lower().startswith("0x") else float(value))
        if kind == "op" and value == "(":
            self.deeper()
            node = self.binary(0)
            self.take(")")
            self.depth -= 1
            return node
        if kind == "name":
            lowered = value.lower()
            if self.peek() == ("op", "("):
                self.take("(")
                self.deeper()
                args = []
                if self.peek() != ("op", ")"):
                    args.append(self.binary(0))
                    while self.peek() == ("op", ","):
                        self.take(",")
                        args.append(self.binary(0))
                self.take(")")
                self.depth -= 1
                return _unwrap(Call(lowered, tuple(args)))
            if lowered in ("true", "false"):
                return Literal(lowered == "true")
            if lowered == "null":
                return Literal(None)
            return Path((lowered,))
        raise Unsupported("Unexpected token in expression.")

    def postfix(self, node):
        while True:
            token = self.peek()
            if token == ("op", "."):
                self.take(".")
                kind, value = self.take()
                if kind == "name":
                    node = _member(node, value.lower())
                elif (kind, value) == ("op", "*"):
                    node = _member(node, "*")
                else:
                    raise Unsupported("Property name expected.")
            elif token == ("op", "["):
                self.take("[")
                if self.peek() == ("op", "*"):
                    self.take("*")
                    index = Literal("*")
                else:
                    self.deeper()
                    index = self.binary(0)
                    self.depth -= 1
                self.take("]")
                if isinstance(index, Literal) and isinstance(index.value, str):
                    node = _member(node, index.value.lower() if index.value != "*" else "*")
                elif isinstance(index, Literal) and isinstance(index.value, float):
                    node = _member(node, "*")
                else:
                    node = Index(node, index)
            else:
                return node


def _member(node, name):
    return Path(node.parts + (name,)) if isinstance(node, Path) else Member(node, name)


def _unwrap(call: Call):
    """fromJSON(toJSON(x)) is x."""
    if call.name == "fromjson" and len(call.args) == 1:
        inner = call.args[0]
        if isinstance(inner, Call) and inner.name == "tojson" and len(inner.args) == 1:
            return inner.args[0]
    return call


def parse(text: str):
    """The tree of one expression (the text inside ${{ }}, or a bare if: condition)."""
    text = text.strip()
    if text.startswith("${{") and text.endswith("}}"):
        text = text[3:-2]
    return _Parser(_tokens(text)).parse()


def walk(node):
    """Every node in the tree, parents first."""
    stack = [node]
    while stack:
        current = stack.pop()
        yield current
        if isinstance(current, Index):
            stack += [current.index, current.base]
        elif isinstance(current, Member):
            stack.append(current.base)
        elif isinstance(current, Call):
            stack += reversed(current.args)
        elif isinstance(current, Not):
            stack.append(current.operand)
        elif isinstance(current, Binary):
            stack += [current.right, current.left]


def paths(node) -> list[tuple]:
    return [n.parts for n in walk(node) if isinstance(n, Path)]


def dotted(parts: tuple) -> str:
    return ".".join(parts)


# Pull request content, by canonical path. A path that starts with one of these selects it.
IMMUTABLE_CONTENT = (
    ("github", "event", "pull_request", "head", "sha"),
    ("github", "event", "pull_request", "merge_commit_sha"),
    ("github", "event", "workflow_run", "head_sha"),
    ("github", "event", "workflow_run", "head_commit", "id"),
    ("github", "event", "workflow_run", "pull_requests", "*", "head", "sha"),
)
MUTABLE_CONTENT = (
    ("github", "head_ref"),
    ("github", "event", "pull_request", "head", "ref"),
    ("github", "event", "pull_request", "head", "repo"),
    ("github", "event", "workflow_run", "head_branch"),
    ("github", "event", "workflow_run", "head_repository"),
    ("github", "event", "workflow_run", "pull_requests", "*", "head", "ref"),
    ("github", "event", "workflow_run", "pull_requests", "*", "head", "repo"),
)
# Pull request numbers: content only once they are placed in a pull/<number>/ reference.
PULL_NUMBER = (
    ("github", "event", "number"),
    ("github", "event", "pull_request", "number"),
    ("github", "event", "issue", "number"),
    ("github", "event", "workflow_run", "pull_requests", "*", "number"),
)
_CONTENT = IMMUTABLE_CONTENT + MUTABLE_CONTENT
# The pull requests GitHub lists on a workflow_run event: the list, one entry of it, or an
# entry's head, used whole. An entry holds only the pull request's id, number and URL and, for
# its head and its base, the branch, commit and repository (id, name, URL), so unlike the event
# or github.event.pull_request, whose other fields can't be told apart from these, what the
# value holds is known. It holds the head and the base alike: what is read from it is pull
# request content only when the head is what was read. Only these exact paths: an entry's
# number or base is not content.
WHOLE_CONTENT = (
    ("github", "event", "workflow_run", "pull_requests"),
    ("github", "event", "workflow_run", "pull_requests", "*"),
    ("github", "event", "workflow_run", "pull_requests", "*", "head"),
)
# Operators and functions whose value is true or false, whatever their operands hold.
COMPARISONS = frozenset({"==", "!=", "<", "<=", ">", ">="})
TESTS = frozenset({"contains", "startswith", "endswith"})


def _starts(parts: tuple, prefix: tuple) -> bool:
    return len(parts) >= len(prefix) and parts[:len(prefix)] == prefix


def _encloses(parts: tuple) -> bool:
    """True for a path that holds pull request content inside it: github, github.event,
    github.event.pull_request, ... used whole, its content can't be told apart."""
    return any(len(parts) < len(prefix) and prefix[:len(parts)] == parts for prefix in _CONTENT)


def content_kind(parts: tuple) -> str | None:
    """"immutable", "mutable", "whole" (the pull request list of a workflow_run event, an entry
    of it or an entry's head, used whole) or None for a canonical path."""
    if any(_starts(parts, prefix) for prefix in IMMUTABLE_CONTENT):
        return "immutable"
    if any(_starts(parts, prefix) for prefix in MUTABLE_CONTENT):
        return "mutable"
    if parts in WHOLE_CONTENT:
        return "whole"
    return None


# What a string-valued expression renders to: literal text and the paths placed in it.
def render(node) -> list:
    """Segments of the value: str for literal text, a tuple for a path, None for unknown."""
    if isinstance(node, Literal):
        return ["" if node.value is None else node.value if isinstance(node.value, str) else str(node.value)]
    if isinstance(node, Path):
        return [node.parts]
    if isinstance(node, Call) and node.name == "format" and node.args and isinstance(node.args[0], Literal) \
            and isinstance(node.args[0].value, str):
        return _format(node.args[0].value, [render(arg) for arg in node.args[1:]])
    return [None]


_PLACEHOLDER = re.compile(r"\{\{|\}\}|\{(\d+)\}")


def _format(template: str, args: list[list]) -> list:
    out, position = [], 0
    for match in _PLACEHOLDER.finditer(template):
        out.append(template[position:match.start()])
        if match.group(1) is None:
            out.append(match.group(0)[0])
        else:
            index = int(match.group(1))
            out.extend(args[index] if index < len(args) else [None])
        position = match.end()
    out.append(template[position:])
    return out


def _pull_reference(segments: list) -> bool:
    """True when the rendered text names refs/pull/... or pull/<number>."""
    text = ""
    for segment in segments:
        if isinstance(segment, str):
            text += segment
            if "refs/pull/" in text.casefold():
                return True
        elif isinstance(segment, tuple):
            if any(_starts(segment, prefix) for prefix in PULL_NUMBER) and text.casefold().endswith("pull/"):
                return True
            text = ""
        else:
            text = ""
    return False


@dataclass
class Analysis:
    """What one expression can carry."""
    content: list = field(default_factory=list)   # (canonical source, mutable)
    paths: list = field(default_factory=list)     # every context path it reads
    # The sources in content that are a workflow_run event's pull request list used whole.
    whole: list = field(default_factory=list)
    unresolved: str | None = None                 # why its event data can't be known, if it can't
    parsed: bool = True


def _event_text(text: str) -> bool:
    lowered = text.casefold()
    return "github" in lowered and ("event" in lowered or "head_ref" in lowered)


def analyze(text: str) -> Analysis:
    """Pull request content and unresolvable event data in one expression."""
    result = Analysis()
    try:
        tree = parse(text)
    except Unsupported:
        result.parsed = False
        if _event_text(text):
            result.unresolved = "an expression that could not be parsed reads event data"
        return result
    # The tree, parents first as walk() gives it, with what each node's value is used for:
    # compared (under a comparison, a negation or a test, so only true or false leaves it) and
    # indexed (the base of a computed index).
    stack = [(tree, False, False)]
    while stack:
        node, compared, indexed = stack.pop()
        if isinstance(node, Path):
            result.paths.append(node.parts)
            kind = content_kind(node.parts)
            if kind == "whole":
                # Indexed by a computed value, the Index above it says why it can't be followed.
                # Compared, only true or false is left of it.
                if not indexed and not compared:
                    result.content.append((dotted(node.parts), True))
                    result.whole.append(dotted(node.parts))
            elif kind:
                result.content.append((dotted(node.parts), kind == "mutable"))
            elif node.parts[0] == "github" and _encloses(node.parts):
                result.unresolved = f"{dotted(node.parts)} is used whole"
        elif isinstance(node, Index):
            base = node.base
            while isinstance(base, (Index, Member)):
                base = base.base
            if isinstance(base, Path) and base.parts[0] == "github" and (
                    _encloses(base.parts) or content_kind(base.parts)):
                result.unresolved = f"{dotted(base.parts)} is indexed by a computed value"
            stack += [(node.index, compared, False), (node.base, compared, True)]
        elif isinstance(node, Member):
            stack.append((node.base, compared, indexed))
        elif isinstance(node, Call):
            inner = compared or node.name in TESTS
            stack += [(arg, inner, False) for arg in reversed(node.args)]
        elif isinstance(node, Not):
            stack.append((node.operand, True, False))
        elif isinstance(node, Binary):
            inner = compared or node.op in COMPARISONS
            stack += [(node.right, inner, False), (node.left, inner, False)]
    if result.unresolved is None:
        result.unresolved = _opaque_number(tree)
    if _pull_reference(render(tree)) and not result.content:
        result.content.append(("refs/pull/<number>", True))
    # A path read whole only as the argument of toJSON and then indexed again was unwrapped
    # by the parser; one still used whole is unresolved above.
    return result


def _opaque_number(tree) -> str | None:
    """Why a pull request number passed through format() or fromJSON() can't be followed, if it
    can't: a format() whose text can't be rendered, or a fromJSON(), which can turn text built from
    the number into any value. format('refs/pull/{0}/merge', github.event.number) renders and is
    followed; fromJSON(format('{0}', github.event.number)) is not."""
    for node in walk(tree):
        if not isinstance(node, Call) or node.name not in ("format", "fromjson"):
            continue
        numbers = [parts for parts in paths(node) if any(_starts(parts, prefix) for prefix in PULL_NUMBER)]
        if numbers and (node.name == "fromjson" or None in render(node)):
            return f"{dotted(numbers[0])} passes through {node.name}() in a way that can't be resolved"
    return None


# Conditions that make a person approve a run before it starts.
TRUSTED_ASSOCIATIONS = frozenset({"owner", "member", "collaborator"})
_LABEL_NAME = (("github", "event", "label", "name"),)
_LABEL_LISTS = (("github", "event", "pull_request", "labels", "*", "name"),
                ("github", "event", "issue", "labels", "*", "name"))
_ASSOCIATIONS = (("github", "event", "comment", "author_association"),
                 ("github", "event", "issue", "author_association"),
                 ("github", "event", "review", "author_association"),
                 ("github", "event", "pull_request", "author_association"))
_IDENTITIES = (("github", "actor"), ("github", "triggering_actor"),
               ("github", "event", "comment", "user", "login"), ("github", "event", "sender", "login"))


def _literal_strings(node) -> list[str] | None:
    """The strings of a literal, or of fromJSON('[...]') with only string items."""
    if isinstance(node, Literal) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, Call) and node.name == "fromjson" and len(node.args) == 1 \
            and isinstance(node.args[0], Literal) and isinstance(node.args[0].value, str):
        try:
            value = json.loads(node.args[0].value)
        except ValueError:
            return None
        if isinstance(value, list) and value and all(isinstance(item, str) for item in value):
            return value
    return None


def _is(node, candidates) -> bool:
    return isinstance(node, Path) and node.parts in candidates


def _equality(node, subjects):
    """The literal values a condition requires one of `subjects` to equal, else None."""
    if isinstance(node, Binary) and node.op == "==":
        for subject, other in ((node.left, node.right), (node.right, node.left)):
            if _is(subject, subjects):
                values = _literal_strings(other)
                if values and len(values) == 1:
                    return values
    if isinstance(node, Call) and node.name == "contains" and len(node.args) == 2:
        haystack, needle = node.args
        if _is(needle, subjects):
            return _literal_strings(haystack)
    return None


def _label_check(node) -> bool:
    if _equality(node, _LABEL_NAME):
        return True
    if isinstance(node, Call) and node.name == "contains" and len(node.args) == 2:
        haystack, needle = node.args
        return _is(haystack, _LABEL_LISTS) and _literal_strings(needle) is not None
    return False


def _commenter_check(node) -> bool:
    associations = _equality(node, _ASSOCIATIONS)
    if associations is not None:
        words = [word.strip().casefold() for value in associations for word in value.split(",") if word.strip()]
        return bool(words) and all(word in TRUSTED_ASSOCIATIONS for word in words)
    return bool(_equality(node, _IDENTITIES))


def _principals(node) -> frozenset | None:
    """Who one commenter check lets through: "author_association OWNER", "user octocat"."""
    associations = _equality(node, _ASSOCIATIONS)
    if associations is not None:
        if not _commenter_check(node):
            return None
        return frozenset(f"author_association {word.strip().upper()}"
                         for value in associations for word in value.split(",") if word.strip())
    users = _equality(node, _IDENTITIES)
    return frozenset(f"user {user.casefold()}" for user in users) if users else None


def _allowed(node, depth: int = 0) -> frozenset | None:
    """Everyone a condition can let through by its commenter checks, or None when it doesn't limit
    who. a || b lets through either side's people; a && b those of its checks (all of them when the
    checks differ, which over-counts rather than misses someone)."""
    if depth > MAX_NESTING:
        return None
    if isinstance(node, Binary) and node.op in ("&&", "||"):
        found = [_allowed(part, depth + 1) for part in _operands(node, node.op)]
        if node.op == "||":
            return None if any(part is None for part in found) else frozenset().union(*found)
        found = [part for part in found if part is not None]
        return frozenset().union(*found) if found else None
    return _principals(node)


def _operands(node, op) -> list:
    """The operands of a chain a op b op c, flattened without recursion."""
    out, stack = [], [node]
    while stack:
        current = stack.pop()
        if isinstance(current, Binary) and current.op == op:
            stack += [current.right, current.left]
        else:
            out.append(current)
    return out


def _requires(node, check, depth: int = 0, events: frozenset | None = None) -> bool:
    """True when the condition can only be true if `check` holds for one of its parts.

    a && b requires what either side requires; a || b requires what both sides do. Chains are
    flattened, so only alternation between && and || nests, and that is bounded. With events
    (the github.event_name values the run can have), a side of || that requires another event
    name can't be the one that is true, so it needs no check.
    """
    if depth > MAX_NESTING:
        return False
    if isinstance(node, Binary) and node.op == "&&":
        return any(_requires(part, check, depth + 1, events) for part in _operands(node, "&&"))
    if isinstance(node, Binary) and node.op == "||":
        parts = _operands(node, "||")
        met = [_requires(part, check, depth + 1, events) for part in parts]
        return any(met) and all(ok or _other_event(part, events, depth + 1) for ok, part in zip(met, parts))
    return check(node)


_EVENT_NAME = ("github", "event_name")
# Payload objects only some events carry: on any other event the path is null.
_PAYLOAD_EVENTS = {
    "workflow_run": frozenset({"workflow_run"}),
    "comment": frozenset({"issue_comment", "pull_request_review_comment", "commit_comment", "discussion_comment"}),
    "review": frozenset({"pull_request_review"}),
    "issue": frozenset({"issues", "issue_comment"}),
    "pull_request": frozenset({"pull_request", "pull_request_target", "pull_request_review",
                               "pull_request_review_comment"}),
}


def _payload_events(node) -> frozenset | None:
    """The events whose payload has the object a github.event.<object>… path reads, if known."""
    if isinstance(node, Path) and len(node.parts) >= 3 and node.parts[:2] == ("github", "event") \
            and isinstance(node.parts[2], str):
        return _PAYLOAD_EVENTS.get(node.parts[2])
    return None


def _never_null(literal) -> bool:
    """True when a literal never equals null under GitHub's loose comparison, which converts
    null to 0: true, or a string with a letter in it ('', '0' and false equal null)."""
    return isinstance(literal, Literal) and (literal.value is True or isinstance(literal.value, str)
                                             and any(char.isalpha() for char in literal.value))


def _other_event(node, events: frozenset | None, depth: int = 0) -> bool:
    """True when node can only be true for a github.event_name outside events: github.event_name
    == 'push', or a payload object that only other events carry (github.event.workflow_run.event
    == 'pull_request', github.event.issue.pull_request) tested alone or as a side of &&."""
    if not events or depth > MAX_NESTING:
        return False
    folded = {event.casefold() for event in events}
    if isinstance(node, Binary) and node.op == "&&":
        return any(_other_event(part, events, depth + 1) for part in _operands(node, "&&"))
    if isinstance(node, Binary) and node.op == "==":
        for path, literal in ((node.left, node.right), (node.right, node.left)):
            if isinstance(path, Path) and path.parts == _EVENT_NAME and isinstance(literal, Literal) \
                    and isinstance(literal.value, str):
                return literal.value.casefold() not in folded
            carried = _payload_events(path)
            if carried is not None and _never_null(literal):
                return carried.isdisjoint(folded)
    carried = _payload_events(node)
    return carried is not None and carried.isdisjoint(folded)


def _condition(text) -> object | None:
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        return parse(text)
    except Unsupported:
        return None


def requires_label(condition, events=None) -> bool:
    """True when an if: condition only passes for an event carrying a named label. events: the
    github.event_name values the run can have, when known."""
    tree = _condition(condition)
    return tree is not None and _requires(tree, _label_check, events=frozenset(events) if events else None)


def requires_trusted_commenter(condition) -> bool:
    """True when an if: condition only passes for an owner, member or collaborator, or a named user."""
    tree = _condition(condition)
    return tree is not None and _requires(tree, _commenter_check)


def trusted_commenters(condition) -> frozenset | None:
    """The owner, member and collaborator associations and the named users an if: condition lets
    through, or None when it doesn't limit who triggers the run."""
    tree = _condition(condition)
    return _allowed(tree) if tree is not None and _requires(tree, _commenter_check) else None
