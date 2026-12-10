"""Configured runner/environment changes, without inventory or runtime claims."""
import re
from itertools import product
from .conditions import FORK_TRIGGERS, Symbol, possible_values, untrusted_facts
from .expressions import IDENTIFIER

# A deliberately explicit convention list, not discovery of runner ownership.
# Unknown/custom labels and groups merit review instead of being called self-hosted.
HOSTED_LABELS = set("""ubuntu-latest ubuntu-slim ubuntu-22.04 ubuntu-24.04 ubuntu-26.04
ubuntu-22.04-arm ubuntu-24.04-arm ubuntu-26.04-arm windows-latest windows-2022 windows-2025
windows-2025-vs2026 windows-11-arm windows-11-vs2026-arm macos-latest macos-13
macos-14 macos-15 macos-26 xcode-27
macos-15-intel macos-26-intel macos-14-large macos-14-xlarge macos-15-large
macos-15-xlarge macos-26-large macos-26-xlarge""".split())
MAX_MATRIX_ROWS = 256
MATRIX = re.compile(r"\s*\$\{\{\s*(?i:matrix)\.(" + IDENTIFIER + r")\s*\}\}\s*")
# The same anywhere in a text: one field of the job's matrix, alone in its expression.
MATRIX_FIELD = re.compile(r"\$\{\{\s*(?i:matrix)\s*\.\s*(" + IDENTIFIER + r")\s*\}\}")
# A selector that is one expression and nothing else: runs-on: ${{ cond && 'a' || 'b' }}.
WHOLE_EXPRESSION = re.compile(r"\s*\$\{\{((?:(?!\}\}).)*)\}\}\s*", re.DOTALL)


def _expression_labels(value, facts=None):
    """The labels a whole-expression selector can pick, an unknown property's value shown as
    ${{ name }}; None when the expression can't be followed or picks no label."""
    match = WHOLE_EXPRESSION.fullmatch(value)
    if not match or MATRIX.fullmatch(value):
        return None
    values = possible_values(value, facts)
    if values is None or any(isinstance(item, Symbol) and item.name.startswith(("matrix.", "strategy."))
                             for item in values):
        return None  # a matrix value read some other way changes with the matrix: never assumed fixed
    labels = sorted({f"${{{{ {item.name} }}}}" if isinstance(item, Symbol) else item for item in values
                     if isinstance(item, Symbol) or (isinstance(item, str) and item.strip())})
    return labels or None


def _expression(job):
    """True when the job's runs-on selects through an expression other than a matrix field."""
    value = (job or {}).get("runs-on")
    if isinstance(value, dict):
        value = [value.get("group"), *(value.get("labels") or [])] if isinstance(value.get("labels"), list) \
            else [value.get("group"), value.get("labels")]
    values = value if isinstance(value, list) else [value]
    return any(isinstance(item, str) and "${{" in item and not MATRIX.fullmatch(item) for item in values)


def _matrix(job):
    strategy = (job or {}).get("strategy", {})
    return strategy.get("matrix") if isinstance(strategy, dict) else None


def _is_dynamic(value):
    if isinstance(value, str):
        return "${{" in value
    if isinstance(value, dict):
        return any(_is_dynamic(x) for x in value.values())
    if isinstance(value, list):
        return any(_is_dynamic(x) for x in value)
    return False


def _matrix_rows(matrix):
    """Expand a small literal matrix using GitHub's exclude/include ordering.

    Returns None when the matrix is dynamic, malformed, ambiguous or too large.
    """
    def fields(mapping):
        # Matrix variable names are case-insensitive; reject case-only duplicates.
        folded = {key.casefold(): value for key, value in mapping.items()}
        return folded if len(folded) == len(mapping) else None

    if _is_dynamic(matrix):
        return None
    axes = fields({k: v for k, v in matrix.items() if k not in ("include", "exclude")})
    include, exclude = matrix.get("include", []), matrix.get("exclude", [])
    if axes is None or any(not isinstance(v, list) or not v for v in axes.values()):
        return None
    for items in (include, exclude):
        if not isinstance(items, list) or len(items) > MAX_MATRIX_ROWS:
            return None
        if any(not isinstance(x, dict) for x in items):
            return None
    include = [fields(item) for item in include]
    exclude = [fields(item) for item in exclude]
    if any(item is None for item in include + exclude):
        return None
    size = 1
    for values in axes.values():
        size *= len(values)
        if size > MAX_MATRIX_ROWS:
            return None

    originals = [dict(zip(axes, values)) for values in product(*axes.values())] if axes else []
    originals = [row for row in originals
                 if not any(all(k in row and row[k] == v for k, v in item.items()) for item in exclude)]
    rows = [row.copy() for row in originals]
    appended = []
    for item in include:
        # An include entry extends every original row it does not contradict;
        # otherwise it becomes a new row.
        matched = False
        for original, row in zip(originals, rows):
            if all(k not in original or original[k] == v for k, v in item.items()):
                row.update(item)
                matched = True
        if not matched:
            appended.append(item.copy())
    rows += appended
    return rows if len(rows) <= MAX_MATRIX_ROWS else None


def matrix_rows(job) -> list | None:
    """The rows a job's literal matrix expands to, each a mapping of casefolded field name to
    value. None when the job has no matrix, or one that can't be read (see _matrix_rows)."""
    matrix = _matrix(job) if isinstance(job, dict) else None
    if not isinstance(matrix, dict):
        return None
    try:
        return _matrix_rows(matrix)
    except (AttributeError, TypeError):
        return None  # a field name that is not text


def in_row(value, row: dict):
    """value (a string, or lists and mappings that hold strings) as one row of the job's matrix
    sees it: each ${{ matrix.field }} replaced by the row's value. A field the row lacks is
    empty, as GitHub renders it; one that holds a list or a mapping is left as written, and so
    is every expression that does more than name one field."""
    def replaced(match):
        item = row.get(match.group(1).casefold())
        if item is None:
            return ""
        if isinstance(item, bool):
            return "true" if item else "false"
        return str(item) if isinstance(item, (str, int, float)) else match.group(0)

    if isinstance(value, str):
        return MATRIX_FIELD.sub(replaced, value)
    if isinstance(value, dict):
        return {key: in_row(item, row) for key, item in value.items()}
    if isinstance(value, list):
        return [in_row(item, row) for item in value]
    return value


def _options(value, job, expressions=False, facts=None):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Runner/environment selectors must be nonempty strings.")
    if "${{" not in value:
        return [value], False
    match = MATRIX.fullmatch(value)
    matrix = _matrix(job)
    if not match and expressions:
        labels = _expression_labels(value, facts)
        return (labels, False) if labels else ([], True)
    if not match or not isinstance(matrix, dict):
        return [], True
    field = match.group(1).casefold()
    rows = _matrix_rows(matrix)
    if not rows or any(field not in row for row in rows):
        return [], True
    values = [row[field] for row in rows]
    if not values or any(not isinstance(x, str) or not x.strip() or "${{" in x for x in values):
        return [], True
    return values, False


def _runner(job, facts=None):
    if not job or "runs-on" not in job:
        return {"labels": [], "groups": []}, False
    value = job["runs-on"]
    groups = []
    unknown = False
    if isinstance(value, dict):
        if not value or set(value) - {"group", "labels"}:
            raise ValueError("Unsupported runs-on mapping.")
        if "group" in value:
            groups, unknown = _options(value["group"], job, True, facts)
        value = value.get("labels", [])
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise ValueError("Unsupported runs-on declaration.")
    if not value and not groups and not unknown:
        raise ValueError("Empty runs-on selection.")
    labels = []
    for label in value:
        options, unresolved = _options(label, job, True, facts)
        labels.extend(x.casefold() for x in options)
        unknown |= unresolved
    return {"labels": sorted(set(labels)), "groups": sorted(set(groups))}, unknown


def _environment(job):
    if not job or "environment" not in job:
        return {"names": []}, False
    value = job["environment"]
    if isinstance(value, dict):
        if "name" not in value:
            raise ValueError("Environment mapping needs a name.")
        value = value["name"]
    names, unknown = _options(value, job)
    # Environment names are case insensitive. URL-only edits do not change context.
    return {"names": sorted({x.casefold() for x in names})}, unknown


def _runner_targets(job, *, include_environment=False):
    """Keep resolved selectors from each matrix row together, never cross-join unions."""
    if not job or "runs-on" not in job:
        return []
    value = job["runs-on"]
    group = value.get("group") if isinstance(value, dict) else None
    labels = value.get("labels", []) if isinstance(value, dict) else value
    if isinstance(labels, str):
        labels = [labels]
    environment = job.get("environment") if include_environment else None
    if isinstance(environment, dict):
        environment = environment.get("name")
    selectors = labels + ([group] if group is not None else []) + ([environment] if environment is not None else [])
    rows = _matrix_rows(_matrix(job)) if any(MATRIX.fullmatch(x) for x in selectors) else [{}]
    # Called only after the corresponding resolvers established static values.
    if not rows:
        raise ValueError("Runner target combinations cannot be resolved.")

    def selected(text, row):
        match = MATRIX.fullmatch(text)
        return row[match.group(1).casefold()] if match else text

    def choices(text, row):
        """Each value a selector can take in a row: an expression's alternatives, one at a time."""
        match = MATRIX.fullmatch(text)
        if match:
            return [row[match.group(1).casefold()]]
        return _expression_labels(text) or [text]

    targets = set()
    for row in rows:
        name = selected(environment, row).casefold() if environment is not None else None
        for picked in product(*(choices(label, row) for label in labels)):
            label_set = tuple(sorted({label.casefold() for label in picked}))
            for chosen in (choices(group, row) if group is not None else [None]):
                targets.add((label_set, (chosen,) if chosen is not None else (), name))
    return [{"labels": list(labels), "groups": list(groups),
             **({"environment": name} if include_environment else {})}
            for labels, groups, name in sorted(targets)]


def _context_selection(job):
    def selector(value, *, fold=False):
        match = MATRIX.fullmatch(value)
        if match:
            return "matrix", match.group(1).casefold()
        if "${{" in value:
            return "expression", value
        return "literal", value.casefold() if fold else value

    runner = job.get("runs-on")
    group = runner.get("group") if isinstance(runner, dict) else None
    labels = runner.get("labels", []) if isinstance(runner, dict) else runner
    if isinstance(labels, str):
        labels = [labels]
    # Normalize syntax without erasing which matrix field each row selects.
    runner = (tuple(sorted({selector(label, fold=True) for label in labels})),
              selector(group) if group is not None else None)
    environment = job.get("environment")
    if isinstance(environment, dict):
        environment = environment.get("name")
    return runner, selector(environment, fold=True), _matrix(job)


def _compare_associations(before, after, unresolved):
    """Close the equal-marginals gap; individual context changes have their own rules."""
    if not before or not all(field in job for job in (before, after) for field in ("runs-on", "environment")):
        return [], []
    if _context_selection(before) == _context_selection(after):
        return [], []
    if not unresolved["runs-on"] and _runner_targets(before) != _runner_targets(after):
        return [], []
    if any(unresolved.values()):
        return [], [("incomplete", "Changed runner/environment associations cannot be fully resolved; "
                                   "only literal values and direct matrix fields are paired.")]
    old = _runner_targets(before, include_environment=True)
    new = _runner_targets(after, include_environment=True)
    if not any(pair not in old for pair in new):
        return [], []
    return [{"rule": "WF008", "before": {"pairs": old}, "after": {"pairs": new},
             "message": "New runner/environment pairing introduced while individual target sets stay unchanged. "
                        "Review the paired runner and environment-scoped settings; actual access and protection "
                        "policies are not verified."}], []


def _fork_reach(job, triggers):
    """The runner labels and groups the job's runs-on can pick in a run a fork's pull request
    starts; None when that can't be followed."""
    reach = set()
    for trigger in sorted(set(triggers or ()) & set(FORK_TRIGGERS)):
        for facts in untrusted_facts(trigger):
            selection, unknown = _runner(job, facts)
            if unknown:
                return None
            reach |= set(selection["labels"]) | set(selection["groups"])
    return reach


def listed_names(names):
    names = list(names)
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + f" and {names[-1]}"


def compare_contexts(before, after, base_triggers=None, head_triggers=None):
    """base_triggers and head_triggers, the workflows' events, tell which runner labels a fork's
    pull request can reach through a runs-on expression."""
    findings, diagnostics, assumptions = [], [], []
    unresolved = {}
    hosted_only_head = False
    for field, rule, resolve in (("runs-on", "WF005", _runner), ("environment", "WF007", _environment)):
        try:
            old, old_unknown = resolve(before)
            new, new_unknown = resolve(after)
        except ValueError as exc:
            diagnostics.append(("error", str(exc)))
            continue
        unresolved[field] = old_unknown or new_unknown
        old_selector, new_selector = (before or {}).get(field), after.get(field)
        if field == "environment":
            if isinstance(old_selector, dict):
                old_selector = old_selector.get("name")
            if isinstance(new_selector, dict):
                new_selector = new_selector.get("name")
        if field == "runs-on" and old_unknown and not new_unknown and not new["groups"] \
                and set(new["labels"]) <= HOSTED_LABELS:
            # Whatever the old selection was, the job now runs only on GitHub-hosted
            # runners: nothing self-hosted or custom is introduced, and pairing a hosted
            # runner with an environment (WF008) exposes no new infrastructure.
            hosted_only_head = True
            continue
        if field == "runs-on" and not (old_unknown or new_unknown) and (_expression(before) or _expression(after)):
            # An expression picks among labels: report a label it can newly pick, or one a fork's
            # pull request can newly reach, not the rewrite of the expression.
            added = sorted((set(new["labels"]) - set(old["labels"]) - HOSTED_LABELS)
                           | (set(new["groups"]) - set(old["groups"])))
            # ${{ vars.runner }}: a property's value, unknown here. A new one leaves the comparison
            # incomplete; one on both sides is compared as the same unknown value.
            unknown_values = {label for label in [*new["labels"], *new["groups"]] if label.startswith("${{")}
            if unknown_values - set(added):
                assumptions.append(f"Unchanged unresolved {field} selector/matrix compares symbolically; "
                                   "external runtime context is assumed fixed and is not observed.")
            if unknown_values & set(added):
                diagnostics.append(("incomplete", f"Changed {field} selection picks a value that cannot be read: "
                                                  f"{listed_names(sorted(unknown_values & set(added)))}."))
            if added:
                findings.append({"rule": rule, "before": old, "after": new,
                                 "message": f"Runner selection can now pick {listed_names(added)}, a self-hosted, "
                                            "custom/group or unresolved context. Review infrastructure access; "
                                            "ownership and execution are not verified."})
                continue
            old_reach, new_reach = _fork_reach(before, base_triggers), _fork_reach(after, head_triggers)
            if old_reach is not None and new_reach is not None:
                newly = sorted(new_reach - old_reach - HOSTED_LABELS)
                if newly:
                    findings.append({"rule": rule, "before": {**old, "forks": sorted(old_reach)},
                                     "after": {**new, "forks": sorted(new_reach)},
                                     "message": f"A fork's pull request can now run this job on {listed_names(newly)}, "
                                                "a self-hosted, custom/group or unresolved context. Review what "
                                                "pull request code can reach there; ownership and execution are "
                                                "not verified."})
            continue
        if old_unknown or new_unknown:
            if old_selector == new_selector and _matrix(before) == _matrix(after):
                assumptions.append(f"Unchanged unresolved {field} selector/matrix compares symbolically; "
                                   "external runtime context is assumed fixed and is not observed.")
                continue
            diagnostics.append(("incomplete", f"Changed {field} selection cannot be fully resolved; only literal "
                                              "values, direct matrix fields and, for runs-on, expressions that "
                                              "pick literal labels are supported."))
            if old_selector == new_selector:
                # A matrix/context edit does not prove that the unchanged
                # unresolved selector targets a different resource.
                continue
            old = {**old, "unresolved": old_unknown}
            new = {**new, "unresolved": new_unknown}
        elif old == new:
            if field != "runs-on":
                continue
            if old_selector == new_selector and _matrix(before) == _matrix(after):
                continue
            try:
                old_targets, new_targets = _runner_targets(before), _runner_targets(after)
            except ValueError as exc:
                diagnostics.append(("error", str(exc)))
                continue
            if old_targets == new_targets:
                continue
            # Equal unions can hide changed label/group combinations. Include
            # row targets so the finding explains the actual configured change.
            old, new = {**old, "targets": old_targets}, {**new, "targets": new_targets}
        if field == "runs-on":
            if not (old_unknown or new_unknown) and not (new["groups"] or set(new["labels"]) - HOSTED_LABELS):
                continue
            message = ("Runner selection changed to a self-hosted, custom/group, or unresolved context. "
                       "Review infrastructure access; ownership and execution are not verified.")
        else:
            message = ("Environment selection changed. Review scoped configuration and approval requirements; "
                       "secret availability and protection policies are not verified.")
        findings.append({"rule": rule, "before": old, "after": new, "message": message})
    if not findings and not diagnostics and not hosted_only_head:
        try:
            changes, issues = _compare_associations(before, after, unresolved)
            findings.extend(changes)
            diagnostics.extend(issues)
        except ValueError as exc:
            diagnostics.append(("error", str(exc)))
    return findings, diagnostics, assumptions
