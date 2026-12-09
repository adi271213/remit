"""Whether a downloaded workflow artifact stays data.

A pull request's workflow run can upload any files as an artifact. A privileged job that
downloads one is safe only while nothing it runs comes from those files: the artifact must land
somewhere apart from the code the job runs (a directory under $RUNNER_TEMP, a new
subdirectory of an otherwise empty workspace, or one that a checkout of this repository does
not have), and no later command may execute, source, build, or copy out of it. The default
destination, the workspace itself, is never apart: files there can replace a checked-out
script or configuration.

Everything here answers one question conservatively: True only when every later use of the
download can be read and none of them runs it. Anything unreadable counts as running it.
"""
import posixpath
import re

from .shell import git_subcommands, without_comments, without_data_heredocs

_TEMP = re.compile(r"\$\{\{\s*runner\.temp\s*\}\}|\$\{RUNNER_TEMP\}|\$\{process\.env\.RUNNER_TEMP\}"
                   r"|process\.env\.RUNNER_TEMP", re.IGNORECASE)
# A $RUNNER_TEMP path as written in a script, up to a quote, separator or operator.
_TEMP_PATH = re.compile(r"\$RUNNER_TEMP(?![A-Za-z0-9_])[^\s\"'`;|&()<>,\]}]*")
_WORKSPACE = re.compile(r"\$\{\{\s*github\.workspace\s*\}\}/?|\$\{?GITHUB_WORKSPACE\}?/?"
                        r"|\$\{process\.env\.GITHUB_WORKSPACE\}/?|process\.env\.GITHUB_WORKSPACE\s*\+?\s*['\"`]?/?",
                        re.IGNORECASE)
_ENV_EXPRESSION = re.compile(r"\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")
_VARIABLE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}|\$([A-Za-z_][A-Za-z0-9_]*)")
_ARCHIVE_FILE = re.compile(r"[\w.-]+\.(?:zip|tar|tgz|tar\.gz|tar\.zst|tar\.xz|gz|zst|xz)", re.IGNORECASE)
_ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
# Directories whose contents tools pick up on their own.
_ACTIVE_DIRECTORIES = frozenset({"node_modules", "bin", "scripts", "src", "lib", "test", "tests"})
# Dot-directories that git, package managers, editors and CI tools read configuration or code
# from on their own. Another dot-directory, such as .pr, is only a name.
_TOOL_DOT_DIRECTORIES = frozenset({
    ".git", ".github", ".gitea", ".forgejo", ".githooks", ".hooks", ".husky", ".pre-commit", ".cargo", ".yarn",
    ".pnpm-store", ".npm", ".mvn", ".m2", ".gradle", ".config", ".devcontainer", ".vscode", ".idea", ".circleci",
    ".buildkite", ".venv", ".tox", ".nox", ".bundle", ".deno", ".bun", ".local", ".docker", ".changeset",
    ".storybook", ".next", ".nuxt", ".turbo", ".direnv", ".cache", ".terraform", ".kube", ".aws", ".ssh",
    ".gnupg", ".bin", ".nvm", ".pyenv", ".rbenv", ".asdf", ".mise", ".jenkins", ".gitlab", ".azure-pipelines",
})

# Commands that only read, move bytes elsewhere, or load an image without running it.
DATA_COMMANDS = frozenset({
    "cat", "jq", "yq", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "cut", "sort", "uniq", "tr",
    "ls", "stat", "file", "test", "[", "[[", "]", "]]", "echo", "printf", "read", "mkdir", "rm", "rmdir",
    "touch", "du", "diff", "cmp", "sha256sum", "sha1sum", "sha512sum", "md5sum", "base64", "aws", "gsutil",
    "gh", "zstd", "gzip", "xz", "basename", "dirname", "realpath", "readlink", "true", "false", "sleep",
    "export", "local", "declare", "readonly", "zip", "column", "nl", "fold", "jo", "sed", "awk", "tee",
    "curl", "exit", "return", "set", "shift", "unset", "wait", "date", "numfmt", "comm", "join", "paste",
})
DOCKER_DATA = frozenset({"load", "push", "tag", "image", "images", "inspect", "manifest", "login"})
# Programs that run the file named by their first argument.
PROGRAM_RUNNERS = frozenset({
    "bash", "sh", "zsh", "dash", "ksh", "fish", "source", ".", "node", "nodejs", "ruby", "perl", "php",
    "deno", "bun", "pwsh", "powershell", "exec", "osascript", "Rscript", "lua", "tsx", "ts-node",
})
# Tools that run code found in a directory, or that run whatever they are handed.
DIRECTORY_TOOLS = frozenset({
    "npm", "npx", "yarn", "pnpm", "pnpx", "bunx", "make", "gmake", "cmake", "mvn", "gradle", "gradlew", "ant",
    "go", "cargo", "pip", "pip3", "uv", "uvx", "poetry", "pipx", "tox", "nox", "pytest", "dotnet", "bundle",
    "rake", "jest", "vitest", "eslint", "tsc", "turbo", "nx", "lerna", "composer", "mix", "swift", "xcodebuild",
    "chmod", "ln", "install", "xargs", "sudo", "env", "eval", "nohup", "timeout", "time", "find", "parallel",
    "java", "python", "python2", "python3", "terraform", "ansible-playbook", "helm", "kubectl", "pre-commit",
    "docker", "docker-compose", "podman", "act", "just", "task", "bazel", "bazelisk", "sbt", "lein", "stack",
})
EXTRACTORS = frozenset({"unzip", "tar", "bsdtar", "7z", "7za", "gunzip", "ditto"})
COPIERS = frozenset({"cp", "mv", "rsync"})
_RESERVED = frozenset({"if", "then", "else", "elif", "fi", "do", "done", "while", "until", "for", "!", "{", "}",
                       "case", "esac", "in", "function", "(", ")"})
# Actions that only upload, publish or post the files they are given.
DATA_ACTIONS = ("actions/upload-artifact@", "actions/upload-pages-artifact@", "actions/deploy-pages@",
                "peaceiris/actions-gh-pages@", "marocchino/sticky-pull-request-comment@",
                "peter-evans/create-or-update-comment@", "thollander/actions-comment-pull-request@",
                "actions/cache/save@", "aws-actions/configure-aws-credentials@")
# Actions that act through the GitHub API on the numbers and names they are given, reading at
# most their own configuration file: files elsewhere in the workspace are never run.
API_ACTIONS = ("actions/labeler@", "actions/first-interaction@", "actions/stale@",
               "amannn/action-semantic-pull-request@", "actions-ecosystem/action-add-labels@",
               "actions-ecosystem/action-remove-labels@")
SETUP_ACTIONS = ("actions/cache@", "actions/cache/restore@", "actions/create-github-app-token@",
                 "tibdex/github-app-token@")
_JS_EXECUTES = re.compile(r"\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync|fork|eval|Function)\s*\("
                          r"|\bvm\s*\.|\bexec\s*\.\s*(?:exec|getExecOutput)\b|\bchild_process\b")
_JS_ENV = re.compile(r"\b(?:exportVariable|addPath)\s*\(|GITHUB_ENV|GITHUB_PATH")
_JS_OUTPUT = re.compile(r"\bsetOutput\s*\(|GITHUB_OUTPUT")
_ENV_FILES = re.compile(r"GITHUB_ENV|GITHUB_PATH")
_ENV_TARGET = re.compile(r"""\d?>>?\s*["']?\$\{?GITHUB_(?:ENV|PATH)\}?["']?""")
_OUTPUT_USE = re.compile(r"\$\{\{[^}]*?\bsteps\s*\.\s*([\w-]+)\s*\.\s*outputs\b")
_JS_LOADS = re.compile(r"\b(?:require|import)\s*\(([^)]*)\)")
_JS_WRITE = re.compile(r"\bwriteFile(?:Sync)?\s*\(\s*(`[^`]*`|'[^']*'|\"[^\"]*\"|[^,()]+(?:\([^()]*\))?)",
                       re.IGNORECASE)
# const dir = path.join(process.env.RUNNER_TEMP, 'pr'): a path the script builds and reuses.
_JS_PATH_VARIABLE = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\n]+)")
# await exec.exec('unzip', ['-o', zip, '-d', dir]): an extraction whose words can all be read.
_JS_EXTRACTION = re.compile(r"(?:\bawait\s+)?\bexec\s*\.\s*exec\s*\(\s*(['\"])(unzip|tar)\1\s*,\s*\[([^\]]*)\]\s*\)")
_JS_OTHER_WRITES = re.compile(r"\b(?:createWriteStream|appendFile(?:Sync)?|extract|AdmZip|unzipper|decompress"
                              r"|copyFile(?:Sync)?|rename(?:Sync)?|cp(?:Sync)?)\b", re.IGNORECASE)
_UNSAFE = None  # a location that is not apart from the code the job runs
# git commands that turn fetched objects into files, or print their content for a file. After
# git fetch of a pull request, git log, diff, rev-parse and merge-base only read history.
_MATERIALIZING = frozenset({"checkout", "switch", "restore", "reset", "merge", "rebase", "cherry-pick", "pull",
                            "worktree", "read-tree", "checkout-index", "stash", "am", "apply", "archive", "show",
                            "cat-file", "format-patch", "clone", "submodule", "bisect", "revert", "sparse-checkout",
                            "update-index", "filter-branch", "fast-export", "bundle", "notes", "grep"})
# Marks a composite action's steps with the id of the step that calls it: outputs its steps set
# from the artifact are the caller's outputs too.
_CALLER = "\0caller"
_INPUT = re.compile(r"\$\{\{\s*inputs\.([A-Za-z_][\w-]*)\s*\}\}", re.IGNORECASE)
_ANY_INPUT = re.compile(r"\$\{\{[^}]*\binputs\b", re.IGNORECASE)
_OWN_REF = re.compile(r"\$\{\{\s*(?:github\.event\.repository\.default_branch|github\.sha)\s*\}\}")
_OWN_REPOSITORY = re.compile(r"\$\{\{\s*github\.repository\s*\}\}")
_MAX_NESTING = 3


class _Walk:
    """The places that hold the artifact, followed through the job's later steps."""

    def __init__(self, checkouts: list[str], env: dict, code=None, foreign=()):
        self.checkouts = checkouts  # workspace paths ("" = root) that earlier steps checked out into
        self.foreign = set(foreign)  # those that hold another repository or ref, whose files are unknown
        self.code = code  # reads this repository: local composite actions, and which paths exist
        self.depth = 0  # composite actions being followed
        self.env = env
        self.places: set[str] = set()
        self.in_workspace = False  # a place inside the workspace: tools that scan it can find the files
        self.outputs: set = set()  # ids of steps that set outputs after reading the artifact (None: no id)
        self.git_objects = False  # git fetched pull request objects: inert until a git command writes them out

    # -- locations ---------------------------------------------------------------------------
    def normalize(self, path: str, cwd: str = "", env: dict | None = None) -> str | None:
        """A path as '$RUNNER_TEMP/…', '/abs/…' or workspace-relative 'a/b'; None if unreadable."""
        env = self.env if env is None else env
        text = path.strip().strip("'\"`")
        text = _ENV_EXPRESSION.sub(lambda m: env.get(m.group(1), m.group(0)), text)
        text = _TEMP.sub("$RUNNER_TEMP", text)
        for _ in range(3):  # variables that hold other variables
            text = _VARIABLE.sub(lambda m: env.get(m.group(1) or m.group(2), m.group(0))
                                 if (m.group(1) or m.group(2)) != "RUNNER_TEMP" else m.group(0), text)
            text = _ENV_EXPRESSION.sub(lambda m: env.get(m.group(1), m.group(0)), text)
            text = _TEMP.sub("$RUNNER_TEMP", text)
        workspace = _WORKSPACE.match(text)
        if workspace:
            text, cwd = text[workspace.end():], ""
        if not text:
            return cwd
        rest = text[len("$RUNNER_TEMP"):] if text.startswith("$RUNNER_TEMP") else text
        if "$" in rest or "*" in text or "?" in text or text.startswith("~"):
            return None
        return _join(cwd, text)

    def apart(self, place: str | None, archive_file: bool = False) -> bool:
        """True when files written to place cannot replace code the job runs."""
        if place is None or place == "":
            return False
        if place.startswith("$RUNNER_TEMP") or place.startswith("/tmp/") or place == "/tmp":
            return True
        if place.startswith("/"):
            return False
        top = place.split("/", 1)[0]
        if archive_file and "/" not in place and _ARCHIVE_FILE.fullmatch(place):
            return True  # a single archive with a name of the job's choosing: inert until extracted
        if _active(top):
            return False
        for checkout in self.checkouts:
            if checkout and (place == checkout or checkout.startswith(place + "/")):
                return False  # the artifact would land on checked-out files
            if checkout == "" or place.startswith(checkout + "/"):
                # Inside a checkout of this repository, a directory the repository does not have
                # holds only the artifact's files.
                inner = (place if checkout == "" else place[len(checkout) + 1:]).split("/", 1)[0]
                if checkout in self.foreign or _active(inner) or self.code is None \
                        or self.code.present(inner) is not False:
                    return False
        return True

    def add(self, place: str):
        self.places.add(place)
        if not place.startswith(("$RUNNER_TEMP", "/")):
            self.in_workspace = True

    def holds(self, place: str | None) -> bool:
        return place is not None and any(place == p or place.startswith(p.rstrip("/") + "/") for p in self.places)

    def refers(self, word: str, cwd: str, env: dict) -> bool:
        """True when a word names the artifact, or a path the analysis cannot read beside one."""
        if not word or word.startswith("-") and "=" not in word:
            return False
        value = word.split("=", 1)[1] if word.startswith("-") else word
        if _TEMP.search(value) or "RUNNER_TEMP" in value:
            if any(p.startswith("$RUNNER_TEMP") for p in self.places):
                place = self.normalize(value, cwd, env)
                return place is None or self.holds(place) or place == "$RUNNER_TEMP"
        place = self.normalize(value, cwd, env)
        if place is None:
            return False
        return self.holds(place) or any(p.startswith(place.rstrip("/") + "/") for p in self.places if place)

    # -- scripts -----------------------------------------------------------------------------
    def script(self, lines: list[str], cwd: str, env: dict, touched_step: bool) -> bool:
        """Follow a shell script's commands; False as soon as one may run the artifact."""
        touched = touched_step or self.holds(cwd)
        for line in lines:
            for words in _commands(line):
                cwd_result = self.command(words, cwd, env, touched)
                if cwd_result is False:
                    return False
                if isinstance(cwd_result, str):
                    cwd = cwd_result
                    touched = touched or self.holds(cwd)
        return True

    def command(self, words: list[str], cwd: str, env: dict, touched: bool):
        """True (harmless), False (may run the artifact) or a new working directory."""
        while words and (words[0] in _RESERVED or _ASSIGNMENT.match(words[0])):
            words = words[1:]
        while words and words[0] in _WRAPPERS:
            # sudo bash x, env X=1 node x, timeout 60 sh x: the wrapped command is what runs.
            words = words[1:]
            while words and (words[0].startswith("-") or _ASSIGNMENT.match(words[0])
                             or re.fullmatch(r"\d+[smhd]?", words[0])):
                words = words[1:]
        if not words:
            return True
        program = words[0].strip("'\"")
        if self.git_objects and program in ("git", "gh"):
            if program == "gh" and words[1:3] == ["pr", "checkout"]:
                return False
            if program == "git" and any(name in _MATERIALIZING for name, _ in git_subcommands(" ".join(words))):
                return False  # the fetched pull request becomes files
        if touched and program in ("xargs", "parallel", "eval", "source", "."):
            if program in ("xargs", "parallel", "eval") or not refs_free(self, words[1:], cwd, env):
                return False  # runs what it reads, in a step that reads the artifact
        # A command name without a slash is looked up on PATH, not in the working directory.
        refs = [i for i, word in enumerate(words) if (i or "/" in word or "$" in word) and self.refers(word, cwd, env)]
        here = self.holds(cwd)
        if program in ("cd", "pushd"):
            target = next((w for w in words[1:] if not w.startswith("-")), "")
            place = self.normalize(target, cwd, env) if target else ""
            return place if place is not None else False
        if not refs and not here and _registry_install(words) and not (touched and _unreadable(words[1:])):
            return True  # a package fetched by name from a registry, not read from the workspace
        if self.in_workspace and cwd == "" and program in DIRECTORY_TOOLS - {"chmod", "ln", "install", "sudo",
                                                                             "env", "find", "java", "python",
                                                                             "python2", "python3", "docker"}:
            return False  # a tool that scans the workspace finds files the artifact put there
        if self.in_workspace and cwd == "" and program.startswith("python") and "-m" in words:
            return False  # python -m runs a module the workspace may now hold
        if not refs and not here:
            if program in PROGRAM_RUNNERS | {"eval", "xargs", "python", "python3"} and touched and (
                    _unreadable(words[1:]) or not _first_operand(words[1:], program)):
                return False  # code read from a variable or standard input, in a step that reads the artifact
            return True
        if 0 in refs or (here and program.startswith(("./", "../")) or (here and "/" in program
                                                                          and not program.startswith("/"))):
            return False  # the artifact's own file is the command
        if program in PROGRAM_RUNNERS or program in ("python", "python2", "python3", "java"):
            target = _first_operand(words[1:], program)
            if target is None:
                return False
            return not self.refers(target, cwd, env) and not (here and not target.startswith(("/", "$")))
        if program in EXTRACTORS or program in COPIERS:
            destination = _destination(program, words[1:])
            place = self.normalize(destination, cwd, env) if destination is not None else cwd
            if place is not None and (self.holds(place) or self.apart(place)):
                self.add(place)
                return True
            return False
        if program == "docker":
            return len(words) > 1 and words[1] in DOCKER_DATA
        if program in ("sed", "awk", "gawk", "jq") and any(
                (word in _SCRIPT_FILE_FLAGS or word.startswith("--file=")) for word in words[1:]):
            return program == "jq"  # GNU sed's e command and awk's system() run a program file's commands
        if program in DATA_COMMANDS:
            return True
        return False

    # -- steps -------------------------------------------------------------------------------
    def step(self, step: dict) -> bool:
        env = {**self.env, **_env_values(step.get("env"))}
        uses = step.get("uses").strip() if isinstance(step.get("uses"), str) else ""
        options = step.get("with") if isinstance(step.get("with"), dict) else {}
        directory = step.get("working-directory")
        cwd = self.normalize(directory, "", env) if isinstance(directory, str) else ""
        if cwd is None:
            cwd = ""
        texts = [text for text in _string_values(options)]
        if uses:
            if uses.startswith(("./", "$/")):
                if self.refers(uses, "", env):
                    return False
                inner = self.composite(uses, step)
                if inner is not None:
                    return self.follow(inner, step)
                return not (any(self.refers(t, "", env) for t in texts) or self.in_workspace)
            if uses.casefold().startswith("actions/github-script@"):
                script = options.get("script") if isinstance(options.get("script"), str) else ""
                return self.javascript(script, env, step)
            if uses.casefold().startswith(DATA_ACTIONS):
                return True
            if any(self.mentions(text, env) for text in texts):
                return False
            if uses.casefold().startswith(API_ACTIONS):
                return True
            # An action that builds or tests the workspace would find files the artifact put there.
            return not self.in_workspace or uses.casefold().startswith(SETUP_ACTIONS) \
                or "/setup-" in uses.casefold()
        run = step.get("run")
        if not isinstance(run, str):
            return True
        script = without_comments(without_data_heredocs(run))
        if self.reads_outputs(script):
            return False
        touched = self.mentions(script, env) or self.holds(cwd)
        if touched and self.sets_environment(script, env):
            return False  # a value read from the artifact can set BASH_ENV, NODE_OPTIONS or PATH
        if touched and "GITHUB_OUTPUT" in script:
            self.mark_outputs(step)
        return self.script(_lines(script), cwd, env, touched)

    def composite(self, uses: str, step: dict) -> list | None:
        """The steps of a local composite action as this step runs them, or None when they
        cannot be read: no reader, nested too deep, another checkout's copy, or inputs used in
        expressions this cannot resolve."""
        if self.code is None or self.depth >= _MAX_NESTING or not uses.startswith("./"):
            return None
        path = posixpath.normpath(uses[2:].strip())
        if path.startswith("..") or any(c == "" or path == c or path.startswith(c + "/") for c in self.foreign):
            return None
        document = self.code.composite_action(path)
        return inline(step, document) if document is not None else None

    def follow(self, inner: list, caller: dict) -> bool:
        """Walk a composite action's steps where the calling step stands."""
        saved = self.env
        self.env = {**self.env, **_env_values(caller.get("env"))}
        self.depth += 1
        try:
            for later in inner:
                if not isinstance(later, dict):
                    continue
                checkout = _checkout_path(later)
                if checkout is not None:
                    self.checkouts.append(checkout)
                    if not _checkout_own(later):
                        self.foreign.add(checkout)
                    continue
                if not self.step(later):
                    return False
            return True
        finally:
            self.depth -= 1
            self.env = saved

    def sets_environment(self, script: str, env: dict) -> bool:
        """True when a write to $GITHUB_ENV or $GITHUB_PATH could carry a value read from the
        artifact: one that expands a variable or a command, is piped or comes from a heredoc,
        or names the artifact. NAME=literal writes carry nothing."""
        for line in _lines(script):
            if not _ENV_FILES.search(line):
                continue
            written = _ENV_TARGET.sub("", line)
            if re.search(r"[$`|]|<<", written) or self.mentions(written, env):
                return True
        return False

    def mark_outputs(self, step: dict):
        step_id = step.get("id")
        self.outputs.add(step_id.strip().casefold() if isinstance(step_id, str) and step_id.strip() else None)
        caller = step.get(_CALLER)
        if isinstance(caller, str) and caller.strip():
            self.outputs.add(caller.strip().casefold())

    def reads_outputs(self, text: str) -> bool:
        """True when text interpolates an output a step set from the artifact (or any output,
        when such a step had no id to tell them apart)."""
        if not self.outputs:
            return False
        used = {m.group(1).casefold() for m in _OUTPUT_USE.finditer(text)}
        return bool(used & self.outputs) or (None in self.outputs and bool(used))

    def mentions(self, text: str, env: dict) -> bool:
        """True when text may name the artifact: its path, its last name, $RUNNER_TEMP for an
        artifact there, or a variable that holds one of those."""
        text = _TEMP.sub("$RUNNER_TEMP", text)
        if "RUNNER_TEMP" in text and any(p.startswith("$RUNNER_TEMP") for p in self.places) \
                and self.names_temp_place(text, env):
            return True
        for place in self.places:
            if place in text or place.rsplit("/", 1)[-1] in text:
                return True
        for name, value in env.items():
            if self.holds(self.normalize(value, "", env)) and re.search(
                    rf"\$\{{?{re.escape(name)}\b|env\.{re.escape(name)}\b", text):
                return True
        return False

    def names_temp_place(self, text: str, env: dict) -> bool:
        """True when a $RUNNER_TEMP path in text may lead to the artifact: $RUNNER_TEMP itself, a
        directory holding the artifact, the artifact or a file in it, or a path that can't be read.
        A sibling such as $RUNNER_TEMP/venv beside $RUNNER_TEMP/pr does not. RUNNER_TEMP named any
        other way (os.environ['RUNNER_TEMP'], $env:RUNNER_TEMP) counts."""
        found = list(_TEMP_PATH.finditer(text))
        if text.count("RUNNER_TEMP") > len(found):
            return True
        for match in found:
            place = self.normalize(match.group(0), "", env)
            if place is None or place == "$RUNNER_TEMP" or self.holds(place) \
                    or any(p.startswith(place.rstrip("/") + "/") for p in self.places):
                return True
        return False

    def javascript(self, script: str, env: dict, step: dict | None = None) -> bool:
        if self.reads_outputs(script):
            return False
        if self.git_objects and _JS_EXECUTES.search(script):
            return False  # a program the script runs could check the fetched objects out
        if not self.mentions(script, env) and not self.in_workspace:
            return True
        if _JS_EXECUTES.search(script) or _JS_ENV.search(script):
            return False
        if step is not None and _JS_OUTPUT.search(script):
            self.mark_outputs(step)
        return all(self.loads_safely(match.group(1).strip()) for match in _JS_LOADS.finditer(script))

    def loads_safely(self, argument: str) -> bool:
        """True when a require() or import() loads a package, or a file of the workspace that the
        artifact is not in. A computed path could be the artifact's."""
        literal = re.fullmatch(r"""(['"`])([^'"`]*)\1""", argument)
        if not literal:
            return False
        module = literal.group(2)
        if "${" in module:
            module, count = re.subn(r"^\$\{\s*process\.env\.GITHUB_WORKSPACE\s*\}/", "", module)
            if not count or "${" in module:
                return False
        elif not module.startswith("."):
            # A package (from node_modules, never apart) or a Node built-in.
            return re.fullmatch(r"[\w@/.:-]+", module) is not None and not module.startswith("/")
        place = _join("", module)
        if not place:
            return False
        return not self.holds(place) and not any(p.startswith(place.rstrip("/") + "/") for p in self.places)


def _active(name: str) -> bool:
    return name in _ACTIVE_DIRECTORIES or name in _TOOL_DOT_DIRECTORIES


def _text_value(value) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        return str(value)
    return None


def _map_strings(value, function):
    if isinstance(value, str):
        return function(value)
    if isinstance(value, dict):
        return {key: _map_strings(item, function) for key, item in value.items()}
    if isinstance(value, list):
        return [_map_strings(item, function) for item in value]
    return value


def inline(caller: dict, document: dict) -> list | None:
    """A composite action's steps as the calling step runs them: each ${{ inputs.x }} becomes
    the caller's with: value, else the input's default, else empty, as GitHub does. None when the
    action is not composite or uses an input inside a longer expression."""
    runs = document.get("runs") if isinstance(document, dict) else None
    if not isinstance(runs, dict) or str(runs.get("using", "")).casefold() != "composite" \
            or not isinstance(runs.get("steps"), list):
        return None
    values = {}
    declared = document.get("inputs") if isinstance(document.get("inputs"), dict) else {}
    for name, spec in declared.items():
        default = _text_value(spec.get("default")) if isinstance(spec, dict) else None
        if isinstance(name, str) and default is not None:
            values[name.casefold()] = default
    options = caller.get("with") if isinstance(caller.get("with"), dict) else {}
    for name, value in options.items():
        text = _text_value(value)
        if isinstance(name, str) and text is not None:
            values[name.casefold()] = text
    steps = _map_strings(runs["steps"], lambda text: _INPUT.sub(lambda m: values.get(m.group(1).casefold(), ""),
                                                                 text))
    if any(_ANY_INPUT.search(text) for text in _string_values(steps)):
        return None
    caller_id = caller.get("id") if isinstance(caller.get("id"), str) else None
    if caller_id is None and isinstance(caller.get(_CALLER), str):
        caller_id = caller[_CALLER]  # a composite inside a composite: the outermost step's id
    for step in steps:
        if isinstance(step, dict) and caller_id:
            step[_CALLER] = caller_id
    return steps


def _join(cwd: str, text: str) -> str | None:
    """text resolved against cwd, as '$RUNNER_TEMP/…', '/…' or a workspace path ('' = the workspace)."""
    base = text if text.startswith(("$RUNNER_TEMP", "/")) or not cwd else f"{cwd}/{text}"
    if ".." in base.split("/"):
        return None
    if base.startswith("$RUNNER_TEMP"):
        rest = posixpath.normpath("/" + base[len("$RUNNER_TEMP"):].lstrip("/"))
        return "$RUNNER_TEMP" + ("" if rest == "/" else rest)
    if base.startswith("/"):
        return posixpath.normpath(base)
    joined = posixpath.normpath(base)
    return "" if joined == "." else joined


_WRAPPERS = frozenset({"sudo", "env", "nohup", "timeout", "time", "command", "builtin", "nice", "stdbuf", "doas"})
_SCRIPT_FILE_FLAGS = ("-f", "--file", "--from-file")


def refs_free(walk, words, cwd, env) -> bool:
    return not any(walk.refers(word, cwd, env) or "$" in word for word in words)


def _env_values(env) -> dict:
    return {name: value for name, value in env.items() if isinstance(name, str) and isinstance(value, str)} \
        if isinstance(env, dict) else {}


def _string_values(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _string_values(item)
    elif isinstance(value, list):
        for item in value:
            yield from _string_values(item)


def _lines(script: str) -> list[str]:
    lines, pending = [], []
    for line in script.splitlines():
        if (len(line) - len(line.rstrip("\\"))) % 2:
            pending.append(line[:-1])
        else:
            lines.append(" ".join([*pending, line]) if pending else line)
            pending = []
    if pending:
        lines.append(" ".join(pending))
    return lines


_SEPARATORS = re.compile(r"\$\(|`|\)|&&|\|\||;|(?<![<>])[|&](?!>)|\bthen\b|\bdo\b")


_REDIRECTION = re.compile(r"\d*(?:<<<|<<-?|<>|<&|>&|>>|>\||<|>)(.*)")


def _commands(line: str) -> list[list[str]]:
    """The simple commands on a line, as words: command substitutions become commands of their own.
    Redirections are dropped: reading or writing a file through one runs nothing, and a shell
    that reads its script from one has no operand, which counts as running it."""
    out = []
    for part in _SEPARATORS.split(line):
        words = [w.strip("'\"") for w in re.findall(r"""(?:"[^"]*"|'[^']*'|[^\s"'])+""", part)]
        kept, skip = [], False
        for word in words:
            if skip:
                skip = False
                continue
            redirection = _REDIRECTION.fullmatch(word)
            if redirection:
                skip = not redirection.group(1)  # the target is the next word
                continue
            if word:
                kept.append(word)
        if kept:
            out.append(kept)
    return out


# Installs that fetch packages by name from a registry into a global or tool location. These
# read their configuration from the user's home, not from the working directory: npm and pnpm
# ignore a project's .npmrc in global mode, cargo install and go install pkg@version ignore the
# project's .cargo/config.toml and go.mod.
_INSTALLS = {
    ("npm", "install"): "global", ("npm", "i"): "global", ("npm", "add"): "global",
    ("pnpm", "add"): "global", ("pnpm", "install"): "global", ("pnpm", "i"): "global",
    ("yarn", "global"): "add", ("pip", "install"): "", ("pip3", "install"): "", ("pipx", "install"): "",
    ("uv", "tool"): "install", ("cargo", "install"): "", ("go", "install"): "version", ("gem", "install"): "",
}
# Options that name a local file, directory or requirements list to install from.
_LOCAL_OPTIONS = frozenset({"-r", "--requirement", "-e", "--editable", "-c", "--constraint", "-f", "--find-links",
                            "--path", "--prefix", "-C", "--dir", "--cwd", "--build-constraint", "--with-requirements"})
_PACKAGE = re.compile(r"(?:@[A-Za-z0-9][\w.-]*/)?[A-Za-z0-9][\w.+-]*(?:\[[\w,.-]+\])?")
_GO_PACKAGE = re.compile(r"[a-z0-9][\w.-]*\.[a-z]{2,}(?:/[\w.~-]+)+")


def _registry_install(words: list[str]) -> bool:
    """True for an install of packages named on the command line from a registry, such as
    npm install --global fern-api@1.2 or pip install ruff==0.6, never one of a path, a
    requirements file or the project in the working directory."""
    words = [word.strip("'\"") for word in words]
    if words[:3] in (["python", "-m", "pip"], ["python3", "-m", "pip"]):
        words = ["pip", *words[3:]]
    if len(words) < 3 or (words[0], words[1]) not in _INSTALLS:
        return False
    need, rest = _INSTALLS[(words[0], words[1])], words[2:]
    if need == "global":
        if not {"-g", "--global", "--location=global"} & set(rest):
            return False
    elif need in ("add", "install"):
        if rest[0] != need:
            return False
        rest = rest[1:]
    operands = []
    for word in rest:
        if word in _LOCAL_OPTIONS or word.split("=", 1)[0] in _LOCAL_OPTIONS:
            return False
        if word.startswith("-"):
            continue
        operands.append(word)
    if not operands:
        return False
    for word in operands:
        if words[0] == "go":
            name, at, version = word.partition("@")
            if not at or not version or not _GO_PACKAGE.fullmatch(name):
                return False  # go install of a package in the working directory builds its code
            continue
        name = re.split(r"(?<=.)@|==|~=|!=|>=|<=|>|<", word, maxsplit=1)[0]
        if not _PACKAGE.fullmatch(name) or re.search(r"(?:file|link|workspace|portal|git\+file):", word):
            return False
        version = word[len(name):]
        if re.search(r"(?:^|[@=])(?:\.|/|~)", version):
            return False  # name@./dir or name@file:… installs files from disk
    return True


def _unreadable(words: list[str]) -> bool:
    return any("$" in word for word in words)


def _first_operand(words: list[str], program: str) -> str | None:
    """The file a runner executes; None when it runs code given inline (-c, -e, -m)."""
    skip_value = {"-r", "--require", "--import", "-I", "-W", "-X"}
    index = 0
    while index < len(words):
        word = words[index]
        if word in ("-c", "-e", "--eval", "-p", "--print", "-m", "-jar", "--command", "-Command"):
            return None
        if word in skip_value:
            index += 2
            continue
        if word.startswith("-"):
            index += 1
            continue
        return word
    return "" if program in (".", "source") else ""


def _destination(program: str, words: list[str]) -> str | None:
    """Where an extractor or copier writes; None for the working directory."""
    if program in COPIERS:
        operands = [w for w in words if not w.startswith("-")]
        target = next((w.split("=", 1)[1] for w in words if w.startswith("--target-directory=")), None)
        return target or (operands[-1] if len(operands) >= 2 else None)
    flags = {"unzip": ("-d",), "tar": ("-C", "--directory"), "bsdtar": ("-C",), "7z": ("-o",), "7za": ("-o",)}
    for index, word in enumerate(words):
        for flag in flags.get(program, ()):
            if word == flag and index + 1 < len(words):
                return words[index + 1]
            if word.startswith(flag) and len(word) > len(flag):
                return word[len(flag):].lstrip("=")
    if program == "ditto":
        operands = [w for w in words if not w.startswith("-")]
        return operands[-1] if len(operands) >= 2 else None
    return None


def _checkout_own(step: dict) -> bool:
    """True when a checkout fetches this repository at its default branch or the event's commit:
    the files the analysed snapshot has."""
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    repository, ref = options.get("repository"), options.get("ref")
    if repository is not None and not (isinstance(repository, str)
                                       and (not repository.strip() or _OWN_REPOSITORY.fullmatch(repository.strip()))):
        return False
    return ref is None or isinstance(ref, str) and (not ref.strip() or _OWN_REF.fullmatch(ref.strip()) is not None)


def _checkout_path(step: dict) -> str | None:
    uses = step.get("uses") if isinstance(step.get("uses"), str) else ""
    if not uses.casefold().startswith("actions/checkout@"):
        return None
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    path = options.get("path")
    if not isinstance(path, str) or not path.strip():
        return ""
    text = path.strip().strip("./") if path.strip() not in (".", "./") else ""
    return "" if "$" in text else posixpath.normpath(text) if text else ""


def _split_arguments(text: str) -> list[str]:
    """A call's arguments, split at top-level commas."""
    parts, depth, quote, current = [], 0, None, ""
    for char in text:
        if quote:
            quote = None if char == quote else quote
        elif char in "'\"`":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth -= 1
        elif char == "," and depth == 0:
            parts.append(current.strip())
            current = ""
            continue
        current += char
    if current.strip():
        parts.append(current.strip())
    return parts


def _js_path(expression: str, variables: dict) -> str | None:
    """The path a JavaScript expression names, when it is built only from string literals,
    process.env.RUNNER_TEMP or GITHUB_WORKSPACE, path.join() and variables holding such paths."""
    expression = expression.strip().rstrip(";").strip()
    call = re.fullmatch(r"path\s*\.\s*join\s*\((.*)\)", expression, re.DOTALL)
    if call:
        parts = [_js_path(argument, variables) for argument in _split_arguments(call.group(1))]
        if not parts or any(part is None for part in parts):
            return None
        return "/".join(part.strip("/") if i else part.rstrip("/") for i, part in enumerate(parts))
    if re.fullmatch(r"process\.env\.RUNNER_TEMP", expression):
        return "$RUNNER_TEMP"
    if re.fullmatch(r"process\.env\.GITHUB_WORKSPACE", expression):
        return "${{ github.workspace }}"
    if len(expression) > 1 and expression[0] in "'\"" and expression[-1] == expression[0]:
        text = expression[1:-1]
        return None if "\\" in text else text
    if len(expression) > 1 and expression[0] == "`" and expression[-1] == "`":
        def value(match):
            inner = _js_path(match.group(1), variables)
            return inner if inner is not None else "\0"
        text = re.sub(r"\$\{([^}]*)\}", value, expression[1:-1])
        return None if "\0" in text or "\\" in text else text
    return variables.get(expression)


def _js_variables(script: str) -> dict:
    """Paths the script keeps in const, let or var names, in order of declaration."""
    variables = {}
    for match in _JS_PATH_VARIABLE.finditer(script):
        path = _js_path(match.group(2), variables)
        if path is None:
            variables.pop(match.group(1), None)  # a name reused for something unreadable
        else:
            variables[match.group(1)] = path
    return variables


def _js_extractions(script: str, variables: dict) -> tuple[str, list]:
    """The script without its readable unzip and tar calls, and those calls as (program, words).
    An extraction whose words cannot all be read stays in the script, where it counts as running
    a program."""
    found = []

    def take(match):
        words = [_js_path(argument, variables) for argument in _split_arguments(match.group(3))]
        if any(word is None for word in words):
            return match.group(0)
        found.append((match.group(2), words))
        return ""
    return _JS_EXTRACTION.sub(take, script), found


def _download_places(walk: _Walk, step: dict, kind: str, selector: str, env: dict):
    """(places, the rest of the downloading script, its working directory, the rest of a
    github-script) for the download step, or None when the artifact lands somewhere that is not
    apart."""
    uses = step.get("uses").strip().casefold() if isinstance(step.get("uses"), str) else ""
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    if uses.startswith(("actions/download-artifact@", "dawidd6/action-download-artifact@")):
        path = options.get("path")
        place = walk.normalize(path, "", env) if isinstance(path, str) and path.strip() else ""
        return ([place], [], "", None) if walk.apart(place) else None
    if uses.startswith("actions/github-script@"):
        script = options.get("script") if isinstance(options.get("script"), str) else ""
        variables = _js_variables(script)
        script, extractions = _js_extractions(script, variables)
        if _JS_OTHER_WRITES.search(script) or _JS_EXECUTES.search(script):
            return None
        targets = []
        for match in _JS_WRITE.finditer(script):
            argument = match.group(1).strip()
            if argument[:1] in "'\"`" and argument[-1:] == argument[:1] and len(argument) > 1:
                targets.append(argument[1:-1])
                continue
            target = _js_path(argument, variables)
            if target is None:
                return None  # written to a path the script computes in a way this cannot read
            targets.append(target)
        if not targets:
            return None
        places = []
        for program, words in extractions:
            destination = _destination(program, words)
            place = walk.normalize(destination, "", env) if destination is not None else ""
            if place is None or not walk.apart(place):
                return None
            places.append(place)
        for target in targets:
            target = re.sub(r"\$\{\s*process\.env\.RUNNER_TEMP\s*\}", "$RUNNER_TEMP", target)
            target = re.sub(r"\$\{\s*process\.env\.GITHUB_WORKSPACE\s*\}/?", "", target)
            if "${" in target.replace("${{", "") and not target.startswith("$RUNNER_TEMP"):
                # a name built in the script: keep only its directory
                directory = target.rsplit("/", 1)[0] if "/" in target else ""
                place = walk.normalize(directory, "", env)
                if place is None or not walk.apart(place):
                    return None
                places.append(place)
                continue
            place = walk.normalize(target, "", env)
            if place is None or not walk.apart(place, archive_file=True):
                return None
            places.append(place)
        return places, [], "", script
    run = step.get("run")
    if not isinstance(run, str):
        return None
    lines = _lines(without_comments(without_data_heredocs(run)))
    cwd = ""
    for index, line in enumerate(lines):
        commands = _commands(line)
        shown = " ".join(line.split())
        if not shown or (shown != selector and not selector.startswith(shown + " (from ")):
            for words in commands:
                while words and (words[0] in _RESERVED or _ASSIGNMENT.match(words[0])):
                    words = words[1:]
                if words and words[0] in ("cd", "pushd"):
                    target = next((w for w in words[1:] if not w.startswith("-")), "")
                    cwd = walk.normalize(target, cwd, env) if target else ""
                    if cwd is None:
                        return None
            continue
        places, last, pieces, objects = [], 0, _SEPARATORS.split(line), False
        # A command around a substitution runs after it: git checkout "$(git fetch …)" checks out.
        inert_line = not any(name in _MATERIALIZING for name, _ in git_subcommands(line))
        for number, piece in enumerate(pieces):
            for words in _commands(piece):
                program = words[0] if words else ""
                # Read from the piece's own text: quotes keep an option's value (-c "k=a b") whole.
                subcommands = [name for name, _ in git_subcommands(piece)] if program == "git" else []
                if "fetch" in subcommands and inert_line:
                    # git fetch only adds objects to the repository: nothing is a file yet.
                    objects, last = True, number
                    continue
                if program == "gh" and words[1:3] == ["run", "download"]:
                    directory = next((words[i + 1] for i, w in enumerate(words[:-1]) if w in ("-D", "--dir")), None)
                    place = walk.normalize(directory, cwd, env) if directory else cwd
                    if place is None or not walk.apart(place):
                        return None
                    places.append(place)
                    last = number
                elif program in ("curl", "wget"):
                    output = next((words[i + 1] for i, w in enumerate(words[:-1])
                                   if w in ("-o", "--output", "-O", "--output-document")), None)
                    if output is None or "|" in line:
                        return None
                    place = walk.normalize(output, cwd, env)
                    if place is None or not walk.apart(place, archive_file=True) and not walk.apart(
                            place.rsplit("/", 1)[0] if "/" in place else ""):
                        return None
                    places.append(place)
                    last = number
        if not places and not objects:
            return None
        walk.git_objects = walk.git_objects or objects
        # Commands after the download on the same line (&& unzip pr.zip && ./build.sh) run next.
        after = [piece for piece in pieces[last + 1:] if piece.strip()]
        return places, after + lines[index + 1:], cwd, None
    return None


def _download(steps: list, index: int, kind: str, selector: str, env: dict, code=None):
    """(the walk, the downloading step's environment, what _download_places() finds) for the
    download made by steps[index], with the checkouts made before it."""
    earlier = [s for s in steps[:index] if isinstance(s, dict) and _checkout_path(s) is not None]
    walk = _Walk([_checkout_path(s) for s in earlier], dict(env), code,
                 [_checkout_path(s) for s in earlier if not _checkout_own(s)])
    step = steps[index]
    step_env = {**walk.env, **_env_values(step.get("env"))}
    return walk, step_env, _download_places(walk, step, kind, selector, step_env)


def default_destination(step: dict) -> bool:
    """True when the step is a download action given no path:, which puts the artifact in the
    workspace. A path this can't read is not that: where it lands is then unknown."""
    uses = step.get("uses").strip().casefold() if isinstance(step.get("uses"), str) else ""
    options = step.get("with") if isinstance(step.get("with"), dict) else {}
    path = options.get("path")
    return uses.startswith(("actions/download-artifact@", "dawidd6/action-download-artifact@")) \
        and (path is None or (isinstance(path, str) and not path.strip()))


def lands_apart(steps: list, index: int, kind: str, selector: str, env: dict, code=None) -> bool:
    """True when the download made by steps[index] lands apart from the job's code, whatever
    later steps do with it. stays_data() asks for this and for nothing later to run it, so a
    download that is reported either does not land apart, or does and may be run afterwards."""
    return _download(steps, index, kind, selector, env, code)[2] is not None


def stays_data(steps: list, index: int, kind: str, selector: str, env: dict, code=None) -> bool:
    """True when the artifact downloaded by steps[index] lands apart from the job's code and no
    later step (or later command of the same script) can run it.

    code, when given, reads this repository: its composite actions are followed, and a directory
    it does not have is apart even inside a checkout of it. It has composite_action(path) -> the
    parsed action.yml or None, and present(path) -> True, False or None.
    """
    walk, step_env, found = _download(steps, index, kind, selector, env, code)
    step = steps[index]
    if found is None:
        return False
    places, rest, cwd, script = found
    for place in places:
        walk.add(place)
    if script is not None and not walk.javascript(script, step_env, step):
        return False  # the downloading script itself runs, loads or exports what it saved
    if rest and walk.sets_environment("\n".join(rest), step_env):
        return False
    if rest and "GITHUB_OUTPUT" in "\n".join(rest):
        walk.mark_outputs(step)
    if rest and not walk.script(rest, cwd, step_env, True):
        return False
    for later in steps[index + 1:]:
        if not isinstance(later, dict):
            continue
        checkout = _checkout_path(later)
        if checkout is not None:
            walk.checkouts.append(checkout)
            if not _checkout_own(later):
                walk.foreign.add(checkout)
            continue
        if not walk.step(later):
            return False
    return True
