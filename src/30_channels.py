# --------------------------------------------------------------------------- #
# Interactive channels (TTY / stdin)
# --------------------------------------------------------------------------- #
#
# envkeep has two kinds of caller: a person at a terminal, and a coding agent's
# local-exec shell. The agent has no terminal, so any prompt it reaches is a hang
# or an abort with nothing on stderr — which gets reported upstream as "envkeep is
# broken" when envkeep was in fact waiting for a human who was never there. Every
# prompt therefore goes through the helpers below, which fail immediately and name
# the channel that is missing instead of blocking on it.


def have_tty() -> bool:
    """True when a human could actually answer a prompt.

    `getpass` prompts on /dev/tty, so that is what we test: stdin can perfectly
    well be a pipe (the way a value *should* arrive) with a terminal still
    attached for the prompt.
    """
    if os.environ.get("ENVKEEP_NO_TTY"):        # explicit non-interactive caller
        return False
    try:
        with open("/dev/tty"):
            return True
    except OSError:
        return sys.stdin.isatty() and sys.stderr.isatty()


def die_channel(channel: str, problem: str, fix: str, code: int = 1):
    """Fail loudly, naming the link that broke.

    The whole point is the caller's next sentence: "envkeep refused because the
    TTY channel is missing" reads very differently from "envkeep is down", and
    only one of them is ever true here.
    """
    print(f"envkeep: error: {problem}", file=sys.stderr)
    print(f"envkeep: channel: {channel}", file=sys.stderr)
    print(f"envkeep: fix: {fix}", file=sys.stderr)
    sys.exit(code)


def require_tty(what: str):
    """Refuse to reach for a prompt that nothing can answer."""
    if not have_tty():
        die_channel(
            "TTY",
            f"`envkeep {what}` has to prompt for input and this process has no "
            f"terminal",
            f"run `envkeep {what}` yourself in a terminal on this Mac — an agent's "
            f"shell has no way to answer the prompt")


def pipe_hint(*argv: str) -> str:
    """The command line the caller should have used, ready to copy."""
    return "printf '%s' \"$VALUE\" | envkeep " + " ".join(shlex.quote(a) for a in argv)


def read_secret_value(cmd: str, label: str, hint: str,
                      argv_value: str | None, piped: str | None) -> str:
    """Obtain a secret value without routing it through argv.

    Shared by every command that stores secret material — `set` and `field`
    alike, because a password parked in a field is no less a password.

    Precedence: an explicit argv value (still accepted, loudly discouraged) →
    stdin whenever stdin is a pipe or a file → a hidden prompt when a terminal is
    attached. There is deliberately no fourth case: with neither stdin nor a
    terminal we refuse, rather than prompt at something that will never answer.
    """
    if argv_value is not None:
        info("warning: the value was passed as a command-line argument. argv is "
             "readable by every process on this Mac (`ps`), and agent harnesses "
             "log the command lines they run — so the value is already exposed "
             "before envkeep sees it. Pipe it in instead:\n"
             f"  {hint}")
        return argv_value

    if piped is not None:
        if piped == "":
            die_channel(
                "stdin",
                "no value to store: stdin is not a terminal and had nothing on it",
                f"pipe the value in — {hint} — or run the command in a terminal "
                f"to be prompted for it")
        # One trailing newline is the shell's (`echo`, a heredoc), not part of the
        # secret. `printf '%s'` and a piped `envkeep get` both send none.
        if piped.endswith("\n"):
            piped = piped[:-1]
            if piped.endswith("\r"):
                piped = piped[:-1]
        return piped

    require_tty(cmd)
    return getpass.getpass(f"Value for {label}: ")


def load_config() -> dict:
    if not CONFIG_FILE.exists():
        return {}
    return json.loads(CONFIG_FILE.read_text())


def save_config(cfg: dict):
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    try:
        CONFIG_DIR.chmod(0o700)          # owner-only access to keys/config/log
    except OSError:
        pass
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2))
    CONFIG_FILE.chmod(0o600)


def bundle_path() -> str:
    """Set when envkeep is reading a machine bundle instead of a vault."""
    return os.environ.get("ENVKEEP_BUNDLE", "").strip()


def require_config() -> dict:
    if bundle_path():
        # A sandbox or CI job: no config, no key file, no vault. Just one
        # project's secrets in a bundle, and the machine key that opens it.
        return {"bundle": bundle_path(), "log": False, "cache": "none"}
    cfg = load_config()
    if not cfg.get("vault_dir"):
        die("not initialised. Run `envkeep init` first.")
    return cfg


def vault_dir(cfg: dict) -> Path:
    return Path(cfg["vault_dir"]).expanduser()


def vault_file(cfg: dict) -> Path:
    return vault_dir(cfg) / "vault.age"


def recipients_file(cfg: dict) -> Path:
    return vault_dir(cfg) / "recipients.txt"


def lock_file(cfg: dict) -> Path:
    return vault_dir(cfg) / ".envkeep.lock"


@contextlib.contextmanager
def vault_lock(cfg: dict, timeout: float = 10.0):
    """Hold an exclusive lock for a whole read-modify-write of the vault.

    Every mutation decrypts, edits in memory, then re-encrypts the entire file.
    Without this, two writers racing (the GUI and the CLI, or two agent shells)
    both read the same starting state and the second one to finish silently
    discards the first one's change.
    """
    d = vault_dir(cfg)
    if not d.exists():                      # nothing to protect yet (pre-`init`)
        yield
        return
    path = lock_file(cfg)
    fh = open(path, "w")
    try:
        deadline = time.time() + timeout
        while True:
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except OSError:
                if time.time() >= deadline:
                    raise Busy(
                        f"the vault is busy — another envkeep is writing to it "
                        f"(waited {timeout:g}s). Retry in a moment; if nothing "
                        f"else is running, remove {path}.")
                time.sleep(0.1)
        yield
    finally:
        fh.close()                          # closing releases the flock


def mutating(fn):
    """Run a command with the vault lock held for its whole duration."""
    @functools.wraps(fn)
    def wrapper(args):
        if bundle_path():
            die("a machine bundle is read-only. Change secrets on the machine "
                "that holds the vault.")
        cfg = load_config()
        if not cfg.get("vault_dir"):        # not set up yet — require_config reports it
            return fn(args)
        with vault_lock(cfg):
            return fn(args)
    return wrapper


