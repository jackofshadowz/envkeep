# --------------------------------------------------------------------------- #
# Paths & config
# --------------------------------------------------------------------------- #

APP = "envkeep"
# macOS Keychain "service" namespace (overridable so tests never touch real entries)
KEYCHAIN_SERVICE = os.environ.get("ENVKEEP_KEYCHAIN_SERVICE", "envkeep")
_CFG_BASE = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
CONFIG_DIR = _CFG_BASE / APP
# Backward compatibility: keep working for pre-rename ("env-secrets") installs.
_LEGACY_DIR = _CFG_BASE / "env-secrets"
if not CONFIG_DIR.exists() and _LEGACY_DIR.exists():
    CONFIG_DIR = _LEGACY_DIR
CONFIG_FILE = CONFIG_DIR / "config.json"
IDENTITY_FILE = CONFIG_DIR / "identity.txt"   # YOUR age private key (chmod 600)
ACCESS_LOG = CONFIG_DIR / "access.log"        # append-only audit trail (names, not values)
ENC_IDENTITY = CONFIG_DIR / "identity.enc"    # passphrase-encrypted identity (when protected)
SESSION_ID = CONFIG_DIR / ".session-identity" # decrypted identity for the unlocked window
SESSION_EXP = CONFIG_DIR / ".session-exp"     # epoch when the unlock window ends
CACHE_STAMP = CONFIG_DIR / ".cache-stamp"     # vault digest the Keychain cache reflects
CACHE_INDEX = CONFIG_DIR / ".cache-index"     # names currently cached (names only)
MANUAL_LOCK = CONFIG_DIR / ".manual-lock"     # you pressed Lock: no automatic unlock
SYNC_STATE = CONFIG_DIR / ".sync-state"       # outcome of the last git commit/push
BACKUP_STATE = CONFIG_DIR / ".backup-state"   # outcome of the last offsite backup
BACKUP_LOCK = CONFIG_DIR / ".backup.lock"     # one background backup at a time
BUNDLE_STATE = CONFIG_DIR / ".bundle-state"   # machine bundles already uploaded
UNLOCK_KC_SERVICE = KEYCHAIN_SERVICE + "-unlock"
# The Keychain is a macOS thing. Elsewhere (Linux CI, a sandbox) the cache and
# the remembered passphrase simply are not available; everything else works.
HAVE_KEYCHAIN = shutil.which("security") is not None

HISTORY_KEEP = 5            # previous values kept per secret
TRASH_DAYS = 30             # how long a deleted secret can be brought back
LOG_MAX_BYTES = 5_000_000   # access.log is rolled over past this size


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def read_state(path: Path) -> dict:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return {}


def write_state(path: Path, state: dict):
    """Small status files, written whole and atomically. Never fatal."""
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(f"{path.name}.{os.getpid()}")
        tmp.write_text(json.dumps(state))
        tmp.chmod(0o600)
        tmp.replace(path)
    except OSError:
        pass


class Busy(Exception):
    """Another envkeep process holds the vault write lock."""


class Locked(Exception):
    """Raised when the vault key is passphrase-protected and not unlocked."""


class Die(SystemExit):
    """A fatal error. Exits the CLI with `code`; the GUI server catches it and
    reports `msg` to the page instead of dropping the connection."""

    def __init__(self, msg: str, code: int = 1):
        super().__init__(code)
        self.msg = msg


def cache_enabled(cfg: dict) -> bool:
    """Whether decrypted values are cached in the Keychain. Off = decrypt-on-demand."""
    return cfg.get("cache", "none") == "keychain"


def maybe_autolock(cfg: dict):
    """When caching, purge cached values after `autolock` minutes of inactivity."""
    if not cache_enabled(cfg):
        return
    mins = cfg.get("autolock", 15)
    touch = CONFIG_DIR / ".cache_touch"
    now = time.time()
    if mins:
        try:
            last = float(touch.read_text())
        except Exception:
            last = 0.0
        if last and (now - last) > mins * 60:
            try:
                data = decrypt_vault(cfg)
                n = sum(1 for name in data["secrets"] if kc_delete(name))
                log_access(cfg, "autolock", f"idle>{mins}m ({n})")
            except SystemExit:
                pass
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        touch.write_text(str(now))
    except Exception:
        pass


AGENT_NAMES = ("claude", "codex", "cursor", "gemini", "aider", "opencode", "grok",
               "antigravity", "goose", "amp", "cline", "windsurf", "copilot")
AGENT_ENV = (("CLAUDECODE", "claude"), ("CLAUDE_CODE_ENTRYPOINT", "claude"),
             ("CURSOR_AGENT", "cursor"), ("CODEX_SANDBOX", "codex"),
             ("GEMINI_CLI", "gemini"), ("OPENCODE", "opencode"))
# programs that only carry a command along; the caller is whoever started them
PASS_THROUGH = {"sh", "bash", "zsh", "fish", "dash", "ksh", "env", "sudo", "login",
                "timeout", "nohup", "xargs", "make", "python", "python3", "node",
                "npm", "npx", "pnpm", "yarn", "bun", "envkeep", "tmux", "screen"}


def _ancestors() -> list:
    """Names of the processes above this one, nearest first."""
    try:
        out = subprocess.run(["ps", "-axo", "pid=,ppid=,comm="], capture_output=True,
                             text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    table = {}
    for line in out.splitlines():
        bits = line.split(None, 2)
        if len(bits) == 3 and bits[0].isdigit() and bits[1].isdigit():
            table[int(bits[0])] = (int(bits[1]), os.path.basename(bits[2].strip()))
    names, pid = [], os.getppid()
    for _ in range(25):
        if pid not in table or pid <= 1:
            break
        pid, name = table[pid][0], table[pid][1]
        names.append(name.lstrip("-"))
    return names


@functools.lru_cache(maxsize=1)
def caller() -> str:
    """Who is asking, for the access log: "claude in ~/code/storefront".

    With agents reading freely, "the CLI read X" says very little. This names
    the program that ran envkeep and the folder it ran in. It is a label for
    the person reading the log, not a security boundary: set ENVKEEP_AGENT to
    name a caller explicitly.
    """
    who = os.environ.get("ENVKEEP_AGENT", "").strip()
    if not who:
        chain = _ancestors()
        low = [n.lower() for n in chain]
        who = next((a for n in low for a in AGENT_NAMES if a in n), "")
        if not who:
            who = next((label for var, label in AGENT_ENV if os.environ.get(var)), "")
        if not who:
            who = next((n for n in chain if n.lower().split(".")[0] not in PASS_THROUGH
                        and not n.lower().startswith("python")), "") or "shell"
    try:
        cwd = os.getcwd()
    except OSError:
        cwd = "?"
    home = str(Path.home())
    if cwd == home or cwd.startswith(home + os.sep):
        cwd = "~" + cwd[len(home):]
    return re.sub(r"[\t\r\n]+", " ", f"{who} in {cwd}")[:160]


def log_access(cfg: dict, action: str, name: str = "", source: str = "cli"):
    """Append one audit line. Records the secret NAME and action — never the value."""
    if not cfg.get("log", True):
        return
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        ts = datetime.now().astimezone().isoformat(timespec="seconds")
        # keep one previous file rather than growing without limit
        if ACCESS_LOG.exists() and ACCESS_LOG.stat().st_size > LOG_MAX_BYTES:
            ACCESS_LOG.replace(ACCESS_LOG.with_name(ACCESS_LOG.name + ".1"))
        with ACCESS_LOG.open("a") as f:
            who = "the app" if source == "gui" else caller()
            f.write(f"{ts}\t{source}\t{action}\t{name}\t{who}\n")
        ACCESS_LOG.chmod(0o600)
    except Exception:
        pass


