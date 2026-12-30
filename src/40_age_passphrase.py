# --------------------------------------------------------------------------- #
# age encryption helpers
# --------------------------------------------------------------------------- #

# --------------------------------------------------------------------------- #
# Passphrase protection of the identity key (age scrypt, authenticated)
# --------------------------------------------------------------------------- #
#
# The key file is encrypted with `age -p`: scrypt for the passphrase, and an
# authenticated cipher, so a wrong passphrase or a tampered file is an error
# rather than garbage. It is a standard age file — `age -d identity.enc` opens
# it by hand if envkeep itself is ever unavailable.
#
# `age` only reads a passphrase from a terminal. The GUI has none, so the
# passphrase is answered through a pseudo-terminal by a short-lived helper
# process (`envkeep _age-pass`). The helper exists because a pty needs fork(),
# and forking the multi-threaded GUI server directly is not safe.
#
# Installs protected before this scheme used `openssl enc -aes-256-cbc`, which
# has no integrity check. Those files still unlock, and are rewritten in the
# new format the first time they do.

MIN_PASSPHRASE = 8
_LEGACY_MAGIC = b"Salted__"                   # openssl enc header


def key_protected(cfg: dict) -> bool:
    return bool(cfg.get("key_protected"))


def check_passphrase(passphrase: str) -> str | None:
    """Why this passphrase can't be used, or None when it can."""
    if len(passphrase) < MIN_PASSPHRASE:
        return f"passphrase too short (minimum {MIN_PASSPHRASE} characters)"
    if "\n" in passphrase or "\r" in passphrase:
        return "passphrase can't contain a line break"
    return None


def _age_pass_child(argv: list) -> int:
    """`envkeep _age-pass N ARGS…` — run `age ARGS…` on a pty and answer its
    passphrase prompt N times with the passphrase read from stdin."""
    import pty
    import select
    answers, args = int(argv[0]), argv[1:]
    passphrase = sys.stdin.buffer.read().rstrip(b"\n")
    os.umask(0o077)                           # whatever age writes is private
    pid, fd = pty.fork()
    if pid == 0:
        try:
            os.execvp("age", ["age", *args])
        finally:
            os._exit(127)
    seen, sent, deadline = b"", 0, time.time() + 120
    while time.time() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.5)
        if not ready:
            continue
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            break                             # child closed the terminal
        if not chunk:
            break
        seen += chunk
        # answer once per prompt, and only when age is actually waiting on it
        while (sent < answers and seen.lower().count(b"passphrase") > sent
               and seen.rstrip().endswith(b":")):
            os.write(fd, passphrase + b"\n")
            sent += 1
    else:
        os.kill(pid, 9)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status)


def _age_pass(args: list, passphrase: str, answers: int) -> bool:
    out = subprocess.run(
        [sys.executable, os.path.abspath(__file__), "_age-pass", str(answers), *args],
        input=passphrase.encode(), capture_output=True)
    return out.returncode == 0


def _is_legacy_enc(path: Path) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(_LEGACY_MAGIC)) == _LEGACY_MAGIC
    except OSError:
        return False


def encrypt_identity(passphrase: str, src: Path | None = None) -> bool:
    """Write identity.enc from a plaintext identity, atomically."""
    need("age")
    src = src or IDENTITY_FILE
    tmp = ENC_IDENTITY.with_name(ENC_IDENTITY.name + ".new")
    tmp.unlink(missing_ok=True)
    ok = _age_pass(["-p", "-a", "-o", str(tmp), str(src)], passphrase, answers=2)
    if ok and tmp.exists() and tmp.stat().st_size:
        tmp.chmod(0o600)
        tmp.replace(ENC_IDENTITY)
        return True
    tmp.unlink(missing_ok=True)
    return False


def decrypt_identity(passphrase: str, dest: Path) -> bool:
    """Decrypt identity.enc to `dest` (0600). False on a wrong passphrase.

    The plaintext lands under a temporary name first, so a failed attempt can
    never leave a half-written or empty key where a good one is expected.
    """
    # per-process name: two agents unlocking at once must not share a temp file
    tmp = dest.with_name(f"{dest.name}.{os.getpid()}.new")
    tmp.unlink(missing_ok=True)
    legacy = _is_legacy_enc(ENC_IDENTITY)
    if legacy:
        out = subprocess.run(
            ["openssl", "enc", "-d", "-aes-256-cbc", "-pbkdf2", "-iter", "200000",
             "-in", str(ENC_IDENTITY), "-out", str(tmp), "-pass", "stdin"],
            input=(passphrase + "\n").encode(), capture_output=True)
        ok = out.returncode == 0
    else:
        need("age")
        ok = _age_pass(["-d", "-o", str(tmp), str(ENC_IDENTITY)], passphrase, answers=1)
    # CBC has no integrity check: a wrong passphrase can "succeed" with garbage
    try:
        ok = ok and tmp.read_text().lstrip().startswith(("#", "AGE-SECRET-KEY-"))
    except (OSError, UnicodeDecodeError):
        ok = False
    if not ok:
        tmp.unlink(missing_ok=True)
        return False
    tmp.chmod(0o600)
    tmp.replace(dest)
    if legacy:                                # upgrade the file while we can
        encrypt_identity(passphrase, src=dest)
    return True


def protect_key(cfg: dict, passphrase: str):
    """Encrypt the identity at rest. Raises ValueError with the reason on failure."""
    if key_protected(cfg):
        raise ValueError("vault key is already passphrase-protected")
    if not IDENTITY_FILE.exists():
        raise ValueError("no identity key found — run `envkeep init` first")
    problem = check_passphrase(passphrase)
    if problem:
        raise ValueError(problem)
    if not encrypt_identity(passphrase):
        raise ValueError("could not encrypt the key (is `age` installed?)")
    # prove the new file opens before the only plaintext copy is deleted
    if not start_session(cfg, passphrase):
        ENC_IDENTITY.unlink(missing_ok=True)
        raise ValueError("the encrypted key did not read back — nothing was changed")
    IDENTITY_FILE.unlink()
    cfg["key_protected"] = True
    save_config(cfg)


def unprotect_key(cfg: dict, passphrase: str):
    """Store the identity unencrypted again. Raises ValueError on failure."""
    if not key_protected(cfg):
        raise ValueError("vault key is not passphrase-protected")
    if not decrypt_identity(passphrase, IDENTITY_FILE):
        raise ValueError("wrong passphrase")
    ENC_IDENTITY.unlink(missing_ok=True)
    cfg["key_protected"] = False
    cfg.pop("auto_unlock", None)
    save_config(cfg)
    clear_session()
    kc_delete("passphrase", UNLOCK_KC_SERVICE)
    MANUAL_LOCK.unlink(missing_ok=True)


# Unlocking without a person
# --------------------------
# A passphrase protects the key file wherever a copy of it ends up — a stolen
# disk image, the offsite backup. It should not also mean an agent stalls every
# few minutes waiting for someone to type. With auto-unlock on, the passphrase
# is kept in the login Keychain and envkeep opens the key by itself. The
# Keychain is locked when the Mac is locked or logged out, so what this trades
# away is only protection against software already running as you — which can
# call `envkeep get` anyway.
#
# Pressing Lock is still a person saying "stop": it leaves a marker that turns
# automatic unlocking off until someone unlocks with the passphrase again.

def auto_unlock_on(cfg: dict) -> bool:
    return bool(cfg.get("auto_unlock")) and key_protected(cfg)


def set_auto_unlock(cfg: dict, on: bool, passphrase: str = ""):
    """Turn automatic unlocking on (the passphrase is checked first) or off."""
    if not on:
        cfg.pop("auto_unlock", None)
        save_config(cfg)
        kc_delete("passphrase", UNLOCK_KC_SERVICE)
        return
    if not key_protected(cfg):
        raise ValueError("the key has no passphrase, so there is nothing to unlock")
    if not start_session(cfg, passphrase):
        raise ValueError("wrong passphrase")
    kc_set("passphrase", passphrase, UNLOCK_KC_SERVICE)
    if kc_get("passphrase", UNLOCK_KC_SERVICE) != passphrase:
        raise ValueError("could not store the passphrase in the Keychain")
    cfg["auto_unlock"] = True
    save_config(cfg)
    MANUAL_LOCK.unlink(missing_ok=True)


def try_auto_unlock(cfg: dict) -> bool:
    if not auto_unlock_on(cfg) or MANUAL_LOCK.exists():
        return False
    passphrase = kc_get("passphrase", UNLOCK_KC_SERVICE)
    if not passphrase or not start_session(cfg, passphrase):
        return False
    log_access(cfg, "unlock", "automatic")
    return True


def manual_lock(cfg: dict):
    """Lock on purpose: close the session and hold automatic unlocking off."""
    clear_session()
    if key_protected(cfg):
        try:
            MANUAL_LOCK.write_text(now_iso())
        except OSError:
            pass


def session_valid() -> bool:
    if not SESSION_ID.exists():
        return False
    try:
        if time.time() > float(SESSION_EXP.read_text()):
            clear_session()
            return False
    except Exception:
        return False
    return True


def clear_session():
    for p in (SESSION_ID, SESSION_EXP):
        try:
            p.unlink()
        except OSError:
            pass


def start_session(cfg: dict, passphrase: str) -> bool:
    if not decrypt_identity(passphrase, SESSION_ID):
        clear_session()
        return False
    SESSION_EXP.write_text(str(time.time() + cfg.get("unlock_minutes", 15) * 60))
    return True


def active_identity(cfg: dict) -> Path:
    """Path to a usable plaintext identity, or raise Locked if protected & locked."""
    if not key_protected(cfg):
        return IDENTITY_FILE
    if session_valid() or try_auto_unlock(cfg):
        return SESSION_ID
    raise Locked()


def age_pubkey() -> str:
    """Derive our public key from the (possibly session) identity file."""
    need("age-keygen")
    idf = active_identity(load_config())
    out = subprocess.run(
        ["age-keygen", "-y", str(idf)],
        capture_output=True, text=True,
    )
    if out.returncode != 0:
        die(f"could not read public key from identity: {out.stderr.strip()}")
    return out.stdout.strip()


def read_recipients(cfg: dict) -> list[str]:
    rf = recipients_file(cfg)
    if not rf.exists():
        return []
    keys = []
    for line in rf.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        # allow "alias = age1..." or bare "age1..."
        key = line.split("=")[-1].strip()
        if key.startswith("age1"):
            keys.append(key)
    return keys


def read_members(cfg: dict) -> list[dict]:
    """Recipients as [{alias, key}] for the GUI (alias optional)."""
    rf = recipients_file(cfg)
    if not rf.exists():
        return []
    out = []
    for line in rf.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            alias, key = line.split("=", 1)
            alias, key = alias.strip(), key.strip()
        else:
            alias, key = "", line.strip()
        if key.startswith("age1"):
            out.append({"alias": alias, "key": key})
    return out


BUNDLE_HEAD = b"-----BEGIN AGE ENCRYPTED FILE-----"


def bundle_fetch_id(machine_key: str) -> str:
    """The name a machine's bundle is published under. It is derived from the
    machine's key, so the machine can work it out and nobody else can guess
    it; it says nothing about the key."""
    return hashlib.sha256(b"envkeep bundle\n" + machine_key.strip().encode()).hexdigest()[:40]


def machine_key_text() -> str:
    key = os.environ.get("ENVKEEP_MACHINE_KEY", "").strip()
    key_file = os.environ.get("ENVKEEP_MACHINE_KEY_FILE", "").strip()
    if not key and key_file:
        try:
            text = Path(key_file).expanduser().read_text()
        except OSError as e:
            die(f"cannot read the machine key file ({e}).")
        key = next((ln.strip() for ln in text.splitlines()
                    if ln.strip().startswith("AGE-SECRET-KEY-")), "")
    if not key:
        die("this is a machine bundle: put its key in ENVKEEP_MACHINE_KEY, or the "
            "path to it in ENVKEEP_MACHINE_KEY_FILE.")
    return key


def is_url(where: str) -> bool:
    return where.lower().startswith(("https://", "http://"))


def bundle_cache_file(fetch_id: str) -> Path:
    base = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache"))
    return base / APP / f"{fetch_id}.age"


def fetch_bundle(url: str, key: str) -> bytes:
    """Download this machine's bundle. `url` is where bundles are published;
    the file name comes from the machine's key. What comes back is ciphertext.
    The last good copy is kept, and used if the network is down."""
    import urllib.error
    import urllib.parse
    import urllib.request
    u = urllib.parse.urlsplit(url)
    if u.scheme != "https" and u.hostname not in ("localhost", "127.0.0.1", "::1"):
        die("a bundle is only fetched over https.")
    fid = bundle_fetch_id(key)
    full = url if u.path.endswith(".age") else url.rstrip("/") + f"/{fid}.age"
    cache = bundle_cache_file(fid)
    try:
        req = urllib.request.Request(full, headers={"User-Agent": f"envkeep/{__version__}"})
        with urllib.request.urlopen(req, timeout=20) as resp:
            blob = resp.read(20_000_000)
        if not blob.startswith(BUNDLE_HEAD):
            raise ValueError("what came back is not a bundle")
    except (urllib.error.URLError, OSError, ValueError) as e:
        why = getattr(e, "reason", None) or e
        if isinstance(e, urllib.error.HTTPError) and e.code in (403, 404):
            why = ("there is no bundle for this key there — check the URL, and that "
                   "the machine still exists (`envkeep machine list`)")
        elif cache.is_file():
            info(f"envkeep: could not fetch the bundle ({why}); using the copy from "
                 f"{datetime.fromtimestamp(cache.stat().st_mtime):%Y-%m-%d %H:%M}.")
            return cache.read_bytes()
        die(f"could not fetch the bundle: {why}")
    try:
        cache.parent.mkdir(parents=True, exist_ok=True)
        tmp = cache.with_name(f".{cache.name}.{os.getpid()}")
        tmp.write_bytes(blob)
        tmp.chmod(0o600)
        tmp.replace(cache)
    except OSError:
        pass                                  # a cache is a convenience
    return blob


def decrypt_bundle(path: str) -> dict:
    """Open a machine bundle with the key in ENVKEEP_MACHINE_KEY(_FILE).
    ENVKEEP_BUNDLE is a file, or the https address bundles are published at."""
    need("age")
    key = machine_key_text()
    if is_url(path):
        blob = fetch_bundle(path, key)
    else:
        f = Path(path).expanduser()
        if not f.is_file():
            die(f"no bundle at {f} (ENVKEEP_BUNDLE).")
        blob = f.read_bytes()
    tmpdir = tempfile.mkdtemp(prefix="envkeep-")
    try:
        kf = Path(tmpdir) / "key"
        fd = os.open(str(kf), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(key + "\n")
        out = subprocess.run(["age", "-d", "-i", str(kf)], input=blob, capture_output=True)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    if out.returncode != 0:
        die(f"the machine key does not open this bundle ({out.stderr.decode().strip()})")
    try:
        data = json.loads(out.stdout.decode())
    except json.JSONDecodeError:
        die("the bundle decrypted but is not valid JSON.")
    data.setdefault("secrets", {})
    return data


def decrypt_vault(cfg: dict) -> dict:
    """Return the decrypted vault as {"secrets": {NAME: VALUE}}."""
    if cfg.get("bundle"):
        return decrypt_bundle(cfg["bundle"])
    vf = vault_file(cfg)
    if not vf.exists():
        return {"secrets": {}}
    need("age")
    idf = active_identity(cfg)            # raises Locked if protected & not unlocked
    if not idf.exists():
        die("no identity key found. Run `envkeep init`.")
    out = subprocess.run(
        ["age", "-d", "-i", str(idf), str(vf)],
        capture_output=True,
    )
    if out.returncode != 0:
        die("failed to decrypt vault. Are you a recipient? "
            f"({out.stderr.decode().strip()})")
    try:
        data = json.loads(out.stdout.decode() or "{}")
    except json.JSONDecodeError:
        die("vault decrypted but is not valid JSON.")
    data.setdefault("secrets", {})
    return data


MACHINE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,40}$")


def machines_dir(cfg: dict) -> Path:
    return vault_dir(cfg) / "machines"


def write_machine_bundles(cfg: dict, data: dict):
    """Rewrite every machine's bundle from the vault that was just saved.

    A bundle holds only the projects that machine was given, encrypted to that
    machine's key alone. It is ciphertext, so it travels the way the vault
    does: in the vault's git repo, or copied by hand.
    """
    machines = data.get("machines") or {}
    folder = machines_dir(cfg)
    if not machines and not folder.is_dir():
        return
    folder.mkdir(exist_ok=True)
    for name, m in machines.items():
        subset = {}
        for n, entry in data["secrets"].items():
            if any(under_prefix(n, proj) for proj in m.get("projects", [])):
                if isinstance(entry, dict):          # current values only
                    entry = {k: v for k, v in entry.items() if k != "history"}
                subset[n] = entry
        payload = json.dumps({"machine": name, "projects": m.get("projects", []),
                              "written": now_iso(), "secrets": subset}, indent=2)
        tmp = folder / f".{name}.{os.getpid()}.tmp"
        try:
            proc = subprocess.run(["age", "-e", "-a", "-r", m["pubkey"], "-o", str(tmp)],
                                  input=payload.encode(), capture_output=True)
            if proc.returncode != 0:
                info(f"warning: could not write the bundle for machine '{name}': "
                     f"{proc.stderr.decode().strip()}")
                continue
            tmp.replace(folder / f"{name}.age")
        finally:
            tmp.unlink(missing_ok=True)
    for f in folder.glob("*.age"):                   # machines that were removed
        if f.stem not in machines:
            f.unlink()
    # Which published name belongs to which machine, for the uploader. The
    # names are not secret from anyone who can already read this folder.
    index = {name: m["fetch"] for name, m in machines.items() if m.get("fetch")}
    (folder / "index.json").write_text(json.dumps(index, indent=2, sort_keys=True) + "\n")


def encrypt_vault(cfg: dict, data: dict):
    """Encrypt `data` to every recipient and write vault.age atomically."""
    if cfg.get("bundle"):
        die("a machine bundle is read-only. Change secrets on the machine that "
            "holds the vault.")
    need("age")
    recips = read_recipients(cfg)
    if not recips:
        die("no recipients in recipients.txt — run `envkeep init` or "
            "`envkeep add-member`.")
    args = ["age", "-e"]
    for r in recips:
        args += ["-r", r]
    vf = vault_file(cfg)
    # a unique temp name: a fixed one is itself a race between two writers
    fd, tmp_name = tempfile.mkstemp(dir=str(vf.parent), prefix=".vault-", suffix=".age")
    os.close(fd)
    tmp = Path(tmp_name)
    args += ["-o", str(tmp)]
    try:
        proc = subprocess.run(args, input=json.dumps(data, indent=2).encode(),
                              capture_output=True)
        if proc.returncode != 0:
            die(f"encryption failed: {proc.stderr.decode().strip()}")
        verify_vault_readable(cfg, tmp, len(data.get("secrets", {})))
        with open(tmp, "rb") as fh:          # durable before it becomes the vault
            os.fsync(fh.fileno())
        tmp.replace(vf)
        dirfd = os.open(str(vf.parent), os.O_RDONLY)
        try:
            os.fsync(dirfd)                  # make the rename itself durable
        finally:
            os.close(dirfd)
    finally:
        tmp.unlink(missing_ok=True)          # no-op once the rename succeeded
    write_machine_bundles(cfg, data)


def verify_vault_readable(cfg: dict, path: Path, expect: int):
    """Confirm the freshly encrypted vault can still be read back with our own
    key, before it replaces the good one.

    A recipients.txt that no longer lists you encrypts fine and fails silently —
    you only discover it on the next read, by which point the readable copy is
    gone. Checking here turns permanent lockout into a refused write.
    """
    try:
        idf = active_identity(cfg)
    except Locked:
        return                               # key locked: nothing to verify with
    if not idf.exists():
        return
    out = subprocess.run(["age", "-d", "-i", str(idf), str(path)], capture_output=True)
    if out.returncode != 0:
        die("refusing to write: the new vault cannot be decrypted with your own "
            f"key ({out.stderr.decode().strip()}). Check recipients.txt — your "
            "public key must be listed. The existing vault is untouched.")
    try:
        got = len(json.loads(out.stdout.decode() or "{}").get("secrets", {}))
    except json.JSONDecodeError:
        die("refusing to write: the new vault did not round-trip to valid JSON. "
            "The existing vault is untouched.")
    if got != expect:
        die(f"refusing to write: the new vault holds {got} secret(s), expected "
            f"{expect}. The existing vault is untouched.")


