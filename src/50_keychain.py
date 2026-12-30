# --------------------------------------------------------------------------- #
# macOS Keychain helpers (local cache)
# --------------------------------------------------------------------------- #

def vault_digest(cfg: dict) -> str:
    """Fingerprint of the encrypted vault as it is on disk right now."""
    vf = vault_file(cfg)
    if not vf.exists():
        return ""
    return hashlib.sha256(vf.read_bytes()).hexdigest()


def cache_fresh(cfg: dict) -> bool:
    """True when the Keychain cache reflects the vault currently on disk.

    The cache is written from one particular vault. If the file changes behind
    our back — a `git pull`, a teammate's rotation, an edit from the app — the
    cached copies are silently out of date, and a plain `get` would keep
    serving the old value indefinitely. Comparing digests catches that.
    """
    try:
        return CACHE_STAMP.read_text().strip() == vault_digest(cfg)
    except OSError:
        return False


def cache_stamp_write(cfg: dict):
    """Record that the cache now matches the vault on disk."""
    try:
        CACHE_STAMP.write_text(vault_digest(cfg) + "\n")
        CACHE_STAMP.chmod(0o600)
    except OSError:
        pass


def cache_stamp_clear():
    CACHE_STAMP.unlink(missing_ok=True)
    CACHE_INDEX.unlink(missing_ok=True)


def cache_index_read() -> list:
    """Names currently held in the Keychain cache.

    The Keychain cannot be enumerated per service, so envkeep tracks what it
    cached. Without this a secret deleted from the vault would keep answering
    from a leftover Keychain entry. Names only — the same thing already written
    to the access log — never values.
    """
    try:
        return [l for l in CACHE_INDEX.read_text().splitlines() if l]
    except OSError:
        return []


def cache_index_write(names):
    try:
        CACHE_INDEX.write_text("\n".join(sorted(set(names))) + "\n")
        CACHE_INDEX.chmod(0o600)
    except OSError:
        pass


def cache_index_add(name: str):
    cache_index_write(cache_index_read() + [name])


def cache_index_drop(name: str):
    cache_index_write([n for n in cache_index_read() if n != name])


KC_B64 = "b64:"          # marks a value stored in the encoded form below


def kc_set(name: str, value: str, service: str | None = None):
    """Cache one value in the Keychain.

    The value goes in on stdin — `security` asks for it twice when -w is last
    — instead of as an argv element, where any local process could read it out
    of `ps`. It is base64'd first because that prompt is line-based: encoding is
    what keeps multi-line secrets (PEM keys, service-account JSON) and values
    with edge whitespace byte-identical through the round trip.
    """
    if not HAVE_KEYCHAIN:
        return
    blob = KC_B64 + base64.b64encode(value.encode()).decode()
    subprocess.run(
        ["security", "add-generic-password", "-U",
         "-s", service or KEYCHAIN_SERVICE, "-a", name,
         "-j", "Managed by `envkeep` CLI", "-w"],
        input=(blob + "\n") * 2, text=True, capture_output=True,
        # In a terminal, `security` ignores stdin and asks the terminal instead
        # ("password data for new item:"). Its own session has no terminal to ask.
        start_new_session=True,
    )


def kc_get(name: str, service: str | None = None) -> str | None:
    if not HAVE_KEYCHAIN:
        return None
    out = subprocess.run(
        ["security", "find-generic-password",
         "-s", service or KEYCHAIN_SERVICE, "-a", name, "-w"],
        capture_output=True, text=True,
    )
    if out.returncode != 0:
        return None
    raw = out.stdout[:-1] if out.stdout.endswith("\n") else out.stdout
    if raw.startswith(KC_B64):
        try:
            return base64.b64decode(raw[len(KC_B64):]).decode()
        except Exception:
            return None                # corrupt cache entry — fall back to the vault
    return raw                         # entry cached by an older envkeep


def kc_delete(name: str, service: str | None = None) -> bool:
    if not HAVE_KEYCHAIN:
        return False
    out = subprocess.run(
        ["security", "delete-generic-password",
         "-s", service or KEYCHAIN_SERVICE, "-a", name],
        capture_output=True,
    )
    return out.returncode == 0


