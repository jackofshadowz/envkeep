# --------------------------------------------------------------------------- #
# Name lookup — forgiving about how a name is typed
# --------------------------------------------------------------------------- #

SEP_RE = re.compile(r"[\s/._-]+")        # for matching: every separator is equal
PATH_SEP_RE = re.compile(r"[\s/]+")      # for folders: only these nest a name


def name_parts(name: str) -> list:
    """Split a name into its components on any separator: space, / . _ or -."""
    return [p for p in SEP_RE.split((name or "").strip()) if p]


def path_parts(name: str) -> list:
    """Split a name into folder components. Only '/' and spaces nest, so
    'app/DB_URL' is ['app', 'DB_URL'] — the underscore is part of the name."""
    return [p for p in PATH_SEP_RE.split((name or "").strip()) if p]


def norm_name(name: str) -> str:
    """Canonical form used to match a name typed differently from how it was
    stored — case-insensitive, and every separator treated as the same one:

        'zone cloudflare email' == 'zone/cloudflare/email' == 'Zone_Cloudflare-Email'
    """
    return " ".join(p.lower() for p in name_parts(name))


def match_name(names, wanted: str) -> str | None:
    """The real key for `wanted`, or None when there is no unambiguous match.
    The quiet version of resolve_name, for paths that have a fallback."""
    names = list(names)
    if wanted in names:
        return wanted
    hits = [n for n in names if norm_name(n) == norm_name(wanted)]
    return hits[0] if len(hits) == 1 else None


def resolve_name(names, wanted: str, what: str = "secret") -> str:
    """Map what the user typed onto a real key.

    Exact match wins; otherwise a unique separator-/case-insensitive match wins.
    Anything else is an error that names the near-misses, so a failed lookup
    tells you what to type instead of just failing.
    """
    names = list(names)
    hit = match_name(names, wanted)
    if hit is not None:
        return hit
    target = norm_name(wanted)
    hits = [n for n in names if norm_name(n) == target]
    if len(hits) > 1:
        die(f"'{wanted}' matches {len(hits)} {what}s: "
            + ", ".join(f'"{h}"' for h in sorted(hits)) + " — use the exact name.")
    # keep difflib's ranking — the closest guess should be the one read first
    close = difflib.get_close_matches(target, [norm_name(n) for n in names],
                                      n=3, cutoff=0.6)
    by_norm = {}
    for n in names:
        by_norm.setdefault(norm_name(n), n)
    suggest = [by_norm[c] for c in close if c in by_norm]
    msg = f"no {what} named '{wanted}'."
    if suggest:
        msg += " Did you mean: " + ", ".join(f'"{s}"' for s in suggest) + "?"
    elif what == "secret":
        msg += " Try `envkeep list`."
    die(msg)


def under_prefix(name: str, prefix: str) -> bool:
    """True when `name` sits inside the folder `prefix`, whichever separator
    either of them was written with ('app', 'app/' and 'app ' all match
    'app/DB_URL'). Matching is per component, so 'app/DB' does not match."""
    p = [x.lower() for x in path_parts(prefix)]
    n = [x.lower() for x in path_parts(name)]
    return bool(p) and len(n) > len(p) and n[:len(p)] == p


def entry_for_write(data: dict, wanted: str, create: bool) -> str:
    """The key to write to: an existing secret, or — only when asked — a new
    one. Creation is explicit so a mistyped name never quietly makes an entry."""
    hit = match_name(data["secrets"], wanted)
    if hit is not None or not create:
        return hit if hit is not None else resolve_name(data["secrets"], wanted)
    name = wanted.strip().strip("/")
    if not name:
        die("the name is empty.")
    return name


def require_content(name: str, entry):
    """An entry has to hold something: a value, a field or a note."""
    if not (secret_value(entry) or secret_fields(entry) or secret_notes(entry)):
        die(f'"{name}" would be left with no value, fields or note. '
            f"Remove it with `envkeep rm` instead.")


def set_primary_value(entry, value: str):
    """Return `entry` with its primary value replaced, everything else kept.

    A value that actually changes is dated, and the one it replaces is kept in
    a short history, so "what was this before I pasted over it" has an answer.
    """
    out = dict(entry) if isinstance(entry, dict) else {"value": entry or ""}
    old = out.get("value", "")
    if old != value:
        if old:
            past = [{"value": old, "until": now_iso()}] + list(out.get("history", []))
            out["history"] = past[:HISTORY_KEEP]
        out["changed"] = now_iso()
    out["value"] = value
    return out


def with_meta(entry, notes=None, fields=None, tags=None):
    """Attach/replace notes, fields and/or tags. Pass None to leave that part
    as-is. Anything else the entry carries (history, dates) is kept. Collapses
    back to a plain string when nothing but the value remains."""
    out = dict(entry) if isinstance(entry, dict) else {"value": entry or ""}
    out.setdefault("value", "")
    n = ((secret_notes(entry) if notes is None else notes) or "").strip()
    f = secret_fields(entry) if fields is None else dict(fields)
    f = {k: v for k, v in f.items() if k}          # drop blank keys
    t = secret_tags(entry) if tags is None else tags
    t = sorted({norm_tag(x) for x in t if norm_tag(x)})   # normalise + de-dupe
    for key, val in (("notes", n), ("fields", f), ("tags", t)):
        if val:
            out[key] = val
        else:
            out.pop(key, None)
    return out["value"] if set(out) == {"value"} else out


def secret_history(entry) -> list:
    """Previous values, newest first: [{value, until}]."""
    if not isinstance(entry, dict):
        return []
    return [h for h in entry.get("history", []) if isinstance(h, dict) and h.get("value")]


def secret_changed(entry) -> str:
    return entry.get("changed", "") if isinstance(entry, dict) else ""


def secret_rotate_days(entry) -> int:
    try:
        return max(0, int(entry.get("rotate_days", 0))) if isinstance(entry, dict) else 0
    except (TypeError, ValueError):
        return 0


def with_rotation(entry, days: int):
    """Ask to be reminded `days` after the value last changed (0 = no reminder).
    A secret with no recorded change starts counting from now."""
    out = dict(entry) if isinstance(entry, dict) else {"value": entry or ""}
    if days > 0:
        out["rotate_days"] = int(days)
        out.setdefault("changed", now_iso())
    else:
        out.pop("rotate_days", None)
    return out["value"] if set(out) == {"value"} else out


def rotation_due(entry) -> str:
    """The date (YYYY-MM-DD) this secret is due to be rotated, or ''."""
    days = secret_rotate_days(entry)
    if not days:
        return ""
    try:
        start = datetime.fromisoformat(secret_changed(entry))
    except ValueError:
        return ""
    from datetime import timedelta
    return (start + timedelta(days=days)).date().isoformat()


def days_until(date_iso: str) -> int:
    return (datetime.fromisoformat(date_iso).date() - datetime.now().date()).days


def trash_purge(data: dict):
    """Forget deleted secrets once they are older than TRASH_DAYS."""
    trash = data.get("trash") or {}
    keep = {}
    for name, item in trash.items():
        try:
            age = datetime.now().astimezone() - datetime.fromisoformat(item["deleted"])
            if age.days < TRASH_DAYS:
                keep[name] = item
        except (KeyError, TypeError, ValueError):
            pass
    if keep:
        data["trash"] = keep
    else:
        data.pop("trash", None)


def trash_put(data: dict, name: str):
    """Take a secret out of the vault's live set but keep it recoverable.
    It stays inside the encrypted vault, and is gone for good after TRASH_DAYS."""
    entry = data["secrets"].pop(name)
    data.setdefault("trash", {})[name] = {"entry": entry, "deleted": now_iso()}
    trash_purge(data)


def trash_restore(data: dict, name: str) -> str:
    trash = data.get("trash") or {}
    hit = match_name(trash, name)
    if hit is None:
        raise ValueError(f'nothing named "{name}" is waiting to be restored')
    clash = match_name(data["secrets"], hit)
    if clash:
        raise ValueError(f'"{clash}" exists again — rename or remove it first')
    data["secrets"][hit] = trash.pop(hit)["entry"]
    trash_purge(data)
    return hit


def cmd_sync(args):
    cfg = require_config()
    if not cache_enabled(cfg):
        info("Cache is off (decrypt-on-demand mode) — nothing to sync.")
        info("Enable the Keychain cache with:  envkeep config cache keychain")
        return
    git_sync_pull(cfg, require=False)      # a read-only refresh: stale beats nothing
    data = decrypt_vault(cfg)
    stale = [n for n in cache_index_read() if n not in data["secrets"]]
    for name in stale:                     # drop entries the vault no longer has
        kc_delete(name)
    n = 0
    for name, value in data["secrets"].items():
        kc_set(name, secret_value(value))
        n += 1
    cache_index_write(data["secrets"].keys())
    cache_stamp_write(cfg)                 # the cache now matches this vault
    msg = f"✓ Synced {n} secret(s) from the vault into your Keychain."
    if stale:
        msg += f" Purged {len(stale)} stale entr{'y' if len(stale) == 1 else 'ies'}."
    print(msg)


def cmd_get(args):
    cfg = require_config()
    maybe_autolock(cfg)
    # `get zone cloudflare email` and `get "zone/cloudflare/email"` are the same
    # request: bare words are joined, then matched against the real key.
    name = " ".join(args.name)
    field = getattr(args, "field", None)
    val = None
    # The cache is only trustworthy while it still reflects the vault on disk:
    # a pull, the app or a teammate can change the file underneath it, and a
    # cached read would otherwise keep serving the old value forever. Fields
    # are not cached, so --field always goes to the vault.
    usable_cache = (cache_enabled(cfg) and cache_fresh(cfg) and not field
                    and not getattr(args, "previous", None))
    if usable_cache:
        exact = match_name(cache_index_read(), name)
        if exact is not None:
            val = kc_get(exact)
            if val is not None:
                name = exact
    if val is None:
        data = decrypt_vault(cfg)
        name = resolve_name(data["secrets"], name)
        entry = data["secrets"][name]
        if field:
            fields = secret_fields(entry)
            key = resolve_name(fields, field, what="field")
            val = fields[key]
        elif getattr(args, "previous", None):
            past = secret_history(entry)
            if args.previous < 1 or args.previous > len(past):
                die(f'"{name}" has {len(past)} earlier value(s) kept. '
                    f"See them with: envkeep history {shlex.quote(name)}")
            val = past[args.previous - 1]["value"]
        else:
            val = secret_value(entry)
            if usable_cache:
                kc_set(name, val)
                cache_index_add(name)
    if val == "" and not field:
        # an entry made only of fields and notes: printing nothing would hand
        # the caller an empty variable that looks like a successful read
        fields = sorted(secret_fields(decrypt_vault(cfg)["secrets"].get(name)))
        die(f'"{name}" has no value of its own.'
            + (" Read one of its fields: "
               + ", ".join(f'envkeep get {shlex.quote(name)} --field {shlex.quote(k)}'
                           for k in fields[:3]) if fields
               else f" See its note with: envkeep note {shlex.quote(name)}"))
    log_access(cfg, "get", name if not field else f"{name}#{field}")
    # raw value to stdout, no trailing decoration → safe for $(...) capture
    sys.stdout.write(val)
    if sys.stdout.isatty():
        sys.stdout.write("\n")


def value_shape(val: str) -> str:
    """Describe a value without disclosing it: length, character class and a
    short digest. Enough to tell 'wrong string pasted' from 'right string,
    rejected upstream' — and enough to compare two entries without printing
    either one."""
    if val == "":
        return "empty"
    bits = [f"{len(val)} chars"]
    if re.fullmatch(r"[0-9a-f]+", val):
        bits.append("lowercase hex")
    elif re.fullmatch(r"[A-Za-z0-9_-]+", val):
        bits.append("url-safe base64")
    elif "\n" in val:
        bits.append(f"{len(val.splitlines())} lines")
    if val != val.strip():
        bits.append("⚠ leading/trailing whitespace")
    bits.append("sha256:" + hashlib.sha256(val.encode()).hexdigest()[:8])
    return ", ".join(bits)


def cmd_ping(args):
    """Prove envkeep ran, and report the channels a read or write depends on.

    Nothing in here decrypts, shells out to git, or touches the Keychain, so it
    cannot hang and cannot prompt — it answers in milliseconds or the process
    never started.

    That is the entire point. `envkeep set` failing and `envkeep set` never being
    spawned look identical to a caller that only sees "no output": one is a vault
    problem, the other is a broken exec channel between the agent and this Mac,
    and they have completely different fixes. Every line printed here begins with
    `envkeep`, so a caller that sees no such line anywhere on stdout or stderr has
    its answer — envkeep did not run, and the fault is upstream of it.
    """
    cfg = load_config()
    vf = vault_file(cfg) if cfg.get("vault_dir") else None
    if not key_protected(cfg):
        key = "not passphrase-protected"
    elif session_valid():
        key = "unlocked"
    elif auto_unlock_on(cfg) and not MANUAL_LOCK.exists():
        key = "locked, opens automatically on the next read"
    else:
        key = "passphrase-locked"

    blockers = []
    if not cfg.get("vault_dir"):
        blockers.append("not initialised — run `envkeep init --vault-dir PATH`")
    elif not vf.exists():
        blockers.append(f"no vault.age at {vf}")
    if key == "passphrase-locked":
        blockers.append("vault key is passphrase-locked — run `envkeep unlock` in "
                        "a terminal on this Mac (or unlock in Envkeep.app); a "
                        "non-interactive caller cannot do it"
                        + (". Someone locked it on purpose, so it will not open "
                           "automatically until they do" if auto_unlock_on(cfg) else
                           ". `envkeep unlock --remember` makes it open by itself "
                           "from then on"))

    state = {
        "tool": "envkeep",
        "version": __version__,
        "pid": os.getpid(),
        "ok": not blockers,
        "vault": str(vf) if vf else None,
        "vault_present": bool(vf and vf.exists()),
        "key": key,
        # Named because it decides whether the Keychain is on the read path at
        # all: "none" means reads never touch `security`, so a locked login
        # Keychain cannot be what is failing.
        "cache": cfg.get("cache", "none"),
        "stdin_tty": sys.stdin.isatty(),
        "tty": have_tty(),
        "blockers": blockers,
    }

    if args.json:
        print(json.dumps(state, indent=2))
    else:
        print(f"envkeep {__version__} · pid {state['pid']} · "
              f"{'ok' if state['ok'] else 'blocked'}")
        print(f"envkeep   vault  {state['vault'] or '(not configured)'}"
              f"{'' if state['vault_present'] else '  ← missing'}")
        print(f"envkeep   key    {key}")
        print(f"envkeep   cache  "
              + ("keychain (reads may consult the login Keychain, and fall back "
                 "to the vault if it refuses)" if cache_enabled(cfg)
                 else "none — decrypt-on-demand, the Keychain is not on the read path"))
        print(f"envkeep   stdin  "
              f"{'terminal' if state['stdin_tty'] else 'pipe, file or /dev/null'}")
        print(f"envkeep   tty    "
              f"{'attached' if state['tty'] else 'none — prompts are refused, never hung'}")
        for b in blockers:
            print(f"envkeep   ✗      {b}")
    sys.exit(1 if blockers else 0)


def _age_of(stamp: str):
    """Days since an ISO timestamp, or None."""
    try:
        then = datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return None
    if then.tzinfo is None:
        then = then.astimezone()
    return (datetime.now().astimezone() - then).total_seconds() / 86400


def doctor(cfg_only: bool = False) -> dict:
    """Check every part of the setup that can silently break, in one pass.
    -> {"ok": [...], "warn": [...], "bad": [...]}"""
    ok, warn, bad = [], [], []
    out = {"ok": ok, "warn": warn, "bad": bad}

    def check(cond, good, problem, fatal=True):
        (ok if cond else (bad if fatal else warn)).append(good if cond else problem)

    for tool in ("age", "age-keygen", "git"):
        check(shutil.which(tool) is not None, f"{tool} found",
              f"{tool} is not on PATH", fatal=(tool != "git"))
    if shutil.which("age"):
        v = subprocess.run(["age", "--version"], capture_output=True, text=True).stdout.strip()
        m = re.search(r"(\d+)\.(\d+)", v)
        if m:
            check((int(m.group(1)), int(m.group(2))) >= (1, 1), f"age {v.lstrip('v')}",
                  f"age {v} is old — `brew upgrade age` (1.1 or newer)", fatal=False)

    cfg = load_config()
    check(bool(cfg.get("vault_dir")), "config present",
          "no config — run `envkeep init`, or `envkeep recover` to restore from a backup")
    if not cfg.get("vault_dir"):
        return out

    vd, vf = vault_dir(cfg), vault_file(cfg)
    check(vd.exists(), f"vault dir {vd}", f"vault dir missing: {vd}")
    check(vf.exists(), "vault.age present", f"no vault.age in {vd}")

    mode = CONFIG_DIR.stat().st_mode & 0o777
    check(mode & 0o077 == 0, "config folder is private",
          f"{CONFIG_DIR} is readable by other users (mode {mode:o}) — run: "
          f"chmod 700 {CONFIG_DIR}", fatal=False)
    idf = ENC_IDENTITY if key_protected(cfg) else IDENTITY_FILE
    check(idf.exists(), f"identity {idf.name}", f"identity missing: {idf}")
    for f in (idf, SESSION_ID, CONFIG_FILE):
        if f.exists():
            mode = f.stat().st_mode & 0o777
            check(mode & 0o077 == 0, f"{f.name} permissions are private",
                  f"{f.name} is mode {mode:o}, expected 600 — run: chmod 600 {f}",
                  fatal=False)
    if key_protected(cfg) and IDENTITY_FILE.exists():
        warn.append(f"an unprotected copy of your key is still at {IDENTITY_FILE} — "
                    f"delete it; the passphrase protects nothing while it is there")

    # -- will an agent get an answer without a person?
    if not key_protected(cfg):
        warn.append("the key has no passphrase: anything that can read your files can "
                    "read the vault, and the key is never backed up — `envkeep protect-key`")
    elif MANUAL_LOCK.exists():
        warn.append("locked on purpose: agents get no secrets until someone runs "
                    "`envkeep unlock`")
    elif auto_unlock_on(cfg):
        if HAVE_KEYCHAIN and not kc_get("passphrase", UNLOCK_KC_SERVICE):
            warn.append("unlocking by itself is on, but the passphrase is not in the "
                        "Keychain — run `envkeep unlock --remember` again")
        else:
            ok.append("unlocks by itself (agents are never asked for the passphrase)")
    else:
        warn.append("agents are blocked whenever the key is locked — "
                    "`envkeep unlock --remember` lets it open by itself")

    data = None
    try:
        pub = age_pubkey()
        recips = read_recipients(cfg)
        check(bool(recips), f"{len(recips)} recipient(s)", "recipients.txt is empty")
        check(pub in recips, "your key is a recipient",
              "YOUR KEY IS NOT A RECIPIENT — the next write would lock you out")
        data = decrypt_vault(cfg)
        ok.append(f"vault decrypts ({len(data['secrets'])} secrets)")
        dupes = {}
        for n in data["secrets"]:
            dupes.setdefault(norm_name(n), []).append(n)
        clashes = [v for v in dupes.values() if len(v) > 1]
        check(not clashes, "all names resolve unambiguously",
              "names that differ only by case/separator: "
              + "; ".join(", ".join(c) for c in clashes), fatal=False)
    except Locked:
        warn.append("key is passphrase-locked — run `envkeep unlock` for a full check")
    except SystemExit as e:
        bad.append(str(getattr(e, "msg", "")) or "the vault does NOT decrypt with your key")

    if data is not None:
        due = [n for n, e in data["secrets"].items()
               if rotation_due(e) and days_until(rotation_due(e)) < 0]
        if due:
            warn.append(f"{len(due)} secret(s) are overdue for rotation — `envkeep due`")
        for name, m in sorted((data.get("machines") or {}).items()):
            check((machines_dir(cfg) / f"{name}.age").is_file(),
                  f"machine '{name}' has its bundle",
                  f"machine '{name}' has no bundle — any `envkeep set` rewrites it",
                  fatal=False)

    if cache_enabled(cfg):
        check(cache_fresh(cfg), "Keychain cache matches the vault",
              "Keychain cache is stale (reads fall back to the vault) — "
              "run `envkeep sync`", fatal=False)
    else:
        ok.append("cache off (decrypt-on-demand)")

    # -- copies of the vault somewhere else
    remote = False
    if is_git_repo(cfg):
        up = git_upstream(cfg)
        if up is None:
            ok.append("vault git repo (local only, no remote)")
        else:
            remote = True
            r = git(cfg, "rev-list", "--left-right", "--count", "@{u}...HEAD")
            behind, ahead = (r.stdout.split() + ["?", "?"])[:2] if r.returncode == 0 \
                else ("?", "?")
            check(behind == "0", f"in sync with {up}",
                  f"{behind} commit(s) behind {up} — writes will refuse until you "
                  "pull", fatal=False)
            if ahead not in ("0", "?"):
                warn.append(f"{ahead} commit(s) not pushed to {up}")
        st = git(cfg, "status", "--porcelain")
        check(not st.stdout.strip(), "vault repo is clean",
              "vault repo has uncommitted changes", fatal=False)
        sync = read_state(SYNC_STATE)
        if sync and not sync.get("ok", True):
            warn.append(f"the last sync failed: {sync.get('error', '?')}")
    else:
        ok.append("vault dir is not a git repo (no sync)")

    bs = backup_status(cfg)
    if not bs["configured"]:
        (warn if not remote else ok).append(
            "no offsite backup" + ("" if remote else
                                   ": this computer holds the only copy of the vault — "
                                   "`envkeep backup setup --help`"))
    else:
        if bs["error"]:
            bad.append(f"the last backup failed: {bs['error']}")
        age = _age_of(bs["last"])
        changed = _age_of(datetime.fromtimestamp(vf.stat().st_mtime).astimezone().isoformat()) \
            if vf.exists() else None
        if age is None:
            warn.append("no snapshot has been uploaded yet — run `envkeep backup`")
        elif changed is not None and age - changed > 1 / 24:
            # the vault changed more than an hour after the newest snapshot
            warn.append(f"the newest snapshot ({bs['last_id']}) is older than the vault — "
                        + ("run `envkeep backup`" if bs["auto"] else
                           "automatic backup is off; run `envkeep backup`"))
        else:
            ok.append(f"backed up to {bs['bucket']} (snapshot {bs['last_id']})")
        checked = _age_of(bs["verified"])
        check(checked is not None and checked <= 2 * VERIFY_EVERY_DAYS,
              f"backup test-restored {bs['verified'][:10]}",
              "the backup has " + ("never been test-restored" if checked is None else
                                   f"not been test-restored for {checked:.0f} days")
              + " — run `envkeep backup verify`", fatal=False)
        check(bs["with_key"] and bs["key_protected"], "the backup includes your encrypted key",
              "the backup does not include your key: a restored vault cannot be opened "
              "without another copy of it — `envkeep backup --with-key`", fatal=False)
    sheet = _age_of(cfg.get("recovery_sheet", ""))
    check(sheet is not None, f"recovery sheet made {cfg.get('recovery_sheet', '')[:10]}",
          "no recovery sheet — `envkeep recovery-sheet` writes one to print", fatal=False)

    # -- the Mac app, when it is installed
    plist = Path("/Applications/Envkeep.app/Contents/Info.plist")
    if plist.is_file():
        try:
            import plistlib
            app = str(plistlib.loads(plist.read_bytes()).get("CFBundleShortVersionString", ""))
        except Exception:
            app = ""
        mine = ".".join(__version__.split(".")[:2])
        check(app.startswith(mine), f"Envkeep.app {app}",
              f"Envkeep.app is {app or 'an unknown version'} and this CLI is "
              f"{__version__} — rebuild it with ./build-app.sh", fatal=False)

    try:
        ACCESS_LOG.parent.mkdir(parents=True, exist_ok=True)
        with open(ACCESS_LOG, "a"):
            pass
        ok.append("access log writable")
    except OSError as e:
        warn.append(f"access log not writable: {e}")
    return out


def cmd_doctor(args):
    r = doctor()
    if getattr(args, "json", False):
        print(json.dumps({"ok": not r["bad"], "version": __version__, "passed": r["ok"],
                          "warnings": r["warn"], "problems": r["bad"]}, indent=2))
        sys.exit(1 if r["bad"] else 0)
    report_doctor(r["ok"], r["warn"], r["bad"])


def report_doctor(ok, warn, bad):
    for line in ok:
        if line:
            print(f"  ✓ {line}")
    for line in warn:
        print(f"  ! {line}")
    for line in bad:
        print(f"  ✗ {line}")
    if bad:
        print(f"\n{len(bad)} problem(s) need fixing.")
        sys.exit(1)
    print("\nAll good." if not warn else f"\nUsable, with {len(warn)} warning(s).")


def cmd_show(args):
    """Describe an entry without printing any secret material.

    `get` answers "what is the value"; this answers "what is actually in here"
    — including whether the thing you want lives in a field rather than the
    value, which nothing else surfaces.
    """
    cfg = require_config()
    maybe_autolock(cfg)
    data = decrypt_vault(cfg)
    name = resolve_name(data["secrets"], " ".join(args.name))
    entry = data["secrets"][name]
    fields, tags, note = secret_fields(entry), secret_tags(entry), secret_notes(entry)
    log_access(cfg, "show", name)
    print(name)
    print(f"  value   {value_shape(secret_value(entry)) if secret_value(entry) else '(none)'}")
    if fields:
        width = max(len(k) for k in fields)
        for k in sorted(fields):
            print(f"  field   {k.ljust(width)}  {value_shape(fields[k])}")
    else:
        print("  field   (none)")
    print(f"  tags    {', '.join(tags) if tags else '(none)'}")
    print(f"  note    {note if note else '(none)'}")
    sys.stdout.flush()                     # keep the hint below the report
    info(f'\nRead one with:  envkeep get "{name}"'
         + (f' --field "{sorted(fields)[0]}"' if fields else ""))


def cmd_lock(args):
    """Purge cached secrets and re-lock the passphrase-protected key."""
    cfg = require_config()
    n = sum(1 for name in cache_index_read() if kc_delete(name))
    try:
        data = decrypt_vault(cfg)
        n += sum(1 for name in data["secrets"]
                 if name not in cache_index_read() and kc_delete(name))
    except Locked:
        pass                      # locked key: the index is all we can go on
    cache_stamp_clear()
    # Only a person can hold the vault shut. From a terminal (or the app's Lock
    # button) Lock pauses automatic unlocking until someone unlocks again; from
    # an agent's shell it closes the session and the next read reopens it, so
    # one agent can never lock the others out.
    held = have_tty() or not auto_unlock_on(cfg)
    if key_protected(cfg):
        manual_lock(cfg) if held else clear_session()
    log_access(cfg, "lock", f"{n} cached")
    msg = f"✓ Locked — purged {n} decrypted secret(s) from the Keychain."
    if key_protected(cfg) and held:
        msg += " Vault key re-locked (passphrase required)."
        if auto_unlock_on(cfg):
            msg += (" Automatic unlocking is paused until you unlock with the "
                    "passphrase.")
    elif key_protected(cfg):
        msg += (" The session is closed; the key reopens by itself on the next "
                "read. To hold it shut, lock from a terminal or the app.")
    print(msg)


def ask_new_passphrase(prompt: str) -> str:
    p1 = getpass.getpass(prompt)
    problem = check_passphrase(p1)
    if problem:
        die(problem + ".")
    if p1 != getpass.getpass("Confirm passphrase: "):
        die("passphrases do not match.")
    return p1


def cmd_protect_key(args):
    """Encrypt the age identity at rest with a passphrase."""
    cfg = require_config()
    if key_protected(cfg):
        die("vault key is already passphrase-protected.")
    if not IDENTITY_FILE.exists():
        die("no identity key found. Run `envkeep init` first.")
    require_tty("protect-key")
    try:
        protect_key(cfg, ask_new_passphrase("New passphrase for your vault key: "))
    except ValueError as e:
        die(f"{e}.")
    log_access(cfg, "protect-key")
    print("✓ Vault key encrypted at rest. Unlock per session with `envkeep unlock`")
    print("  (or in the app). ⚠ There is NO recovery if you forget this passphrase.")


def cmd_unprotect_key(args):
    """Remove passphrase protection (store the identity unencrypted again)."""
    cfg = require_config()
    if not key_protected(cfg):
        die("vault key is not passphrase-protected.")
    require_tty("unprotect-key")
    try:
        unprotect_key(cfg, getpass.getpass("Passphrase: "))
    except ValueError as e:
        die(f"{e}.")
    log_access(cfg, "unprotect-key")
    print("✓ Passphrase protection removed.")


def cmd_unlock(args):
    """Unlock the passphrase-protected key for this session."""
    cfg = require_config()
    if not key_protected(cfg):
        info("Vault key isn't passphrase-protected — nothing to unlock.")
        return
    if args.forget:
        set_auto_unlock(cfg, False)
        print("✓ The passphrase is no longer kept in the Keychain. "
              "`envkeep unlock` will ask for it each time.")
        return
    require_tty("unlock")
    passphrase = getpass.getpass("Passphrase: ")
    if args.remember:
        try:
            set_auto_unlock(cfg, True, passphrase)
        except ValueError as e:
            die(f"{e}.")
        log_access(cfg, "unlock", "cli (remembered)")
        print("✓ Unlocked. The passphrase is now in your login Keychain, and envkeep "
              "will unlock by itself from here on — agents included.")
        print("  `envkeep lock` pauses that until you unlock again; "
              "`envkeep unlock --forget` turns it off.")
        return
    if not start_session(cfg, passphrase):
        die("wrong passphrase.")
    MANUAL_LOCK.unlink(missing_ok=True)
    log_access(cfg, "unlock", "cli")
    print(f"✓ Unlocked for {cfg.get('unlock_minutes', 15)} minute(s)."
          + ("" if auto_unlock_on(cfg) else
             " Tired of typing it? `envkeep unlock --remember`."))


def cmd_config(args):
    """View or change settings: cache (keychain|none), log (on|off), autolock (min)."""
    cfg = require_config()
    if args.key is None:
        print(f"cache     = {cfg.get('cache', 'none')}   (keychain | none)")
        print(f"autolock  = {cfg.get('autolock', 15)} min   (0 = off; cache mode only)")
        print(f"touchid   = {'on' if cfg.get('touchid', False) else 'off'}   (on | off; native app)")
        print(f"log       = {'on' if cfg.get('log', True) else 'off'}   (on | off)")
        print(f"vault_dir = {cfg.get('vault_dir')}")
        print(f"identity  = {IDENTITY_FILE}")
        print(f"access log= {ACCESS_LOG}")
        return
    if args.key == "autolock":
        try:
            cfg["autolock"] = max(0, int(args.value))
        except (TypeError, ValueError):
            die("usage: envkeep config autolock <minutes>  (0 to disable)")
        save_config(cfg)
        print(f"✓ autolock = {cfg['autolock']} min")
        return
    if args.key == "cache":
        if args.value not in ("keychain", "none"):
            die("usage: envkeep config cache keychain|none")
        cfg["cache"] = args.value
        save_config(cfg)
        if args.value == "none":
            try:
                data = decrypt_vault(cfg)
                purged = sum(1 for name in data["secrets"] if kc_delete(name))
                info(f"Purged {purged} cached value(s) from the Keychain.")
            except SystemExit:
                pass
        print(f"✓ cache = {args.value}")
    elif args.key == "log":
        if args.value not in ("on", "off"):
            die("usage: envkeep config log on|off")
        cfg["log"] = (args.value == "on")
        save_config(cfg)
        print(f"✓ log = {args.value}")
    elif args.key == "touchid":
        if args.value not in ("on", "off"):
            die("usage: envkeep config touchid on|off")
        cfg["touchid"] = (args.value == "on")
        save_config(cfg)
        print(f"✓ touchid = {args.value}")


def cmd_log(args):
    """Show the access log (most recent last)."""
    require_config()
    if not ACCESS_LOG.exists():
        info("(no access log yet)")
        return
    lines = ACCESS_LOG.read_text().splitlines()
    if args.by:                               # who, folder, secret or action
        want = args.by.lower()
        lines = [ln for ln in lines if want in ln.lower()]
    if args.tail:
        lines = lines[-args.tail:]
    print("\n".join(lines))


PROJECT_FILE = ".envkeep"


def repo_project(start: Path | None = None) -> tuple:
    """(project, file) from the nearest .envkeep at or above the current folder.

    The file names the vault project a repo uses — `project = storefront` — so
    an agent working there can say `envkeep run -- npm test` with nothing to
    guess. It holds a name, never a value, and is meant to be committed.
    """
    try:
        here = (start or Path.cwd()).resolve()
    except OSError:
        return "", None
    for folder in (here, *here.parents):
        f = folder / PROJECT_FILE
        if not f.is_file():
            continue
        try:
            text = f.read_text()
        except OSError:
            continue
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
            m = re.match(r"projects?\s*[=:]\s*(.+)$", line, re.I)
            value = (m.group(1) if m else line).strip().strip("\"'")
            names = ",".join(x.strip() for x in value.split(",") if x.strip())
            if names:
                return names, f
    return "", None


def need_project(given, what: str) -> str:
    if given:
        return given
    project, _ = repo_project()
    if not project:
        die(f"no project named, and no {PROJECT_FILE} file in this folder or above it. "
            f"Say which one — `envkeep {what}` — or run `envkeep use PROJECT` "
            f"once in this repo.")
    return project


def cmd_use(args):
    """Record which project this repo uses, in a .envkeep file here."""
    cfg = require_config()
    if not args.project:
        project, f = repo_project()
        if not project:
            info(f"(no {PROJECT_FILE} file here or above — `envkeep use PROJECT` writes one)")
            return
        print(f"{project}\t{f}")
        return
    project = ",".join(x.strip().strip("/") for x in args.project.split(",") if x.strip())
    try:
        names = decrypt_vault(cfg)["secrets"]
        for one in project.split(","):
            if not any(under_prefix(n, one) for n in names):
                info(f"warning: nothing is stored under '{one}' yet.")
    except Locked:
        pass                                  # writing a name needs no key
    Path(PROJECT_FILE).write_text(
        "# The Envkeep project this repo uses. A name, not a secret: safe to commit.\n"
        f"project = {project}\n")
    print(f"✓ This folder uses {project}. `envkeep run -- COMMAND` and `envkeep env` "
          f"now need no project name here.")


def cmd_list(args):
    cfg = require_config()
    data = decrypt_vault(cfg)
    names = sorted(data["secrets"])
    prefix = getattr(args, "prefix", None)
    if prefix:
        names = [n for n in names if under_prefix(n, prefix)]
    # --tag may be repeated and/or comma-separated; a secret must carry ALL of
    # the requested tags to match (narrowing filter).
    want = {norm_tag(t) for raw in (getattr(args, "tag", None) or [])
            for t in raw.split(",") if norm_tag(t)}
    if want:
        names = [n for n in names if want <= set(secret_tags(data["secrets"][n]))]
    filtered = prefix or want
    if getattr(args, "json", False):          # for programs: everything but values
        rows = secret_rows(data, names)
        print(json.dumps(rows, indent=2))
        return
    if not names:
        info("(no matching secrets)" if filtered else "(vault is empty)")
        return
    for n in names:
        print(n)


def cmd_folders(args):
    """List the distinct folders/projects (the prefix before a secret's name)."""
    cfg = require_config()
    data = decrypt_vault(cfg)
    # a folder is everything before a name's last component, whatever separator
    # it was written with — 'app/DB_URL' and 'zone cloudflare email' both count
    folders = set()
    for n in data["secrets"]:
        m = re.match(r"^(.*\S)[\s/]+[^\s/]+$", n)
        if m:
            folders.add(m.group(1))
    folders = sorted(folders)
    if not folders:
        info("(no folders yet — secrets are added as 'project/NAME')")
        return
    for f in folders:
        print(f)


def cmd_env(args):
    """Print every secret in a folder as shell-ready env lines.

    A coding session can load a whole project at once:
        eval "$(envkeep env my-app)"      # export into the shell
        envkeep env my-app --dotenv > .env
    """
    cfg = require_config()
    args.prefix = need_project(args.prefix, "env PROJECT")
    data = decrypt_vault(cfg)
    items = []
    for prefix in args.prefix.split(","):
        pfx = path_parts(prefix)
        items += [("_".join(path_parts(n)[len(pfx):]), secret_value(v))
                  for n, v in sorted(data["secrets"].items()) if under_prefix(n, prefix)]
    if not items:
        die(f"no secrets under '{args.prefix}'. Try `envkeep folders`.")
    # entries that are only fields and notes have nothing to export
    items = [(k, v) for k, v in items if v != ""]
    for key, val in items:
        if args.dotenv:
            print(f"{key}={dotenv_quote(val)}")
        else:
            print(f"export {key}={shlex.quote(val)}")


def dotenv_quote(val: str) -> str:
    """A .env right-hand side that survives spaces, `#` and line breaks.

    Plain values stay bare. Anything else is quoted — single quotes when
    possible, because every dotenv parser takes those literally. A quoted
    value may span lines (a PEM key, a JSON blob), which the common parsers
    accept and `envkeep import` reads back.
    """
    if re.fullmatch(r"[A-Za-z0-9_./:@%+=,-]*", val):
        return val
    if "'" not in val:
        return f"'{val}'"
    if '"' not in val:
        return f'"{val}"'
    return '"' + val.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_env(text: str) -> dict:
    """Parse KEY=VALUE lines from a .env file (ignores comments/blank/export).
    A value that opens a quote and does not close it on the same line runs on
    to the line that does — the way multi-line keys are written in .env files."""
    out = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if v[:1] in ("'", '"') and (len(v) < 2 or v[-1] != v[0]):
            quote, rest = v[0], [v]
            while i < len(lines):
                rest.append(lines[i])
                i += 1
                if rest[-1].rstrip().endswith(quote):
                    break
            v = "\n".join(rest).rstrip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        if k:
            out[k] = v
    return out


@mutating
def cmd_import(args):
    """Scan a directory for .env files and import them into a project folder.

    Dry-run by default — prints only NAMES, never values. Re-run with --apply.
    """
    cfg = require_config()
    root = Path(args.dir).expanduser()
    if not root.exists():
        die(f"no such directory: {root}")
    project = (args.project or root.resolve().name).strip("/")

    skip_names = {".env.example", ".env.sample", ".env.template", ".env.dist"}
    skip_dirs = {"node_modules", ".git", ".venv", "venv", "__pycache__",
                 "dist", "build", ".next", "target"}
    files = []
    for p in sorted(root.rglob(".env*")):
        if not p.is_file():
            continue
        if p.name in skip_names or any(part in skip_dirs for part in p.parts):
            continue
        files.append(p)
    if not files:
        die(f"no .env files found under {root}")

    found = {}                       # KEY -> (value, source file)
    for f in files:
        try:
            for k, v in parse_env(f.read_text()).items():
                found[k] = (v, f)
        except Exception:
            info(f"warning: could not read {f}")
    if not found:
        die("found .env file(s) but no KEY=VALUE entries.")

    data = decrypt_vault(cfg)
    existing = set(data["secrets"])
    info(f"Found {len(found)} variable(s) in {len(files)} file(s) "
         f"-> project '{project}':\n")
    new = 0
    for k in sorted(found):
        full = f"{project}/{k}"
        if full in existing:
            tag = "overwrite" if args.overwrite else "skip (exists)"
        else:
            tag = "new"; new += 1
        print(f"  [{tag:>13}]  {full}")

    if not args.apply:
        info(f"\nDry run — {new} new. Re-run with --apply to import"
             + ("" if args.overwrite else " (add --overwrite to replace existing)") + ".")
        return

    n = 0
    was_fresh = cache_fresh(cfg)
    added = []
    for k, (v, _src) in found.items():
        full = f"{project}/{k}"
        if full in existing and not args.overwrite:
            continue
        data["secrets"][full] = set_primary_value(data["secrets"].get(full), v)
        if cache_enabled(cfg) and was_fresh:
            kc_set(full, v)
            added.append(full)
        n += 1
    if n:
        encrypt_vault(cfg, data)
        if added:
            cache_index_write(cache_index_read() + added)
            cache_stamp_write(cfg)
        git_commit_push(cfg, f"import {n} secret(s) into {project}")
        log_access(cfg, "import", f"{project} ({n})")
    print(f"\n✓ Imported {n} secret(s) into '{project}'.")


@mutating
def cmd_set(args):
    cfg = require_config()
    # Drain stdin before anything else: `git pull` and `age` inherit this
    # process's stdin, and a credential helper of theirs reading it would swallow
    # the secret. Doing it here also means a missing value fails before we touch
    # the vault at all.
    piped = None
    if args.value is None and not sys.stdin.isatty():
        piped = sys.stdin.read()
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    # Update the existing secret when the name only differs in separators/case,
    # rather than quietly creating a near-duplicate alongside it.
    name = args.name
    if name not in data["secrets"]:
        twins = [n for n in data["secrets"] if norm_name(n) == norm_name(name)]
        if len(twins) == 1:
            name = twins[0]
            info(f'(updating the existing secret "{name}")')
    value = read_secret_value("set", name, pipe_hint("set", name),
                              args.value, piped)
    if value == "":
        die("empty value — aborting.")
    if value != value.strip():
        info("warning: the value has leading/trailing whitespace — stored as-is. "
             "Re-pipe it trimmed if that was a copy/paste artefact.")
    existed = name in data["secrets"]
    was_fresh = cache_fresh(cfg)          # before the write moves the digest
    # preserve any notes/fields already attached to this secret
    data["secrets"][name] = set_primary_value(data["secrets"].get(name), value)
    encrypt_vault(cfg, data)
    if cache_enabled(cfg) and was_fresh:
        kc_set(name, value)
        cache_index_add(name)
        cache_stamp_write(cfg)            # cache still matches the new vault
    git_commit_push(cfg, f"{'update' if existed else 'add'} {name}")
    log_access(cfg, "update" if existed else "add", name)
    # The shape, never the value: enough for the caller to confirm it stored what
    # it meant to store (right length, right digest) without printing a secret
    # into a transcript. Same vocabulary as `envkeep show`.
    print(f"✓ {'Updated' if existed else 'Added'} {name}  ({value_shape(value)})")


def rename_secret(cfg: dict, data: dict, old: str, new: str, source: str = "cli"):
    """Move a secret to a new name, keeping its value and metadata.

    Refuses to land on an existing secret — including one that only differs in
    separators or case, since those resolve to the same name on read.
    """
    new = new.strip().strip("/")
    if not new:
        raise ValueError("the new name is empty")
    if new == old:
        raise ValueError("that is already its name")
    clash = match_name([n for n in data["secrets"] if n != old], new)
    if clash:
        raise ValueError(f'"{clash}" already exists')
    was_fresh = cache_fresh(cfg)
    entry = data["secrets"].pop(old)
    data["secrets"][new] = entry
    encrypt_vault(cfg, data)
    kc_delete(old)
    cache_index_drop(old)
    if cache_enabled(cfg) and was_fresh:
        kc_set(new, secret_value(entry))
        cache_index_add(new)
        cache_stamp_write(cfg)
    git_commit_push(cfg, f"rename {old} -> {new}" + (" (gui)" if source == "gui" else ""))
    log_access(cfg, "rename", f"{old} -> {new}", source)
    return new


def read_log(tail: int = 0) -> list:
    """The access log as [{ts, source, action, name, who}], oldest first."""
    if not ACCESS_LOG.exists():
        return []
    lines = ACCESS_LOG.read_text().splitlines()
    if tail:
        lines = lines[-tail:]
    out = []
    for line in lines:
        parts = line.split("\t")
        if len(parts) >= 3:
            out.append({"ts": parts[0], "source": parts[1], "action": parts[2],
                        "name": parts[3] if len(parts) > 3 else "",
                        "who": parts[4] if len(parts) > 4 else ""})
    return out


@mutating
def cmd_mv(args):
    """Rename a secret, or move it to another project."""
    cfg = require_config()
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    old = resolve_name(data["secrets"], args.old)
    try:
        new = rename_secret(cfg, data, old, args.new)
    except ValueError as e:
        die(f"{e}.")
    print(f"✓ Renamed {old} → {new}")


@mutating
def cmd_rm(args):
    cfg = require_config()
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    in_trash = match_name(data.get("trash") or {}, " ".join(args.name))
    if args.purge and in_trash and match_name(data["secrets"], " ".join(args.name)) is None:
        data["trash"].pop(in_trash)             # already deleted: forget it now
        trash_purge(data)
        encrypt_vault(cfg, data)
        git_commit_push(cfg, f"purge {in_trash}")
        log_access(cfg, "purge", in_trash)
        print(f"✓ Purged {in_trash} — it can no longer be restored.")
        return
    name = resolve_name(data["secrets"], " ".join(args.name))
    was_fresh = cache_fresh(cfg)
    if args.purge:
        del data["secrets"][name]
    else:
        trash_put(data, name)
    encrypt_vault(cfg, data)
    kc_delete(name)
    cache_index_drop(name)
    if cache_enabled(cfg) and was_fresh:
        cache_stamp_write(cfg)
    git_commit_push(cfg, f"remove {name}")
    log_access(cfg, "remove", name)
    if args.purge:
        print(f"✓ Removed {name} for good.")
    else:
        print(f"✓ Removed {name}")
        info(f"  Changed your mind? `envkeep undelete {shlex.quote(name)}` "
             f"works for {TRASH_DAYS} days.")


@mutating
def cmd_undelete(args):
    """Bring back a secret removed in the last 30 days."""
    cfg = require_config()
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    try:
        name = trash_restore(data, " ".join(args.name))
    except ValueError as e:
        die(f"{e}.")
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"restore {name}")
    log_access(cfg, "restore", name)
    print(f"✓ Restored {name}")


def cmd_trash(args):
    """List removed secrets that can still be restored (names only)."""
    cfg = require_config()
    trash = decrypt_vault(cfg).get("trash") or {}
    if not trash:
        info("(nothing to restore)")
        return
    for name in sorted(trash):
        print(f"{name}\t deleted {trash[name].get('deleted', '?')[:10]}")


def cmd_history(args):
    """When a secret changed, and the shape of what it was — never the values."""
    cfg = require_config()
    data = decrypt_vault(cfg)
    name = resolve_name(data["secrets"], " ".join(args.name))
    entry = data["secrets"][name]
    log_access(cfg, "show", name)
    print(name)
    changed = secret_changed(entry)
    print(f"  now   {value_shape(secret_value(entry)) if secret_value(entry) else '(none)'}"
          + (f"   since {changed[:10]}" if changed else ""))
    past = secret_history(entry)
    for i, h in enumerate(past, 1):
        print(f"  -{i}    {value_shape(h['value'])}   until {h.get('until', '?')[:10]}")
    if not past:
        info("  (no earlier values kept)")
    else:
        sys.stdout.flush()
        info(f"\nRead an earlier value with:  envkeep get {shlex.quote(name)} --previous 1")


@mutating
def cmd_remind(args):
    """Ask to be reminded to rotate a secret N days after it last changed."""
    cfg = require_config()
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    name = resolve_name(data["secrets"], args.name)
    if args.every.lower() in ("off", "0", "never"):
        days = 0
    else:
        m = re.fullmatch(r"(\d+)\s*d?(ays?)?", args.every.strip().lower())
        if not m or int(m.group(1)) < 1:
            die("say how often in days, e.g. `envkeep remind NAME 90`, or `off`.")
        days = int(m.group(1))
    data["secrets"][name] = with_rotation(data["secrets"][name], days)
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"rotation reminder on {name}")
    log_access(cfg, "remind", name)
    if days:
        print(f"✓ {name} is due every {days} days — next on "
              f"{rotation_due(data['secrets'][name])}. See what's due with `envkeep due`.")
    else:
        print(f"✓ No rotation reminder on {name}.")


def cmd_due(args):
    """Secrets that are due to be rotated, soonest first."""
    cfg = require_config()
    data = decrypt_vault(cfg)
    rows = []
    for name, entry in data["secrets"].items():
        due = rotation_due(entry)
        if due and days_until(due) <= args.within:
            rows.append((due, name))
    if not rows:
        info(f"(nothing is due in the next {args.within} days)")
        return
    for due, name in sorted(rows):
        left = days_until(due)
        when = "overdue by %d days" % -left if left < 0 else \
            ("due today" if left == 0 else f"due in {left} days")
        print(f"{name}\t {due}  {when}")


SCAN_MAX_BYTES = 5_000_000
SCAN_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__"}
SECRET_FIELD = re.compile(r"pass|secret|token|key|pwd|credential|private|auth", re.I)


def _plain_url(v: str) -> bool:
    """A URL with no credentials in it — an address, not a secret."""
    m = re.match(r"[a-z][a-z0-9+.-]*://([^/?#]*)([^?#]*)(\?[^#]*)?", v, re.I)
    return bool(m) and "@" not in m.group(1) and not m.group(3)


def vault_strings(data: dict) -> list:
    """[(bytes, secret name, kind)] for everything in the vault worth looking
    for. kind is "the value", "an earlier value" or "the K field", with
    "part of " in front for one line of a multi-line value."""
    found = {}

    def add(value: str, name: str, kind: str):
        value = value.strip()
        if len(value) < 8 or _plain_url(value):
            return
        found.setdefault(value.encode(), (name, kind))
        if "\n" in value:                    # a PEM pasted line by line
            for line in value.splitlines():
                line = line.strip()
                if len(line) >= 24 and not line.startswith("-----"):
                    found.setdefault(line.encode(), (name, "part of " + kind))

    for name, entry in sorted(data["secrets"].items()):
        add(secret_value(entry), name, "the value")
        for k, v in secret_fields(entry).items():
            # fields are often not secret at all (a username, a dashboard URL)
            if SECRET_FIELD.search(k) or (len(v) >= 20 and not re.search(r"\s", v)
                                         and re.search(r"\d", v) and re.search(r"[A-Za-z]", v)):
                add(v, name, f"the {k} field")
        for h in secret_history(entry):
            add(h["value"], name, "an earlier value")
    return [(needle, name, kind) for needle, (name, kind) in found.items()]


def scan_needles(data: dict) -> list:
    """[(bytes, description)], longest first. Descriptions name the secret;
    they never contain a value."""
    return sorted(((needle, f"{kind} of {name}") for needle, name, kind in vault_strings(data)),
                  key=lambda kv: -len(kv[0]))


def scan_blob(blob: bytes, needles: list) -> list:
    """[(line number, description)] — one per secret found in `blob`."""
    hits = []
    for needle, what in needles:
        at = blob.find(needle)
        if at >= 0 and not any(w == what or w == what.replace("part of ", "") for _, w in hits):
            hits.append((blob.count(b"\n", 0, at) + 1, what))
    return sorted(hits)


def _git_out(folder: Path, *args) -> bytes | None:
    r = subprocess.run(["git", "-C", str(folder), *args], capture_output=True)
    return r.stdout if r.returncode == 0 else None


def scan_targets(paths: list, everything: bool):
    """Yield (label, loader) for each file to scan under `paths`."""
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            yield raw, path.read_bytes
            continue
        if not path.is_dir():
            die(f"no such file or folder: {raw}")
        listed = None if everything else _git_out(
            path, "ls-files", "-co", "--exclude-standard", "-z")
        if listed is not None:                # a git repo: what git would track
            files = [path / f.decode(errors="surrogateescape")
                     for f in listed.split(b"\0") if f]
        else:
            files = []
            for root, dirs, names in os.walk(path):
                dirs[:] = [d for d in dirs if d not in SCAN_SKIP_DIRS]
                files += [Path(root) / n for n in names]
        for f in files:
            if f.is_file() and not f.is_symlink():
                yield str(f), f.read_bytes


HOOK_MARK = "# envkeep: stop a commit that contains a value from the vault"
HOOK_BODY = f"""#!/bin/sh
{HOOK_MARK}
command -v envkeep >/dev/null 2>&1 || exit 0
exec envkeep scan --staged --hook
"""


def install_hook():
    top = _git_out(Path.cwd(), "rev-parse", "--git-path", "hooks")
    if top is None:
        die("this folder is not in a git repository.")
    hooks = Path(top.decode().strip())
    hook = hooks / "pre-commit"
    if hook.exists() and HOOK_MARK not in hook.read_text(errors="replace"):
        die(f"{hook} already exists and is not envkeep's. Add this line to it "
            f"yourself:\n    envkeep scan --staged --hook || exit 1")
    hooks.mkdir(parents=True, exist_ok=True)
    hook.write_text(HOOK_BODY)
    hook.chmod(0o755)
    print(f"✓ Commits in this repo are now checked for vault values ({hook}).")


def cmd_scan(args):
    """Look for values from the vault in files, without ever printing one.

        envkeep scan                 this folder (what git would track)
        envkeep scan --staged        what is about to be committed
        some-command | envkeep scan -

    The usual way a secret escapes is an agent pasting it into a file, a log
    or a commit. This finds that, and says which secret it was and where.
    """
    if args.install_hook:
        install_hook()
        return
    cfg = require_config()
    try:
        needles = scan_needles(decrypt_vault(cfg))
    except Locked:
        if args.hook:                         # never block a commit on a locked key
            info("envkeep: the vault is locked, so this commit was not checked for secrets.")
            return
        raise
    vault = Path(cfg.get("vault_dir", "")).resolve() if cfg.get("vault_dir") else None
    if args.staged:
        listed = _git_out(Path.cwd(), "diff", "--cached", "--name-only", "-z",
                          "--diff-filter=ACMR")
        if listed is None:
            die("this folder is not in a git repository.")
        targets = [(f.decode(errors="surrogateescape"),
                    (lambda f=f: _git_out(Path.cwd(), "show", b":" + f) or b""))
                   for f in listed.split(b"\0") if f]
    elif args.paths == ["-"]:
        piped = sys.stdin.buffer.read()
        targets = [("(stdin)", lambda: piped)]
    else:
        targets = scan_targets(args.paths or ["."], args.all)
    files = found = skipped = 0
    for label, load in targets:
        try:
            if vault and label != "(stdin)" and not args.staged \
                    and vault in Path(label).resolve().parents:
                continue                      # the vault itself is ciphertext
            if label != "(stdin)" and not args.staged \
                    and Path(label).stat().st_size > SCAN_MAX_BYTES:
                skipped += 1
                continue
            blob = load()
        except OSError:
            continue
        files += 1
        for line, what in scan_blob(blob, needles):
            found += 1
            print(f"{label}:{line}\t holds {what}")
    log_access(cfg, "scan", f"{found} found in {files} file(s)")
    sys.stdout.flush()
    if skipped:
        info(f"({skipped} file(s) over {SCAN_MAX_BYTES // 1_000_000} MB were not read)")
    if found:
        info(f"\n✗ {found} secret(s) from the vault are in plain text above. Remove them, "
             f"and rotate any that were committed, pushed or shared.")
        sys.exit(1)
    info(f"✓ No vault values in {files} file(s).")


def project_env(data: dict, projects: str) -> dict:
    """{ENV_NAME: value} for every secret under the comma-separated projects."""
    out = {}
    for prefix in projects.split(","):
        pfx = path_parts(prefix)
        for n, v in sorted(data["secrets"].items()):
            if under_prefix(n, prefix) and secret_value(v) != "":
                out["_".join(path_parts(n)[len(pfx):])] = secret_value(v)
    return out


def secret_rows(data: dict, names: list) -> list:
    """What a program may know about each secret: everything but values."""
    rows = []
    for n in names:
        e = data["secrets"][n]
        parts = path_parts(n)
        rows.append({"name": n, "project": "/".join(parts[:-1]), "key": parts[-1],
                     "has_value": bool(secret_value(e)),
                     "fields": sorted(secret_fields(e)),
                     "has_notes": bool(secret_notes(e)),
                     "tags": secret_tags(e), "changed": secret_changed(e),
                     "rotate_days": secret_rotate_days(e), "due": rotation_due(e)})
    return rows


