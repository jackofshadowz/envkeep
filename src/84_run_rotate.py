# --------------------------------------------------------------------------- #
# Running a command with secrets, and key rotation
# --------------------------------------------------------------------------- #

def cmd_run(args):
    """Run a command with a project's secrets in its environment.

        envkeep run my-app -- npm start

    The values go straight from the vault into the child process. Nothing is
    printed, nothing is written to disk, and nothing lands in the calling
    shell — or in the transcript of the agent that typed it.
    """
    cfg = require_config()
    maybe_autolock(cfg)
    command = list(args.command)
    if command[:1] == ["--"]:
        command = command[1:]
    if not command:
        die("nothing to run. Usage: envkeep run PROJECT -- COMMAND [ARGS…]")
    data = decrypt_vault(cfg)
    extra = project_env(data, args.prefix)
    found = len(extra)
    if not found:
        die(f"no secrets under '{args.prefix}'. Try `envkeep folders`.")
    env = {k: v for k, v in os.environ.items()
           if k not in ("ENVKEEP_MACHINE_KEY", "ENVKEEP_MACHINE_KEY_FILE")}
    env.update(extra)
    log_access(cfg, "run", f"{args.prefix} ({found})")
    try:
        os.execvpe(command[0], command, env)
    except OSError as e:
        die(f"could not run {command[0]}: {e.strerror or e}", 127)


@mutating
def cmd_note(args):
    """Show, set, or clear a secret's note (freeform metadata, never exported)."""
    cfg = require_config()
    text = args.text
    if args.stdin:
        if text is not None:
            die("give the note as an argument or with --stdin, not both.")
        text = sys.stdin.read().rstrip("\n")   # before git/age can inherit stdin
        if not text:
            die("--stdin was given but there was nothing on stdin.")
    writing = args.clear or text is not None
    if writing:
        git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    name = entry_for_write(data, args.name, args.create and text is not None)
    entry = data["secrets"].get(name, "")
    if not writing:
        cur = secret_notes(entry)
        print(cur if cur else "(no note)")
        fields = secret_fields(entry)
        if fields and not cur:
            # a bare "(no note)" hides the fact that metadata lives elsewhere
            sys.stdout.flush()                     # keep the two lines in order
            info("(this secret has extra fields: " + ", ".join(sorted(fields)) + ")")
        return
    data["secrets"][name] = with_meta(entry, notes="" if args.clear else text)
    require_content(name, data["secrets"][name])
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"{'clear note on' if args.clear else 'note on'} {name}")
    log_access(cfg, "note", name)
    print(f"✓ {'Cleared' if args.clear else 'Set'} note on {name}")


@mutating
def cmd_field(args):
    """Add, read, list, or remove a secret's extra fields (e.g. USERNAME, URL).

    Fields are metadata stored alongside the secret — they are NOT injected by
    `envkeep env` and the access log records names only, never values.

        envkeep field app/LOGIN                       # list field names
        envkeep field app/LOGIN USERNAME              # print one field's value
        printf '%s' "$V" | envkeep field app/LOGIN PASSWORD --set   # set a field
        envkeep field app/LOGIN USERNAME=ops@x        # set a field (value on argv)
        envkeep field app/LOGIN USERNAME --rm         # remove a field

    Fields hold credentials as often as the primary value does — a password next
    to its URL, a client secret next to its ID — so `--set` takes the value the
    same way `envkeep set` does: off stdin, never off argv. The `KEY=VALUE` form
    still works and still warns.
    """
    cfg = require_config()
    spec = args.spec
    if args.set and args.rm:
        die("`--set` and `--rm` do opposite things — pick one.")
    if args.set and spec is None:
        die("`--set` needs the field key: "
            + pipe_hint("field", "NAME", "KEY", "--set"))
    if args.set and "=" in spec:
        die("with `--set` give just the field key — the value comes from stdin, "
            "not from KEY=VALUE. That is the whole point: argv is logged.")
    # Drain stdin before `git pull`/`age` can inherit and swallow the value.
    piped = None
    if args.set and not sys.stdin.isatty():
        piped = sys.stdin.read()
    mutate = spec is not None and ("=" in spec or args.rm or args.set)
    if mutate:
        git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    name = entry_for_write(data, args.name,
                           args.create and spec is not None and not args.rm)
    entry = data["secrets"].get(name, "")
    fields = secret_fields(entry)

    if spec is None:                              # list field names
        if not fields:
            info("(no extra fields)")
            return
        for k in sorted(fields):
            print(k)
        return

    if args.set:                                  # set, value off stdin/prompt
        key = spec.strip()
        if not key:
            die("field key is empty.")
        val = read_secret_value("field", f"field {key} on {name}",
                                pipe_hint("field", name, key, "--set"), None, piped)
        fields[key] = val
        action = f"set field {key}"
    elif "=" in spec:                             # set, value off argv
        key, val = spec.split("=", 1)
        key = key.strip()
        if not key:
            die("field key is empty.")
        read_secret_value("field", f"field {key} on {name}",
                          pipe_hint("field", name, key, "--set"), val, None)
        fields[key] = val
        action = f"set field {key}"
    elif args.rm:                                 # remove
        key = resolve_name(fields, spec.strip(), what="field")
        del fields[key]
        action = f"remove field {key}"
    else:                                         # read one field's value
        key = resolve_name(fields, spec.strip(), what="field")
        sys.stdout.write(fields[key])
        if sys.stdout.isatty():
            sys.stdout.write("\n")
        return

    data["secrets"][name] = with_meta(entry, fields=fields)
    require_content(name, data["secrets"][name])
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"{action} on {name}")
    log_access(cfg, "field", name)
    # Shape, not value — same contract as `set` and `show`, so a caller can
    # confirm what landed without printing a credential into a transcript.
    shape = f"  ({value_shape(val)})" if action.startswith("set field") else ""
    print(f"✓ {action[0].upper() + action[1:]} on {name}{shape}")


@mutating
def cmd_tag(args):
    """Show, add, or remove a secret's tags (labels used to group & filter).

    Tags are metadata — like notes/fields they are stored with the secret but
    are NEVER injected by `envkeep env`, and the access log records names only.

        envkeep tag app/DB_URL                  # list this secret's tags
        envkeep tag app/DB_URL prod db          # add 'prod' and 'db'
        envkeep tag app/DB_URL --rm db          # remove 'db'
        envkeep tag app/DB_URL --clear          # remove every tag
    """
    cfg = require_config()
    # tokens may be space- or comma-separated: "prod,db" == "prod db"
    add = {norm_tag(t) for raw in (args.tags or []) for t in raw.split(",") if norm_tag(t)}
    rm = {norm_tag(t) for raw in (args.rm or []) for t in raw.split(",") if norm_tag(t)}
    writing = bool(add) or bool(rm) or args.clear
    if writing:
        git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    name = resolve_name(data["secrets"], args.name)
    entry = data["secrets"][name]
    tags = set(secret_tags(entry))

    if not writing:                               # list current tags
        if not tags:
            info("(no tags)")
            return
        for t in sorted(tags):
            print(t)
        return

    new = tags | add
    new -= (set(tags) if args.clear else set())   # --clear drops everything first
    new -= rm
    if new == tags:
        info("(no change)")
        return
    data["secrets"][name] = with_meta(entry, tags=sorted(new))
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"tag {name}")
    log_access(cfg, "tag", name)
    added = sorted(new - tags)
    removed = sorted(tags - new)
    bits = []
    if added:
        bits.append("+" + ", +".join(added))
    if removed:
        bits.append("-" + ", -".join(removed))
    print(f"✓ Tags on {name}: {'; '.join(bits)}")


def cmd_tags(args):
    """List every tag used across the vault, with how many secrets carry it."""
    cfg = require_config()
    data = decrypt_vault(cfg)
    counts = {}
    for entry in data["secrets"].values():
        for t in secret_tags(entry):
            counts[t] = counts.get(t, 0) + 1
    if not counts:
        info("(no tags yet — add one with `envkeep tag NAME <tag>`)")
        return
    width = max(len(t) for t in counts)
    for t in sorted(counts):
        print(f"{t.ljust(width)}  {counts[t]}")


def cmd_members(args):
    cfg = require_config()
    rf = recipients_file(cfg)
    if not rf.exists():
        info("(no recipients yet)")
        return
    print(rf.read_text().rstrip())


@mutating
def cmd_add_member(args):
    cfg = require_config()
    git_sync_pull(cfg)
    if not args.pubkey.startswith("age1"):
        die("that doesn't look like an age public key (should start 'age1').")
    rf = recipients_file(cfg)
    if args.pubkey in read_recipients(cfg):
        info("Already a recipient — nothing to do.")
        return
    with rf.open("a") as f:
        f.write(f"{args.alias} = {args.pubkey}\n")
    # re-encrypt so the new member can decrypt
    data = decrypt_vault(cfg)
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"add member {args.alias}")
    print(f"✓ Added {args.alias} and re-encrypted the vault for all members.")


def cmd_pubkey(args):
    print(age_pubkey())


@mutating
def cmd_remove_member(args):
    """Revoke a member by alias or public key, then re-encrypt for the rest."""
    cfg = require_config()
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)                 # needs the current key (may raise Locked)
    rf = recipients_file(cfg)
    if not rf.exists():
        die("no recipients file.")
    target = args.who.strip()
    kept, removed = [], []
    for line in rf.read_text().splitlines():
        s = line.strip()
        if not s or s.startswith("#"):
            kept.append(line)
            continue
        alias = s.split("=")[0].strip() if "=" in s else ""
        key = s.split("=")[-1].strip()
        if target in (alias, key):
            removed.append(key)
        else:
            kept.append(line)
    if not removed:
        die(f"no member matching '{target}'. See `envkeep members`.")
    if age_pubkey() in removed:
        die("refusing to remove your own key (you'd lose access). "
            "Use `envkeep rotate-identity` instead.")
    rf.write_text("\n".join(kept) + ("\n" if kept else ""))
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"remove member {target}")
    log_access(cfg, "remove-member", target)
    print(f"✓ Removed {len(removed)} member(s) and re-encrypted the vault for the rest.")
    print("  ⚠ Rotate any secrets they knew — they may keep an old plaintext copy.")


@mutating
def cmd_rotate_identity(args):
    """Generate a fresh vault key, update recipients, and re-encrypt the vault.

    Everything that can fail — the prompts, key generation, the re-encryption
    and its read-back check — happens before the old key is let go. If any
    step fails, recipients.txt and the key files are put back exactly as they
    were, so a typo in a prompt can never leave a vault nobody can write to.
    """
    cfg = require_config()
    need("age")
    need("age-keygen")
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)                 # decrypt with the current key first
    old_pub = age_pubkey()
    was_protected = key_protected(cfg)
    new_pass = None
    if was_protected:                         # ask before anything is touched
        require_tty("rotate-identity")
        new_pass = ask_new_passphrase("New passphrase for the rotated key: ")

    tmpdir = Path(tempfile.mkdtemp())
    tmp = tmpdir / "newid.txt"
    r = subprocess.run(["age-keygen", "-o", str(tmp)], capture_output=True, text=True)
    if r.returncode != 0:
        die(f"age-keygen failed: {r.stderr.strip()}")
    new_pub = subprocess.run(["age-keygen", "-y", str(tmp)],
                             capture_output=True, text=True).stdout.strip()

    rf = recipients_file(cfg)
    watched = [rf, IDENTITY_FILE, ENC_IDENTITY, SESSION_ID, SESSION_EXP]
    saved = {p: (p.read_bytes() if p.exists() else None) for p in watched}

    def put_back():
        for path, content in saved.items():
            if content is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(content)
                if path != rf:
                    path.chmod(0o600)

    try:
        # swap our public key in recipients (old -> new)
        lines = rf.read_text().splitlines() if rf.exists() else []
        out, replaced = [], False
        for line in lines:
            if old_pub in line:
                out.append(line.replace(old_pub, new_pub)); replaced = True
            else:
                out.append(line)
        if not replaced:
            out.append(f"{getpass.getuser()} = {new_pub}")
        rf.write_text("\n".join(out) + "\n")

        # install the new identity (re-protected with a passphrase if it was)
        if was_protected:
            if not encrypt_identity(new_pass, src=tmp):
                die("failed to encrypt the new key.")
            clear_session()
            if not start_session(cfg, new_pass):
                die("the rotated key did not read back.")
        else:
            shutil.copy(tmp, IDENTITY_FILE)
            IDENTITY_FILE.chmod(0o600)
        # re-encrypt to the updated recipients; this also proves the new key
        # can read the result before the old vault is replaced
        if os.environ.get("ENVKEEP_TEST_FAIL_ROTATE"):
            die("simulated failure while re-encrypting")
        encrypt_vault(cfg, data)
    except BaseException:
        put_back()
        info("Nothing was changed: the old key and recipients are back in place.")
        raise
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    if was_protected and auto_unlock_on(cfg):
        kc_set("passphrase", new_pass, UNLOCK_KC_SERVICE)
    git_commit_push(cfg, "rotate identity key")
    log_access(cfg, "rotate-identity")
    print("✓ Rotated your vault key and re-encrypted the vault.")
    print(f"  old: {old_pub}")
    print(f"  new: {new_pub}")
    print("  If the old key may be compromised, rotate the secret VALUES too.")


