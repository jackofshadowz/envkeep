# --------------------------------------------------------------------------- #
# Machine keys: one project's secrets for a sandbox, a CI job, another computer
# --------------------------------------------------------------------------- #

@mutating
def cmd_machine_add(args):
    """Give a machine its own key that opens only the named project(s)."""
    cfg = require_config()
    need("age")
    need("age-keygen")
    name = args.name.strip().lower()
    if not MACHINE_NAME.match(name):
        die("a machine name is lowercase letters, digits, - and _ (for example: e2b-tests).")
    projects = [x.strip().strip("/") for x in args.projects.split(",") if x.strip()]
    if not projects:
        die("name at least one project. Usage: envkeep machine add NAME PROJECT[,PROJECT]")
    key_out = Path(args.key_out).expanduser() if args.key_out else None
    if key_out is None and not (have_tty() and sys.stdout.isatty()):
        die("the new key would be printed, and this is not a terminal. Write it "
            "to a file instead: --key-out PATH")
    if key_out is not None and key_out.exists():
        die(f"{key_out} already exists — choose another path.")
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    machines = data.setdefault("machines", {})
    if name in machines:
        die(f"a machine named '{name}' already exists. Remove it first to issue a new key.")
    for proj in projects:
        if not any(under_prefix(n, proj) for n in data["secrets"]):
            info(f"warning: nothing is stored under '{proj}' yet.")
    tmpdir = Path(tempfile.mkdtemp(prefix="envkeep-"))
    try:
        kf = tmpdir / "key"
        r = subprocess.run(["age-keygen", "-o", str(kf)], capture_output=True, text=True)
        if r.returncode != 0:
            die(f"age-keygen failed: {r.stderr.strip()}")
        secret = next(ln for ln in kf.read_text().splitlines()
                      if ln.startswith("AGE-SECRET-KEY-"))
        pub = subprocess.run(["age-keygen", "-y", str(kf)], capture_output=True,
                             text=True).stdout.strip()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    machines[name] = {"pubkey": pub, "projects": projects, "added": now_iso(),
                      "fetch": bundle_fetch_id(secret)}
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"add machine {name}")
    log_access(cfg, "machine-add", f"{name} ({', '.join(projects)})")
    bundle = machines_dir(cfg) / f"{name}.age"
    print(f"✓ Machine '{name}' can read: {', '.join(projects)}", file=sys.stderr)
    print(f"  bundle  {bundle}   (ciphertext; kept up to date on every change)",
          file=sys.stderr)
    if key_out is not None:
        fd = os.open(str(key_out), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(secret + "\n")
        print(f"  key     {key_out}   (this is the only copy)", file=sys.stderr)
    else:
        print("  key     shown once, below. Store it as a secret on that machine.",
              file=sys.stderr)
        print(secret)
    url = (cfg.get("backup") or {}).get("bundle_url", "")
    print("  On the machine, with envkeep and age installed:\n"
          f"    ENVKEEP_BUNDLE={url or name + '.age'} ENVKEEP_MACHINE_KEY=… envkeep run "
          f"{projects[0]} -- COMMAND", file=sys.stderr)
    if _backup_ready(cfg.get("backup") or {}):
        print("  The bundle is uploaded to your backup bucket with the next backup"
              + ("." if url else ";\n  `envkeep machine url --help` says how a machine "
                 "can fetch it from there."), file=sys.stderr)


def cmd_machine_list(args):
    cfg = require_config()
    machines = decrypt_vault(cfg).get("machines") or {}
    if not machines:
        info("(no machine keys — `envkeep machine add NAME PROJECT` makes one)")
        return
    for name in sorted(machines):
        m = machines[name]
        up = read_state(BUNDLE_STATE).get(m.get("fetch", ""), {})
        print(f"{name}\t {', '.join(m.get('projects', []))}\t added "
              f"{m.get('added', '?')[:10]}\t {machines_dir(cfg) / (name + '.age')}\t "
              + (f"uploaded {up['when'][:16]}" if up.get("when") else "not uploaded"))


@mutating
def cmd_machine_rm(args):
    cfg = require_config()
    git_sync_pull(cfg)
    data = decrypt_vault(cfg)
    machines = data.get("machines") or {}
    if args.name not in machines:
        die(f"no machine named '{args.name}'.")
    gone = machines.pop(args.name)
    if not machines:
        data.pop("machines", None)
    encrypt_vault(cfg, data)
    git_commit_push(cfg, f"remove machine {args.name}")
    log_access(cfg, "machine-remove", args.name)
    print(f"✓ Removed machine '{args.name}' and its bundle.")
    info(f"  A copy of the old bundle still opens with its key. If that key may "
         f"have leaked, rotate the secrets under: {', '.join(gone.get('projects', []))}")


def cmd_machine_export(args):
    """Print a machine's bundle (ciphertext) so it can be copied to that machine."""
    cfg = require_config()
    f = machines_dir(cfg) / f"{args.name}.age"
    if not f.is_file():
        die(f"no machine named '{args.name}'.")
    if args.output:
        Path(args.output).expanduser().write_bytes(f.read_bytes())
        print(f"✓ Wrote {args.output}  (ciphertext — safe to copy or commit)")
    else:
        sys.stdout.write(f.read_text())




def cmd_machine_url(args):
    """Record (or show) the address machines fetch their bundles from."""
    cfg = require_config()
    b = cfg.get("backup") or {}
    if args.url is None:
        print(b.get("bundle_url") or "(not set)")
        return
    if args.url in ("off", "none", ""):
        b.pop("bundle_url", None)
        print("✓ Cleared. Machines need their bundle copied to them again.")
    else:
        if not args.url.lower().startswith("https://"):
            die("the address must start with https://")
        b["bundle_url"] = args.url.rstrip("/") + "/"
        print(f"✓ Machines fetch their bundles from {b['bundle_url']}")
        print("  On a machine:  ENVKEEP_BUNDLE=" + b["bundle_url"]
              + " ENVKEEP_MACHINE_KEY=… envkeep run PROJECT -- COMMAND")
    cfg["backup"] = b
    save_config(cfg)


def cmd_pull(args):
    """On a machine: download its bundle to a file, to use without a network."""
    where = args.url or bundle_path()
    if not is_url(where):
        die("give the address bundles are published at: envkeep pull https://…")
    blob = fetch_bundle(where, machine_key_text())
    out = Path(args.output).expanduser()
    out.write_bytes(blob)
    out.chmod(0o600)
    print(f"✓ Wrote {out}  (ciphertext; only this machine's key opens it)")
    print(f"  ENVKEEP_BUNDLE={out} ENVKEEP_MACHINE_KEY=… envkeep run PROJECT -- COMMAND")
