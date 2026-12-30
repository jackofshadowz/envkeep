# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #

@mutating
def cmd_init(args):
    need("age")
    need("age-keygen")
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)

    if args.vault_dir is None and not have_tty():
        die_channel(
            "TTY",
            "`envkeep init` needs to ask where the vault lives and this process "
            "has no terminal",
            "pass the path instead: envkeep init --vault-dir ~/env-secrets-vault")

    # 1. identity key
    if not IDENTITY_FILE.exists():
        info("Generating your personal age key…")
        r = subprocess.run(["age-keygen", "-o", str(IDENTITY_FILE)],
                           capture_output=True, text=True)
        if r.returncode != 0:
            die(f"age-keygen failed: {r.stderr.strip()}")
        IDENTITY_FILE.chmod(0o600)
    pub = age_pubkey()

    # 2. vault dir
    default_dir = args.vault_dir or input(
        "Path to the shared vault repo/folder "
        "[~/env-secrets-vault]: ").strip() or "~/env-secrets-vault"
    vdir = Path(default_dir).expanduser()
    vdir.mkdir(parents=True, exist_ok=True)

    cfg = load_config()
    cfg["vault_dir"] = str(vdir)
    cfg.setdefault("auto_git", True)
    save_config(cfg)

    # 3. recipients: make sure we're in the list
    rf = recipients_file(cfg)
    existing = read_recipients(cfg)
    if pub not in existing:
        alias = getpass.getuser()
        with rf.open("a") as f:
            if not rf.exists() or rf.stat().st_size == 0:
                f.write("# age public keys of everyone who may read the vault\n")
            f.write(f"{alias} = {pub}\n")
        info(f"Added your key to {rf}")

    # 4. create empty vault if missing
    if not vault_file(cfg).exists():
        encrypt_vault(cfg, {"secrets": {}})
        info("Created empty vault.age")

    # 5. .gitignore safety
    gi = vdir / ".gitignore"
    if not gi.exists():
        gi.write_text("# never commit private keys or plaintext\n"
                      "identity.txt\n*.tmp\n.env\n*.plaintext\n")

    print()
    print("✓ Initialised.")
    print(f"  Your public key : {pub}")
    print(f"  Identity (PRIVATE, never share): {IDENTITY_FILE}")
    print(f"  Vault directory : {vdir}")
    print()
    print("Next:")
    print("  • Share your PUBLIC key above with a teammate so they can add you,")
    print("    or send teammates' keys to yourself and run `envkeep add-member`.")
    print("  • Add a secret — the value goes on stdin, never on the command line:")
    print("      printf '%s' \"$VALUE\" | envkeep set my-app/OPENAI_API_KEY")
    print("  • `envkeep sync` on each machine to load secrets into the Keychain.")
    print("  • Make the vault dir a private git repo for team sync (auto_git is on).")


# --- secret entries -------------------------------------------------------
# A vault secret is EITHER a plain string (legacy / simple) OR an enriched
# object {"value": str, "notes": str, "fields": {KEY: str}}. These helpers let
# every consumer treat the two shapes uniformly; an entry only "upgrades" to an
# object when notes/fields are actually attached, so existing vaults are
# untouched and the `get`/`env` contract (one raw value) never changes.

def secret_value(entry) -> str:
    """The primary secret string, whatever the entry's shape."""
    return entry.get("value", "") if isinstance(entry, dict) else (entry or "")


def secret_notes(entry) -> str:
    return entry.get("notes", "") if isinstance(entry, dict) else ""


def secret_fields(entry) -> dict:
    return dict(entry.get("fields", {})) if isinstance(entry, dict) else {}


def secret_tags(entry) -> list:
    """The entry's tags as a sorted, de-duplicated list (empty for bare strings)."""
    if not isinstance(entry, dict):
        return []
    return sorted({norm_tag(t) for t in entry.get("tags", []) if norm_tag(t)})


def norm_tag(tag: str) -> str:
    """Canonical form of a tag: trimmed, lower-cased, inner runs of whitespace
    collapsed to a single '-'. Returns '' for anything that isn't a usable tag."""
    t = " ".join((tag or "").split()).strip().lower().replace(" ", "-")
    return t


