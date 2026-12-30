# --------------------------------------------------------------------------- #
# Recovery: a new computer, the backup, and the passphrase
# --------------------------------------------------------------------------- #

def adopt_snapshot(cfg: dict, src: Path, vdir: Path) -> dict:
    """Put a restored snapshot in place as this machine's vault and key."""
    vault = src / "vault.age"
    if not vault.is_file() or not vault.read_bytes().startswith(_AGE_HEADERS):
        raise ValueError(f"{src} holds no vault.age")
    key = src / "identity.enc"
    has_key = key.is_file() and key.read_bytes().startswith(_AGE_HEADERS)
    vdir.mkdir(parents=True, exist_ok=True)
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_DIR.chmod(0o700)
    shutil.copyfile(vault, vdir / "vault.age")
    if (src / "recipients.txt").is_file():
        shutil.copyfile(src / "recipients.txt", vdir / "recipients.txt")
    if has_key:
        shutil.copyfile(key, ENC_IDENTITY)
        ENC_IDENTITY.chmod(0o600)
        cfg["key_protected"] = True
    cfg["vault_dir"] = str(vdir)
    cfg.setdefault("auto_git", True)
    save_config(cfg)
    gi = vdir / ".gitignore"
    if not gi.exists():
        gi.write_text("# never commit private keys or plaintext\n"
                      "identity.txt\n*.tmp\n.env\n*.plaintext\n")
    if shutil.which("git") and not is_git_repo(cfg):
        git(cfg, "init", "-q")
        git(cfg, "add", "vault.age", "recipients.txt", ".gitignore")
        git(cfg, "commit", "-q", "-m", "recovered from backup")
    return {"key": has_key}


def cmd_recover(args):
    """Set this computer up from the offsite backup.

        envkeep recover --wrangler --bucket NAME
        envkeep recover --account ID --bucket NAME --key-id ID   (secret on stdin)
        envkeep recover --from FOLDER        a snapshot that is already here

    For a machine with no vault yet. It downloads the newest snapshot, checks
    every file against its checksum, and puts the vault and the encrypted key
    in place. The passphrase is then the only thing still needed.
    """
    need("age")
    cfg = load_config()
    vdir = Path(args.vault_dir or cfg.get("vault_dir") or "~/env-secrets-vault").expanduser()
    if (vdir / "vault.age").exists():
        die(f"there is already a vault at {vdir}. `recover` is for a computer that has "
            f"none; to look inside a snapshot use `envkeep backup restore --to DIR`.")
    if ENC_IDENTITY.exists() or IDENTITY_FILE.exists():
        die(f"there is already a key in {CONFIG_DIR}. Move it away first if this "
            f"computer should take the key from the backup.")
    tmp = None
    try:
        if args.source:
            src, snap = Path(args.source).expanduser(), None
            if not src.is_dir():
                die(f"no such folder: {src}")
        else:
            if not args.bucket:
                die("say where the backup is: --wrangler --bucket NAME, or --account ID "
                    "--bucket NAME --key-id ID, or --from FOLDER.")
            if args.wrangler:
                _backup_cli(backup_configure, cfg, bucket=args.bucket, key_id="",
                            secret=None, prefix=args.prefix, with_key=True, wrangler=True)
            else:
                if not args.key_id:
                    die("give --key-id (an R2 access key ID), or use --wrangler.")
                secret = None
                if not os.environ.get("ENVKEEP_BACKUP_SECRET"):
                    secret = read_secret_value(
                        "recover", "the bucket's secret access key",
                        "printf '%s' \"$R2_SECRET\" | envkeep recover --account … "
                        "--bucket … --key-id …", None,
                        None if sys.stdin.isatty() else sys.stdin.read())
                _backup_cli(backup_configure, cfg, account=args.account or "",
                            bucket=args.bucket, key_id=args.key_id, secret=secret,
                            prefix=args.prefix, endpoint=args.endpoint or "", with_key=True)
            tmp = Path(tempfile.mkdtemp(prefix="envkeep-recover-"))
            src = tmp / "snapshot"
            snap = _backup_cli(backup_restore, cfg, src, args.snapshot)
        try:
            r = adopt_snapshot(cfg, src, vdir)
        except ValueError as e:
            die(str(e))
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
    log_access(cfg, "recover", snap["id"] if snap else "from a folder")
    print(f"✓ Vault restored to {vdir}"
          + (f" from snapshot {snap['id']} (every file matched its checksum)." if snap else "."))
    if r["key"]:
        print(f"✓ Your encrypted key is in {CONFIG_DIR}.")
        print("  Next, in a terminal:  envkeep unlock --remember   (asks for your passphrase)")
        print("  Then:                 envkeep doctor")
    else:
        print("✗ The snapshot holds no key, so the vault cannot be opened yet.")
        print(f"  Copy your key file to {ENC_IDENTITY} (passphrase-protected) or")
        print(f"  {IDENTITY_FILE} (unprotected), then run `envkeep doctor`.")
        sys.exit(1)


SHEET_HTML = r"""<!doctype html>
<html lang="en"><meta charset="utf-8">
<title>Envkeep recovery sheet</title>
<style>
  @page { margin: 18mm }
  body { font: 11.5pt/1.5 Charter, "Iowan Old Style", Georgia, serif; color: #000;
         max-width: 170mm; margin: 12mm auto; }
  h1 { font-size: 22pt; margin: 0 0 2mm }
  h2 { font-size: 13pt; margin: 9mm 0 2mm; border-bottom: 1px solid #000; padding-bottom: 1mm }
  p, li { margin: 0 0 2mm }
  code, pre { font: 10pt/1.45 Menlo, Consolas, monospace }
  pre { margin: 1mm 0 3mm; padding: 2.5mm 3mm; border: 1px solid #999; white-space: pre-wrap;
        word-break: break-all }
  table { border-collapse: collapse; width: 100% }
  td { padding: 1mm 3mm 1mm 0; vertical-align: top }
  td:first-child { width: 42mm; color: #444 }
  .write { border-bottom: 1px solid #000; height: 11mm; margin: 2mm 0 4mm }
  .warn { border: 2px solid #000; padding: 3mm 4mm; margin: 4mm 0 }
  .small { font-size: 9.5pt; color: #444 }
  @media screen { body { padding: 0 6mm } }
</style>
<h1>Envkeep recovery sheet</h1>
<p class="small">Made __MADE__ on __HOST__. Print it, keep the paper somewhere that is not
this computer, then delete the file. It holds no secret and no key.</p>
__WARNINGS__
<h2>What you need</h2>
<ol>
  <li>Your passphrase. Without it nothing below works, and nobody can reset it.</li>
  <li>__ACCESS__</li>
  <li>A Mac with a terminal.</li>
</ol>
<p>Passphrase, in your handwriting (or write where it is kept):</p>
<div class="write"></div>

<h2>Where the backup is</h2>
<table>__WHERE__</table>

<h2>On the new computer</h2>
<ol>
__STEPS__
</ol>
<p class="small">The download is checked file by file. The vault and the key in the backup are
encrypted; only the passphrase opens them.</p>

<h2>If the bucket cannot be reached</h2>
<p>Any copy of the vault folder (<code>vault.age</code>, <code>recipients.txt</code>) together
with the encrypted key (<code>identity.enc</code>) is enough: put the three files in one folder
and run <code>envkeep recover --from FOLDER</code>. A Time Machine backup of
<code>__VAULT__</code> and <code>__CONFIG__</code> has them.</p>

<h2>Who can open the vault</h2>
<table>__RECIPIENTS__</table>
</html>
"""


def recovery_sheet(cfg: dict) -> str:
    import html
    import socket
    e = html.escape
    b = cfg.get("backup") or {}
    ready = _backup_ready(b)
    st = backup_status(cfg)
    warnings, where = [], []
    if not ready:
        warnings.append("No offsite backup is set up. If this computer is lost, the vault "
                        "is lost with it. Run <code>envkeep backup setup --help</code>, then "
                        "make this sheet again.")
    elif not key_protected(cfg):
        warnings.append("Your key has no passphrase, so it is never uploaded: the backup "
                        "holds the vault but not the key that opens it. Run "
                        "<code>envkeep protect-key</code>, then make this sheet again.")
    elif not b.get("with_key"):
        warnings.append("The backup does not include your encrypted key. Keep a copy of "
                        f"<code>{e(str(ENC_IDENTITY))}</code> somewhere else, or run "
                        "<code>envkeep backup --with-key</code>.")
    if ready and not st["last"]:
        warnings.append("No snapshot has been uploaded yet. Run <code>envkeep backup</code>.")
    if ready and st["error"]:
        warnings.append("The last backup failed: " + e(st["error"]))
    prefix = b.get("prefix", "")
    if ready:
        wr = b.get("transport") == "wrangler"
        where += [("Bucket", f"<code>{e(b['bucket'])}</code>"),
                  ("Folder in it", f"<code>{e(prefix or '(none)')}</code>"),
                  ("Reached through", "Cloudflare R2, with wrangler's login" if wr
                   else f"<code>{e(b.get('endpoint', ''))}</code>, access key ID "
                        f"<code>{e(b.get('key_id', ''))}</code>"),
                  ("Newest snapshot", e(st["last_id"] or "none yet")
                   + (f", checked {e(st['verified'][:10])}" if st["verified"] else
                      ", never test-restored")),
                  ("Key in the backup", "yes, passphrase-encrypted"
                   if b.get("with_key") and key_protected(cfg) else "no"),
                  ("Snapshots kept", str(st["keep"]))]
        access = ("A login to the Cloudflare account that owns the bucket."
                  if wr else "The bucket's secret access key (it is in this Mac's "
                             "Keychain; keep a copy with your passwords).")
        cmd = "envkeep recover --wrangler" if wr else "envkeep recover"
        if not wr:
            acct = re.match(r"https://([0-9a-f]+)\.r2\.cloudflarestorage\.com$",
                            b.get("endpoint", ""))
            cmd += (f" --account {acct.group(1)}" if acct
                    else f" --endpoint {shlex.quote(b.get('endpoint', ''))}")
            cmd += f" --key-id {shlex.quote(b.get('key_id', ''))}"
        cmd += f" --bucket {shlex.quote(b['bucket'])}"
        if prefix != "envkeep/":
            cmd += f" --prefix {shlex.quote(prefix)}"
        steps = ["Install age: <code>brew install age</code>",
                 "Install envkeep: <code>brew install jackofshadowz/tap/envkeep</code>"
                 " (or see github.com/jackofshadowz/envkeep)"]
        if wr:
            steps.append("Sign in to Cloudflare: <code>npx wrangler login</code>")
        steps += [f"Fetch the vault and the key:<pre>{e(cmd)}</pre>"
                  + ("" if wr else "It asks for the bucket's secret access key."),
                  "Unlock with the passphrase: <code>envkeep unlock --remember</code>",
                  "Check everything: <code>envkeep doctor</code>"]
    else:
        where.append(("Backup", "not set up"))
        access = "A copy of the vault folder and of your key file (see below)."
        steps = ["Install age: <code>brew install age</code>",
                 "Install envkeep: <code>brew install jackofshadowz/tap/envkeep</code>",
                 "Put vault.age, recipients.txt and identity.enc in one folder, then "
                 "<code>envkeep recover --from FOLDER</code>",
                 "Unlock with the passphrase: <code>envkeep unlock --remember</code>"]
    recips = read_members(cfg)
    rows = "".join(f"<tr><td>{e(r['alias'] or 'unnamed')}</td><td><code>{e(r['key'])}</code>"
                   f"</td></tr>" for r in recips) or "<tr><td>nobody listed</td><td></td></tr>"
    out = SHEET_HTML
    for mark, text in (
            ("__MADE__", e(now_iso()[:16].replace("T", " "))),
            ("__HOST__", e(socket.gethostname())),
            ("__WARNINGS__", "".join(f'<p class="warn">{w}</p>' for w in warnings)),
            ("__ACCESS__", access),
            ("__WHERE__", "".join(f"<tr><td>{k}</td><td>{v}</td></tr>" for k, v in where)),
            ("__STEPS__", "".join(f"  <li>{s}</li>\n" for s in steps)),
            ("__VAULT__", e(_tilde(str(vault_dir(cfg))))),
            ("__CONFIG__", e(_tilde(str(CONFIG_DIR)))),
            ("__RECIPIENTS__", rows)):
        out = out.replace(mark, text)
    return out, warnings


def cmd_recovery_sheet(args):
    """Write a page to print: how to get the vault back on a new computer."""
    cfg = require_config()
    if cfg.get("bundle"):
        die("the recovery sheet is made on the machine that holds the vault.")
    page, warnings = recovery_sheet(cfg)
    out = Path(args.output).expanduser()
    out.write_text(page)
    out.chmod(0o600)
    cfg["recovery_sheet"] = now_iso()
    save_config(cfg)
    log_access(cfg, "recovery-sheet")
    print(f"✓ Wrote {out}")
    print("  Open it, print it, write your passphrase on the paper (or where it is kept),")
    print("  and delete the file. It holds no secret and no key.")
    for w in warnings:
        info("  ! " + re.sub(r"<[^>]+>", "", w))
    if args.open:
        webbrowser.open(out.as_uri())
