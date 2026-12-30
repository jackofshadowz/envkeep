# --------------------------------------------------------------------------- #
# Arg parsing
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="envkeep",
        description="Secure ENV-secret manager (age vault + macOS Keychain).")
    p.add_argument("--version", action="version", version=f"envkeep {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("init", help="set up your key, vault and recipients")
    s.add_argument("--vault-dir", help="path to the shared vault repo/folder")
    s.set_defaults(func=cmd_init)

    s = sub.add_parser("sync", help="decrypt the vault into your Keychain (cache mode)")
    s.set_defaults(func=cmd_sync)

    s = sub.add_parser(
        "get", help="print one secret's value",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='quote the name or just type it as words — these are all the same:\n'
               '  envkeep get "zone cloudflare email"\n'
               '  envkeep get zone/cloudflare/email\n'
               '  envkeep get zone cloudflare email\n')
    s.add_argument("name", nargs="+", metavar="NAME",
                   help="secret name; case and separators (/ . _ - space) are ignored")
    s.add_argument("--previous", type=int, metavar="N",
                   help="print the value it had N changes ago (see `envkeep history`)")
    s.add_argument("--field", metavar="KEY",
                   help="print this extra field instead of the value "
                        "(see `envkeep show NAME`)")
    s.set_defaults(func=cmd_get)

    s = sub.add_parser("show", help="describe a secret without printing its value")
    s.add_argument("name", nargs="+", metavar="NAME")
    s.set_defaults(func=cmd_show)

    s = sub.add_parser(
        "ping", help="prove envkeep ran; report vault/key/TTY state",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="never decrypts, never prompts, never touches git — so no output at\n"
               "all means envkeep did not run, not that the vault is broken.\n")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.set_defaults(func=cmd_ping)

    s = sub.add_parser("doctor", help="check the setup for anything broken")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("lock", help="purge decrypted secrets / re-lock the key")
    s.set_defaults(func=cmd_lock)

    s = sub.add_parser("protect-key", help="encrypt the vault key with a passphrase")
    s.set_defaults(func=cmd_protect_key)

    s = sub.add_parser("unprotect-key", help="remove passphrase protection")
    s.set_defaults(func=cmd_unprotect_key)

    s = sub.add_parser(
        "unlock", help="unlock the passphrase-protected key",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="--remember keeps the passphrase in your login Keychain so envkeep\n"
               "unlocks by itself afterwards. The key file, and any backup of it,\n"
               "stays encrypted; the Keychain is locked whenever the Mac is.\n")
    s.add_argument("--remember", action="store_true",
                   help="unlock automatically from now on (no more prompts for agents)")
    s.add_argument("--forget", action="store_true",
                   help="stop unlocking automatically")
    s.set_defaults(func=cmd_unlock)

    s = sub.add_parser("config", help="view/change settings (cache, autolock, log)")
    s.add_argument("key", nargs="?", choices=["cache", "log", "autolock", "touchid"])
    s.add_argument("value", nargs="?")
    s.set_defaults(func=cmd_config)

    s = sub.add_parser("log", help="show the access log")
    s.add_argument("--tail", type=int, default=0, help="show only the last N lines")
    s.add_argument("--by", metavar="TEXT",
                   help="only lines mentioning this agent, folder, secret or action")
    s.set_defaults(func=cmd_log)

    s = sub.add_parser("list", help="list secret names (no values)")
    s.add_argument("prefix", nargs="?", help="only names under this folder/project")
    s.add_argument("--tag", action="append", metavar="TAG",
                   help="only secrets carrying this tag (repeat/comma-separate to require several)")
    s.add_argument("--json", action="store_true",
                   help="names, projects, fields, tags and dates as JSON — never values")
    s.set_defaults(func=cmd_list)

    s = sub.add_parser("use", help="record which project this repo uses (.envkeep file)")
    s.add_argument("project", nargs="?", help="project name (omit to show the current one)")
    s.set_defaults(func=cmd_use)

    s = sub.add_parser("folders", help="list folders/projects")
    s.set_defaults(func=cmd_folders)

    s = sub.add_parser("import", help="scan a dir for .env files and import them")
    s.add_argument("dir")
    s.add_argument("--project", help="project folder (default: directory name)")
    s.add_argument("--apply", action="store_true", help="import (default: dry run)")
    s.add_argument("--overwrite", action="store_true", help="replace existing secrets")
    s.set_defaults(func=cmd_import)

    s = sub.add_parser("env", help="print a whole folder as export/.env lines")
    s.add_argument("prefix", nargs="?",
                   help="folder/project name (default: the one in this repo's .envkeep)")
    s.add_argument("--dotenv", action="store_true",
                   help="KEY=VALUE lines (no 'export '), for writing a .env file")
    s.set_defaults(func=cmd_env)

    s = sub.add_parser(
        "set", help="add/update a secret (value on stdin)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="give the value on stdin — argv is world-readable via `ps` and is\n"
               "logged verbatim by agent harnesses:\n"
               "  printf '%s' \"$VALUE\" | envkeep set my-app/CRM_API_KEY\n"
               "one trailing newline is stripped. With a terminal and no stdin you\n"
               "get a hidden prompt; with neither, the command refuses.\n")
    s.add_argument("name")
    s.add_argument("value", nargs="?",
                   help="DISCOURAGED: value inline (exposed on argv). Pipe it "
                        "on stdin instead.")
    s.set_defaults(func=cmd_set)

    s = sub.add_parser(
        "backup", help="upload an encrypted snapshot to Cloudflare R2",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="only ciphertext is uploaded: vault.age, recipients.txt and, with\n"
               "--with-key, your passphrase-encrypted key. An unprotected key is\n"
               "never uploaded.\n\n"
               "  envkeep backup setup --wrangler --bucket NAME\n"
               "  envkeep backup setup --account ID --bucket NAME --key-id ID\n"
               "  envkeep backup                  take a snapshot\n"
               "  envkeep backup list             snapshots in the bucket\n"
               "  envkeep backup restore --to DIR download + verify the latest\n"
               "  envkeep backup verify           prove the latest snapshot restores\n"
               "  envkeep backup status\n"
               "  envkeep backup auto on|off      after every change (default on)\n"
               "  envkeep backup keep N           snapshots to keep (default 30)\n")
    s.add_argument("--with-key", action="store_true",
                   help="include your passphrase-encrypted key in this snapshot")
    s.add_argument("--no-key", action="store_true", help="leave the key out of this snapshot")
    s.add_argument("--auto", action="store_true", help=argparse.SUPPRESS)
    s.set_defaults(func=cmd_backup)
    bsub = s.add_subparsers(dest="backup_cmd", metavar="")
    b = bsub.add_parser("setup", help="connect a bucket (secret access key on stdin)")
    b.add_argument("--account", help="Cloudflare account ID")
    b.add_argument("--bucket", required=True)
    b.add_argument("--key-id", help="R2 access key ID")
    b.add_argument("--wrangler", action="store_true",
                   help="go through wrangler's existing login — no access key needed")
    b.add_argument("--prefix", default="envkeep/", help="folder inside the bucket")
    b.add_argument("--endpoint", help="S3 endpoint, for a bucket that is not on R2")
    b.add_argument("--with-key", action="store_true",
                   help="include the passphrase-encrypted key in every snapshot")
    b.set_defaults(func=cmd_backup_setup)
    b = bsub.add_parser("list", help="list snapshots")
    b.set_defaults(func=cmd_backup_list)
    b = bsub.add_parser("restore", help="download and verify a snapshot into a folder")
    b.add_argument("--to", required=True, metavar="DIR", help="an empty or new folder")
    b.add_argument("--snapshot", help="snapshot id (default: the latest)")
    b.set_defaults(func=cmd_backup_restore)
    b = bsub.add_parser("verify", help="prove the latest snapshot restores and opens")
    b.add_argument("--snapshot", help="snapshot id (default: the latest)")
    b.set_defaults(func=cmd_backup_verify)
    b = bsub.add_parser("status", help="show the backup settings and the last run")
    b.set_defaults(func=cmd_backup_status)
    b = bsub.add_parser("auto", help="back up after every change: on (default) or off")
    b.add_argument("value", choices=["on", "off"])
    b.set_defaults(func=cmd_backup_config)
    b = bsub.add_parser("keep", help="how many snapshots to keep (default 30)")
    b.add_argument("count", type=int)
    b.set_defaults(func=cmd_backup_config)

    s = sub.add_parser(
        "recover", help="set up a new computer from the offsite backup",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  envkeep recover --wrangler --bucket NAME\n"
               "  envkeep recover --account ID --bucket NAME --key-id ID\n"
               "  envkeep recover --from FOLDER     a snapshot that is already here\n"
               "for a computer with no vault yet. Afterwards: envkeep unlock --remember\n")
    s.add_argument("--from", dest="source", metavar="FOLDER",
                   help="a folder holding vault.age, recipients.txt and identity.enc")
    s.add_argument("--wrangler", action="store_true", help="go through wrangler's login")
    s.add_argument("--bucket")
    s.add_argument("--account", help="Cloudflare account ID")
    s.add_argument("--key-id", help="R2 access key ID (its secret is read from stdin)")
    s.add_argument("--prefix", default="envkeep/", help="folder inside the bucket")
    s.add_argument("--endpoint", help="S3 endpoint, for a bucket that is not on R2")
    s.add_argument("--snapshot", help="snapshot id (default: the latest)")
    s.add_argument("--vault-dir", metavar="DIR", help="where the vault goes "
                                                      "(default ~/env-secrets-vault)")
    s.set_defaults(func=cmd_recover)

    s = sub.add_parser("recovery-sheet",
                       help="write a page to print: how to get the vault back")
    s.add_argument("-o", "--output", metavar="FILE", default="~/envkeep-recovery-sheet.html")
    s.add_argument("--open", action="store_true", help="open it in the browser")
    s.set_defaults(func=cmd_recovery_sheet)

    s = sub.add_parser("mv", help="rename a secret or move it to another project")
    s.add_argument("old", metavar="NAME")
    s.add_argument("new", metavar="NEW_NAME")
    s.set_defaults(func=cmd_mv)

    s = sub.add_parser("rm", help="remove a secret (restorable for 30 days)")
    s.add_argument("name", nargs="+", metavar="NAME",
                   help="secret name; case and separators (/ . _ - space) are ignored")
    s.add_argument("--purge", action="store_true",
                   help="remove it for good, with no way back")
    s.set_defaults(func=cmd_rm)

    s = sub.add_parser("undelete", help="bring back a secret removed in the last 30 days")
    s.add_argument("name", nargs="+", metavar="NAME")
    s.set_defaults(func=cmd_undelete)

    s = sub.add_parser("trash", help="list removed secrets that can still be restored")
    s.set_defaults(func=cmd_trash)

    s = sub.add_parser("history", help="when a secret changed (never prints values)")
    s.add_argument("name", nargs="+", metavar="NAME")
    s.set_defaults(func=cmd_history)

    s = sub.add_parser("remind", help="be reminded to rotate a secret every N days")
    s.add_argument("name")
    s.add_argument("every", metavar="DAYS|off")
    s.set_defaults(func=cmd_remind)

    s = sub.add_parser("due", help="secrets due to be rotated")
    s.add_argument("--within", type=int, default=14, metavar="DAYS",
                   help="look this many days ahead (default 14)")
    s.set_defaults(func=cmd_due)

    s = sub.add_parser(
        "machine", help="keys for sandboxes, CI and other computers: one project each",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  envkeep machine add e2b-tests storefront --key-out ./e2b.key\n"
               "  envkeep machine export e2b-tests -o e2b-tests.age\n"
               "then, on that machine (needs envkeep and age, nothing else):\n"
               "  ENVKEEP_BUNDLE=e2b-tests.age ENVKEEP_MACHINE_KEY=… \\\n"
               "      envkeep run storefront -- npm test\n"
               "the machine can read those projects and nothing else, and cannot write.\n")
    msub = s.add_subparsers(dest="machine_cmd", required=True)
    m = msub.add_parser("add", help="issue a key that opens only the named project(s)")
    m.add_argument("name")
    m.add_argument("projects", metavar="PROJECT[,PROJECT]")
    m.add_argument("--key-out", metavar="PATH", help="write the new key to this file (0600)")
    m.set_defaults(func=cmd_machine_add)
    m = msub.add_parser("list", help="machines and what each can read")
    m.set_defaults(func=cmd_machine_list)
    m = msub.add_parser("rm", help="remove a machine and its bundle")
    m.add_argument("name")
    m.set_defaults(func=cmd_machine_rm)
    m = msub.add_parser("export", help="print a machine's bundle (ciphertext)")
    m.add_argument("name")
    m.add_argument("-o", "--output", metavar="FILE")
    m.set_defaults(func=cmd_machine_export)
    m = msub.add_parser(
        "url", help="where machines fetch their bundles from",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="every backup uploads each machine's bundle to the bucket as\n"
               "  <prefix>machines/<40 hex characters>.age\n"
               "the name comes from the machine's key, so only that machine can\n"
               "work it out, and the file is ciphertext only its key opens.\n"
               "Serve that folder over https (workers/bundles/ in the envkeep repo\n"
               "is a Cloudflare Worker that does exactly this), then:\n"
               "  envkeep machine url https://bundles.example.workers.dev\n"
               "and on the machine:\n"
               "  ENVKEEP_BUNDLE=https://bundles.example.workers.dev \\\n"
               "  ENVKEEP_MACHINE_KEY=… envkeep run my-app -- npm test\n")
    m.add_argument("url", nargs="?", help="https address, or `off`")
    m.set_defaults(func=cmd_machine_url)

    s = sub.add_parser("pull", help="on a machine: download its bundle to a file")
    s.add_argument("url", nargs="?", help="where bundles are published (default: ENVKEEP_BUNDLE)")
    s.add_argument("-o", "--output", metavar="FILE", default="envkeep-bundle.age")
    s.set_defaults(func=cmd_pull)

    s = sub.add_parser(
        "mcp", help="serve the vault to an agent over MCP (no tool returns a value)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  claude mcp add envkeep -- envkeep mcp\n"
               "tools: list_secrets, list_projects, describe_secret,\n"
               "       run_with_secrets, scan_for_leaks\n")
    s.set_defaults(func=cmd_mcp)

    s = sub.add_parser(
        "scan", help="find vault values left in files, logs or a commit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  envkeep scan                  this folder (what git would track)\n"
               "  envkeep scan logs/ out.txt    these files and folders\n"
               "  envkeep scan --staged         what is about to be committed\n"
               "  some-command | envkeep scan - \n"
               "  envkeep scan --install-hook   check every commit in this repo\n"
               "prints the file, the line and the secret's name — never a value.\n"
               "exit status 1 when something is found.\n")
    s.add_argument("paths", nargs="*", metavar="PATH", help="files or folders (default: .)")
    s.add_argument("--staged", action="store_true", help="scan what git has staged")
    s.add_argument("--all", action="store_true",
                   help="include files git ignores (a local .env will show up)")
    s.add_argument("--install-hook", action="store_true",
                   help="add a git pre-commit hook that runs `scan --staged`")
    s.add_argument("--hook", action="store_true", help=argparse.SUPPRESS)
    s.set_defaults(func=cmd_scan)

    s = sub.add_parser(
        "sweep", help="find vault values written down in transcripts, history or .env files",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  envkeep sweep               agent transcripts and shell history\n"
               "  envkeep sweep ~/code        …and every .env file under ~/code\n"
               "  envkeep sweep --files 3     also list up to 3 files per secret\n"
               "prints the secret's name and where it was found — never a value.\n"
               "values shorter than 8 characters are not looked for.\n"
               "exit status 1 when something is found.\n")
    s.add_argument("folders", nargs="*", metavar="FOLDER", help="look for .env files here too")
    s.add_argument("--no-agents", action="store_true",
                   help="skip agent transcripts and shell history")
    s.add_argument("--files", type=int, nargs="?", const=3, default=0, metavar="N",
                   help="list up to N files for each secret (default 3)")
    s.add_argument("--json", action="store_true", help="machine-readable output")
    s.set_defaults(func=cmd_sweep)

    s = sub.add_parser(
        "run", help="run a command with a project's secrets in its environment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="  envkeep run my-app -- npm start\n"
               "  envkeep run -- npm test          (project from this repo's .envkeep)\n"
               "  envkeep run my-app,shared -- ./deploy.sh\n"
               "values go straight into the command's environment: nothing is\n"
               "printed, written to disk, or left in the calling shell.\n")
    s.add_argument("prefix", metavar="PROJECT", help="project (or several, comma-separated)")
    s.add_argument("command", nargs=argparse.REMAINDER, metavar="-- COMMAND")
    s.set_defaults(func=cmd_run)

    s = sub.add_parser("note", help="show/set/clear a secret's note (metadata)")
    s.add_argument("name")
    s.add_argument("text", nargs="?", help="note text (omit to show the current note)")
    s.add_argument("--stdin", action="store_true",
                   help="read the note from stdin — the way to store several lines")
    s.add_argument("--create", action="store_true",
                   help="make a new entry that is only a note, with no value")
    s.add_argument("--clear", action="store_true", help="remove the note")
    s.set_defaults(func=cmd_note)

    s = sub.add_parser(
        "field", help="add/read/list/remove extra fields on a secret",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="fields hold credentials too, so set them off stdin:\n"
               "  printf '%s' \"$VALUE\" | envkeep field app/LOGIN PASSWORD --set\n"
               "the KEY=VALUE form still works, but puts the value on argv.\n")
    s.add_argument("name")
    s.add_argument("spec", nargs="?",
                   help="KEY=VALUE to set, KEY to read, or omit to list field names")
    s.add_argument("--set", action="store_true",
                   help="set the field named KEY, taking the value from stdin "
                        "(or a hidden prompt) instead of argv")
    s.add_argument("--rm", action="store_true", help="remove the field named KEY")
    s.add_argument("--create", action="store_true",
                   help="make a new entry that is only fields, with no value")
    s.set_defaults(func=cmd_field)

    s = sub.add_parser("tag", help="show/add/remove a secret's tags")
    s.add_argument("name")
    s.add_argument("tags", nargs="*", help="tags to add (omit to list; space- or comma-separated)")
    s.add_argument("--rm", action="append", metavar="TAG", help="tag(s) to remove")
    s.add_argument("--clear", action="store_true", help="remove every tag")
    s.set_defaults(func=cmd_tag)

    s = sub.add_parser("tags", help="list all tags in the vault, with counts")
    s.set_defaults(func=cmd_tags)

    s = sub.add_parser("members", help="show who can read the vault")
    s.set_defaults(func=cmd_members)

    s = sub.add_parser("add-member", help="add a teammate's public key")
    s.add_argument("alias")
    s.add_argument("pubkey")
    s.set_defaults(func=cmd_add_member)

    s = sub.add_parser("remove-member", help="revoke a member (alias or age1… key)")
    s.add_argument("who")
    s.set_defaults(func=cmd_remove_member)

    s = sub.add_parser("rotate-identity", help="generate a new vault key + re-encrypt")
    s.set_defaults(func=cmd_rotate_identity)

    s = sub.add_parser("pubkey", help="print your age public key")
    s.set_defaults(func=cmd_pubkey)

    s = sub.add_parser("gui", help="open the localhost web GUI")
    s.add_argument("--port", type=int, default=8782)
    s.add_argument("--no-open", action="store_true",
                   help="don't auto-open the browser")
    s.set_defaults(func=cmd_gui)

    return p


def flags_first(parser: argparse.ArgumentParser, argv: list) -> list:
    """Move a subcommand's flags in front of its words.

    Older Pythons — macOS still ships 3.9 as /usr/bin/python3 — cannot parse an
    optional word that comes after a flag, so `envkeep note NAME --create "text"`
    failed there with "unrecognized arguments". The order makes no difference
    to the meaning, so put it in the one order every version accepts.
    """
    if not argv or argv[0].startswith("-") or argv[0] == "run":
        return argv
    choices = next((a.choices for a in parser._actions
                    if isinstance(a, argparse._SubParsersAction)), {})
    sp = choices.get(argv[0])
    if sp is None or any(isinstance(a, argparse._SubParsersAction) for a in sp._actions):
        return argv
    opts = {o: a for a in sp._actions for o in a.option_strings}
    flags, words, rest, i = [], [], argv[1:], 0
    while i < len(rest):
        tok = rest[i]
        if tok == "--":
            words += rest[i:]
            break
        key = tok.split("=", 1)[0]
        if tok.startswith("-") and key in opts:
            if opts[key].nargs not in (0, None):
                return argv                   # a flag with a variable tail: leave it
            flags.append(tok)
            if opts[key].nargs is None and "=" not in tok and i + 1 < len(rest):
                i += 1
                flags.append(rest[i])         # the flag's own value goes with it
        else:
            words.append(tok)
        i += 1
    return [argv[0]] + flags + words


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "_age-pass":     # internal helper
        sys.exit(_age_pass_child(sys.argv[2:]))
    parser = build_parser()
    argv = sys.argv[1:]
    if argv[:2] == ["run", "--"]:             # no project named: use the repo's
        argv.insert(1, need_project("", "run PROJECT -- COMMAND"))
    args = parser.parse_args(flags_first(parser, argv))
    try:
        args.func(args)
    except Locked:
        die_channel(
            "TTY (passphrase prompt)",
            "the vault key is passphrase-locked, so nothing can be decrypted",
            "run `envkeep unlock` in a terminal on this Mac, or unlock in "
            "Envkeep.app — the passphrase prompt cannot be answered from a "
            "non-interactive shell")
    except Busy as e:
        die(str(e))


if __name__ == "__main__":
    main()
