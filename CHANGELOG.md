# Changelog

## 1.2.0

Agents first: nothing in the read path waits for a person.

- `envkeep run PROJECT -- COMMAND` runs a command with a project's secrets in its
  environment. Nothing is printed or written to disk.
- `envkeep unlock --remember` (Settings → Unlock by itself) keeps the passphrase in the
  login Keychain, so a passphrase-protected key no longer stops non-interactive callers.
  Lock from the app or a terminal pauses it until someone unlocks with the passphrase;
  a lock from a non-interactive shell cannot hold the vault shut.
- The access log records who asked: the calling program and its folder
  (`claude in ~/code/storefront`). `envkeep log --by TEXT` and the Activity view filter on it.
- `envkeep scan` finds vault values left in files, logs or staged changes, and
  `scan --install-hook` checks every commit.
- `envkeep use PROJECT` writes a `.envkeep` file so `envkeep run -- COMMAND` and
  `envkeep env` need no project name in that repo. `envkeep list --json` for programs.
- `envkeep mcp`: an MCP server whose tools list, describe, scan and run commands with
  secrets, and never return a raw value.
- `envkeep machine add NAME PROJECT`: a read-only key for a sandbox, CI job or another
  computer that opens only the named projects.
- `envkeep backup verify` proves the latest snapshot restores and opens with your key;
  it also runs by itself about once a week.
- Deleted secrets can be restored for 30 days (`envkeep undelete`, Recently deleted in
  the app). `rm --purge` skips that.
- The last five values of each secret are kept (`envkeep history`, `get --previous N`).
- Rotation reminders: `envkeep remind NAME DAYS`, `envkeep due`, and a "Due to rotate"
  list in the app.
- Offsite backup runs after every change and keeps the newest 30 snapshots.
- `envkeep sweep` finds vault values written down in agent transcripts, shell history
  and `.env` files, and names the secrets without printing a value.
- `envkeep recover` sets up a new computer from the backup, and
  `envkeep recovery-sheet` writes a page to print that says how.
- `envkeep doctor` also checks permissions, whether agents can read unattended, backup
  freshness and test-restores, the recovery sheet and the app version. `--json` for programs.
- Machine bundles are uploaded with every backup under a name only the machine can work
  out. `ENVKEEP_BUNDLE` may be an https address (`workers/bundles/` serves them), and
  `envkeep pull` saves a bundle to a file.
- The app shows when a git push or a backup failed, and whether the vault history has
  a remote at all.

Fixes

- `rotate-identity` could leave a vault nobody could write to if a step failed after
  the recipients file had been rewritten. It now changes nothing until the re-encrypted
  vault has been written, and restores the old key and recipients on any failure.
- A flag before an optional word (`envkeep note NAME --create "text"`) failed on
  Python older than 3.12, which includes the Python macOS ships.
- Settings changed from the CLI while the app was open could be overwritten by the
  app's next save.
- Two processes unlocking at the same moment shared a temporary file.

Hardening

- The app's page carries a Content-Security-Policy with a per-load nonce, and the
  session token is removed from the address bar after load.
- The 2FA secret is stored in the Keychain instead of `config.json`.
- The access log is rolled over at 5 MB.

Internals

- The script is built from sections in `src/`; `scripts/build.py` joins them.
- Storing a value in the Keychain from a terminal no longer stops at a
  "password data for new item:" prompt.
- CI runs the suite on Linux and drives the app's page in a real browser.

## 1.1.0

- Rebuilt app: three panes, light and dark, command palette, keyboard navigation.
- The key is passphrase-encrypted with `age -p` instead of openssl AES-CBC; older key
  files still unlock and are upgraded.
- Secrets of any shape: multi-line values, entries that are only fields or only a note.
- Encrypted offsite backup to Cloudflare R2, with an access key or through wrangler.
- A test suite and a build step for the embedded page.
