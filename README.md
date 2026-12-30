<div align="center">

<img src="app/icon.png" width="116" alt="Envkeep logo" />

# Envkeep

**A secure, age-encrypted home for your team's ENV secrets — a native macOS app for humans, a CLI for your AI coding agents.**

[![CI](https://github.com/jackofshadowz/envkeep/actions/workflows/ci.yml/badge.svg)](https://github.com/jackofshadowz/envkeep/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-7fee64.svg)](LICENSE)
![Platform: macOS](https://img.shields.io/badge/platform-macOS-1b1b1f.svg)
![Encryption: age](https://img.shields.io/badge/encryption-age-16341d.svg)
![pip deps: 0](https://img.shields.io/badge/pip%20deps-0-2ea043.svg)
![PRs welcome](https://img.shields.io/badge/PRs-welcome-7fee64.svg)
[![Buy Me a Coffee](https://img.shields.io/badge/Buy%20Me%20a%20Coffee-%E2%98%95-ffdd00.svg)](https://buymeacoffee.com/jackcodes)

<br/>

<img src="docs/screenshot.png" width="840" alt="Envkeep app" />

</div>

---

So you can just tell your coding agent:

> *"the OpenAI key is in **envkeep** — grab `my-app/OPENAI_API_KEY`."*

…and it runs `envkeep get my-app/OPENAI_API_KEY`, pulling exactly one value on demand. No secret pasted into chat, no `.env` lying around, nothing in plaintext at rest.

**Use it with your AI agent:** [Claude Code](docs/guides/claude-code.md) · [Cursor](docs/guides/cursor.md) · [aider](docs/guides/aider.md)

<div align="center">
<img src="docs/demo.gif" width="760" alt="Envkeep CLI demo: get one value, load a project, notes & fields, audit log" />
</div>

## ✨ Features

| | |
|---|---|
| 🔐 **Encrypted at rest** | An [age](https://github.com/FiloSottile/age)-encrypted `vault.age` — only ciphertext ever hits disk or git. |
| 🖥️ **Native macOS app** | A real Swift / WKWebView window (not a browser tab) with its own Dock icon and menus. List on the left, the selected secret on the right, light and dark. |
| ⌨️ **CLI for agents** | `envkeep get NAME` prints one value; `envkeep run project -- cmd` hands a whole project to one command without printing anything. No prompts, even with a passphrase on the key. |
| 🗂️ **Projects & folders** | Organise secrets as `project/KEY`; the GUI groups them, the CLI dumps them. |
| 🧩 **Any shape of secret** | A value can be one line or fifty (PEM keys, JSON). An entry can also be just fields (a login) or just a note (a runbook), with no single value at all. |
| 🏷️ **Tags** | Label secrets (`prod`, `db`, …) across projects; filter by tag in the app or `envkeep list --tag prod`. |
| 🧭 **Keyboard first** | ⌘K to jump to any project, secret, or action. Arrow keys move through the list, Space reveals, ⌘C copies. |
| ⛔ **Decrypt-on-demand** | No plaintext cache by default; optional Keychain cache + one-click **Lock**. |
| 📥 **Import** | `envkeep import ./my-app` scans `.env` files and pulls them in (dry-run first). |
| 📜 **Audit log** | Every read/write is logged with the agent and folder it came from — names only, never values. Browse and filter it in the app under Activity. |
| 🤖 **MCP server** | `envkeep mcp` gives an agent tools to list secrets and run commands with them. No tool returns a raw value. |
| 📦 **Machine keys** | A sandbox, CI job or second computer gets a key that opens one project and nothing else, read-only. |
| 🕵️ **Leak check** | `envkeep scan` finds vault values left in files, logs or a commit, and names the secret without printing it. |
| 🧹 **Sweep** | `envkeep sweep` reads agent transcripts, shell history and `.env` files and lists which secrets are written down in plain text. |
| 🧯 **Recovery** | `envkeep recover` sets up a new computer from the backup; `envkeep recovery-sheet` writes the page to print that says how. |
| ☁️ **Offsite backup** | Copies the encrypted vault to a Cloudflare R2 bucket you own after every change. Only ciphertext is uploaded. |
| ↩️ **Undo** | A deleted secret can be restored for 30 days, and the last five values of each secret are kept. |
| 🔁 **Rotation reminders** | `envkeep remind NAME 90` marks a secret as due every 90 days; `envkeep due` and the app list what is due. |
| 👥 **Team-ready** | Share the encrypted vault via a private git repo; add members by public key. |
| 🪶 **Zero dependencies** | Pure Python 3 stdlib + `age`. No pip, no server, no database. |

## 🚀 Quickstart

**Homebrew (recommended):**

```bash
brew install jackofshadowz/tap/envkeep
envkeep init          # creates your key, vault, and recipients entry
```

**curl one-liner:**

```bash
curl -fsSL https://raw.githubusercontent.com/jackofshadowz/envkeep/main/web-install.sh | bash
envkeep init
```

**pipx / pip** (Python tool):

```bash
pipx install envkeep        # or: pip install envkeep
envkeep init
```

**From source** (also builds the native app):

```bash
git clone https://github.com/jackofshadowz/envkeep.git
cd envkeep
./install.sh          # symlinks `envkeep` onto your PATH, installs age via brew
envkeep init
./build-app.sh && open Envkeep.app    # optional native macOS app
```

> Prefer the app? Download `Envkeep.app` from the
> [latest release](https://github.com/jackofshadowz/envkeep/releases/latest).

Add a secret, then read it in a coding session:

```bash
envkeep set my-app/OPENAI_API_KEY      # hidden prompt (or pipe the value in)
envkeep get my-app/OPENAI_API_KEY      # prints just the value
eval "$(envkeep env my-app)"           # load the whole project into your shell
```

Writing from a script or an agent? Give the value on **stdin**, never on the
command line — argv is readable by every process on the machine via `ps`, and
agent harnesses log the command lines they run:

```bash
printf '%s' "$VALUE" | envkeep set my-app/OPENAI_API_KEY
# ✓ Added my-app/OPENAI_API_KEY  (51 chars, url-safe base64, sha256:9f2c1ab4)
```

## 🧠 How it works

```
   GUI  (you)                          CLI  (Claude / coding sessions)
   Envkeep.app                         envkeep get my-app/OPENAI_API_KEY
        │                                        │
        ▼                                        ▼
  ┌────────────────┐                   ┌───────────────────────┐
  │   vault.age    │   age-encrypted   │  decrypts ONE value   │
  │  (source of    │ ◀───────────────▶ │  on demand — nothing  │
  │  truth, in a   │   to each member  │  persisted in plain   │
  │  private repo) │                   └───────────────────────┘
  └────────────────┘
```

* **Source of truth** — `vault.age`, encrypted to every teammate's age public key (`recipients.txt`). The git host only ever sees ciphertext.
* **Your private key** lives at `~/.config/envkeep/identity.txt` (`chmod 600`), never committed. (An install that began as `env-secrets` keeps using `~/.config/env-secrets/`; `envkeep config` prints the real paths.)
* **Reads decrypt on demand.** Enable a Keychain cache for speed (`envkeep config cache keychain`); `envkeep lock` purges it.

## 🛠️ CLI reference

```bash
printf '%s' "$V" | envkeep set my-app/STRIPE_KEY   # add / update — value on stdin
envkeep set  my-app/STRIPE_KEY           # …or a hidden prompt, with a terminal
envkeep ping                             # proof envkeep ran + vault/key/TTY state
envkeep get  my-app/STRIPE_KEY           # print one value
envkeep get  my-app/LOGIN --field URL    # print one extra field instead
envkeep show my-app/STRIPE_KEY           # what's in here? (never prints values)
envkeep doctor                           # check the setup for anything broken
envkeep list [project] [--tag prod]      # names only (filter by tag, repeatable)
# names are forgiving — case and separators (/ . _ - space) are interchangeable,
# and `get`/`rm` also take the name as bare words:
#   envkeep get "zone cloudflare email" == envkeep get zone/cloudflare/email
#                                       == envkeep get zone cloudflare email
envkeep folders                          # list projects
envkeep env  my-app [--dotenv]           # export lines (or .env format)
envkeep import ./path [--apply]          # scan .env files (dry-run by default)
envkeep mv   my-app/STRIPE_KEY billing/STRIPE_KEY   # rename / move to another project
envkeep rm   my-app/STRIPE_KEY           # restorable for 30 days (--purge: for good)
envkeep trash                            # what can still be restored
envkeep undelete my-app/STRIPE_KEY

# run a command with a project's secrets in its environment — the agent-friendly way:
# nothing is printed, written to disk, or left in the calling shell
envkeep run  my-app -- npm start
envkeep run  my-app,shared -- ./deploy.sh
envkeep use  my-app                      # once per repo: writes .envkeep (a name, safe to commit)
envkeep run  -- npm test                 # …after which no project name is needed there
envkeep env                              # same for env
envkeep list --json                      # names, fields, tags, dates for programs; never values

# an MCP server for agents: list, describe, scan, and run commands with secrets.
# no tool hands back a raw value, and command output has values redacted
claude mcp add envkeep -- envkeep mcp

# a sandbox, CI job or another computer: a key that opens one project, read-only
envkeep machine add e2b-tests my-app --key-out ./e2b-tests.key
envkeep machine export e2b-tests -o e2b-tests.age      # ciphertext, safe to copy
envkeep machine list | rm e2b-tests
#   …then on that machine (needs only envkeep + age):
#   ENVKEEP_BUNDLE=e2b-tests.age ENVKEEP_MACHINE_KEY=AGE-SECRET-KEY-… envkeep run my-app -- npm test
#   …or let the machine fetch its own bundle (see "Machine keys" below):
#   ENVKEEP_BUNDLE=https://envkeep-bundles.example.workers.dev ENVKEEP_MACHINE_KEY=… envkeep run my-app -- npm test
envkeep machine url https://envkeep-bundles.example.workers.dev   # record that address
envkeep pull -o bundle.age               # on the machine: save the bundle for offline use

# leak check: is a vault value sitting in plain text somewhere?
envkeep scan                             # this folder (what git would track)
envkeep scan --staged                    # what is about to be committed
some-command | envkeep scan -            # a log or transcript
envkeep scan --install-hook              # check every commit in this repo

# sweep: which secrets are written down in plain text on this computer?
envkeep sweep                            # agent transcripts and shell history
envkeep sweep ~/code --files 3           # …and .env files under ~/code, with file names
envkeep sweep --json                     # for programs; names and places, never values

# health and recovery
envkeep doctor [--json]                  # tools, key, permissions, sync, backup, app version
envkeep recovery-sheet --open            # a page to print: how to get the vault back
envkeep recover --wrangler --bucket NAME # on a new computer: fetch vault + key from the backup
envkeep recover --from FOLDER            # …or from a folder holding the three files

# history and rotation
envkeep history my-app/STRIPE_KEY        # when it changed (shapes only, never values)
envkeep get  my-app/STRIPE_KEY --previous 1   # the value before the last change
envkeep remind my-app/STRIPE_KEY 90      # due 90 days after each change (or: off)
envkeep due [--within 30]                # what is due to be rotated

# metadata (stored with the secret, never injected by `env`)
envkeep note  my-app/STRIPE_KEY [text]   # show / set / --clear a note
envkeep note  my-app/STRIPE_KEY --stdin < notes.txt   # a note of several lines
envkeep set   my-app/TLS_KEY < key.pem   # multi-line values are stored byte for byte
# an entry does not need a value: --create makes one that is only fields or a note
printf '%s' "$PW" | envkeep field my-app/LOGIN PASSWORD --set --create
envkeep note  my-app/RUNBOOK --create --stdin < runbook.md
printf '%s' "$V" | envkeep field my-app/LOGIN PASSWORD --set  # extra field, off stdin
envkeep field my-app/LOGIN [KEY=VAL]     # extra fields (USERNAME, URL, …)
envkeep tag   my-app/STRIPE_KEY prod db  # add tags (--rm x, --clear, omit to list)
envkeep tags                             # every tag in the vault, with counts
envkeep pubkey | members | add-member alice age1…
envkeep remove-member alice              # revoke a member + re-encrypt
envkeep rotate-identity                  # new vault key + re-encrypt (key rotation)
envkeep gui                              # the same UI in your browser
envkeep backup [setup|list|restore|verify|status|auto on/off|keep N]   # offsite backup (see below)

# security
envkeep protect-key      # encrypt the vault key with a passphrase
envkeep unlock           # unlock the passphrase-protected key for this session
envkeep unlock --remember   # …and from now on unlock by itself (agents are never asked)
envkeep unlock --forget     # stop unlocking by itself
envkeep lock             # re-lock the key / 2FA + purge cached plaintext
envkeep unprotect-key    # remove passphrase protection
envkeep config           # view settings
envkeep config cache keychain|none       # plaintext cache vs decrypt-on-demand
envkeep config autolock <minutes>        # auto-relock window (cache mode)
envkeep config touchid on|off            # Touch ID gate (app)
envkeep config log on|off                # access log
envkeep log [--tail N] [--by claude]     # the access log, optionally for one agent/folder/secret
```

App shortcuts: **⌘K** palette, **/** search, **↑ ↓** move through the list, **Space** reveal or hide, **⌘C** copy the value, **e** edit, **n** new, **⌘↵** save, **Esc** close.

## 👥 Sharing with a team

1. A teammate runs `envkeep init` and sends you `envkeep pubkey` → `age1…`.
2. You run `envkeep add-member alice age1…` (re-encrypts the vault for everyone).
3. They point their vault dir at the shared private repo. `envkeep members` lists access.

**Revoking & rotating:** `envkeep remove-member alice` (or the × in Settings → Team)
re-encrypts the vault for everyone who remains. `envkeep rotate-identity` issues you a
brand-new key and re-encrypts — use it if your key may be exposed. After either, rotate
the secret *values* a departed member knew.

## ☁️ Offsite backup

Keep an encrypted copy of the vault in a Cloudflare R2 bucket (or any S3-compatible
bucket, with `--endpoint`). Set it up in **Settings → Offsite backup**, or:

```bash
# simplest, if you use wrangler: go through its login, with no key for envkeep to hold
wrangler r2 bucket create envkeep-backups
envkeep backup setup --wrangler --bucket envkeep-backups [--with-key]

# or with an R2 API token limited to the bucket (created in the Cloudflare dashboard)
printf '%s' "$R2_SECRET" | envkeep backup setup --account <account-id> \
    --bucket envkeep-backups --key-id <access-key-id> [--with-key]
envkeep backup                        # take a snapshot
envkeep backup list                   # snapshots in the bucket
envkeep backup restore --to ./restored   # download + verify the latest
envkeep backup status
```

What is uploaded, and nothing else:

| File | What it is |
|---|---|
| `vault.age` | age ciphertext. Useless without a recipient's key. |
| `recipients.txt` | public keys |
| `identity.enc` | your key, **only** with `--with-key` and **only** in its passphrase-encrypted form |

- An unprotected key is never uploaded. `--with-key` without a passphrase on the key is an error.
- Both encrypted files are checked for an age header before upload; anything else stops the backup.
- Every run is a new timestamped snapshot. Nothing is overwritten. The newest 30 are kept and older ones are removed (`envkeep backup keep N`).
- A backup runs in the background after every change to the vault, from the app or the CLI (`envkeep backup auto off` to stop that). If one fails, the app says so in the sidebar and `envkeep backup status` shows why.
- `restore` downloads into an empty folder, checks every file against the snapshot's SHA-256, and never touches the live vault.
- With `--wrangler`, envkeep holds no Cloudflare credential at all. With an access key, its secret is kept in the Keychain, not in `config.json`.
- `envkeep backup verify` proves a snapshot restores: it downloads it, checks every checksum and opens the vault in it with your key, keeping nothing. This also runs by itself about once a week after a backup, and a failure shows in the app.
- A vault backup is only as useful as your access to a key that opens it. Either include the passphrase-encrypted key, or keep the key somewhere else you trust.


## 🔒 Security

Envkeep is layered — turn on as much as you need. Configure it all in **Settings**
(GUI) or via `envkeep config` / the commands above.

### Security levels
One-click presets in Settings:

| Level | Storage | Gate |
|---|---|---|
| **Relaxed** | Keychain cache (fast) | none |
| **Balanced** | decrypt-on-demand | Touch ID |
| **Strict** | decrypt-on-demand | Touch ID + short auto-relock (add 2FA for max) |

### Storage modes
- **Decrypt-on-demand** (default) — no plaintext is persisted anywhere; every read decrypts the vault.
- **Keychain cache** (`envkeep config cache keychain`) — decrypted values cached in the macOS Keychain for speed, purged by **auto-lock** (`config autolock <min>`) or `envkeep lock`.

### Gates (protect reveal/copy in the app)
- **Touch ID** (`config touchid on`) — biometric/password before a value is shown or copied.
- **Two-factor / TOTP** — a 6-digit code from **Authy, Google Authenticator, or 1Password**. Enroll in Settings → Two-factor; reveals are then gated until you enter a code.
- **Auto-relock** — Touch ID and 2FA sessions expire after the configured window, then re-prompt.
- **Lock** (`envkeep lock`, or the app button) — immediately re-locks every enabled gate + purges the cache. With **no** gate enabled it only purges the cache (the app warns you).

### At-rest key protection
- **Passphrase-encrypted key** (`envkeep protect-key`, or Settings → Passphrase on your key) — encrypts your age identity itself with `age -p` (scrypt, authenticated), so a wrong passphrase or a tampered file is an error, never garbage. The plaintext key file is removed, so a **stolen key file is useless**. Unlock once per session (`envkeep unlock` or the app's unlock screen). The file is standard age: `age -d ~/.config/envkeep/identity.enc` opens it without Envkeep. Key files protected by 1.0 (openssl AES-CBC) still unlock and are upgraded the first time they do. ⚠ No recovery if you forget the passphrase.
- **Unlocking by itself** (`envkeep unlock --remember`, or Settings → Unlock by itself) — keeps the passphrase in your login Keychain so that nothing ever has to stop and ask for it: the CLI, the app and coding agents in non-interactive shells all just work. The key file, and the copy in your offsite backup, stay encrypted; the Keychain is locked whenever the Mac is. What it gives up is protection from software already running as you, which could call `envkeep get` anyway. **Lock** from the app or a terminal pauses it until a person unlocks with the passphrase; `envkeep lock` from an agent's shell only closes the session, so one agent cannot lock the others out.

### Other
- **Clipboard auto-clear** — copied secret *values* are wiped from the pasteboard ~45s later (native app).
- **Audit log** — every read/write is appended to `~/.config/envkeep/access.log` (names + actions, **never values**), with who asked: the program that ran envkeep and the folder it ran in, e.g. `claude in ~/code/storefront`. Browse and filter it in the app under **Activity**. The label is for reading the log, not a security boundary; a caller can name itself with `ENVKEEP_AGENT`.
- **Machine keys** — `envkeep machine add NAME PROJECT` writes `machines/NAME.age` in the vault folder: only that project's current values, encrypted to that machine's key alone, rewritten on every change. With `ENVKEEP_BUNDLE` and `ENVKEEP_MACHINE_KEY` set, envkeep on the other machine reads from the bundle and refuses every write. The key is written to a file or shown once in a terminal, never printed into an agent's transcript. Removing a machine deletes its bundle, but a copy it already holds still opens, so rotate what it could read if the key may have leaked.
- **Fetching a bundle** — every backup also uploads each machine's bundle to the backup bucket as `<prefix>machines/<40 hex characters>.age`. The name is a hash of the machine's key, so the machine can work it out and nobody else can guess or list it, and the file is ciphertext only that key opens. The bucket stays private; to let sandboxes fetch from it, deploy the small Worker in [`workers/bundles/`](workers/bundles/), which serves that one folder by exact name and returns 404 for everything else (the vault snapshots included). Then a machine needs two environment variables: `ENVKEEP_BUNDLE=https://…` and `ENVKEEP_MACHINE_KEY`. The last bundle fetched is kept in `~/.cache/envkeep/` and used if the address is unreachable.
- **Sweep** — `envkeep sweep` looks for current vault values in agent folders (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.cursor` and others), shell history, and `.env` files under any folder you name. It reports the secret and the kind of place, never the value, and exits 1 when it finds something. Values are also matched in their JSON-escaped form, which is how a transcript stores them. An agent that runs `envkeep get` puts the value in its transcript; `envkeep run` and the MCP server do not.
- **Recovery** — `envkeep recover` is for a computer with no vault: it downloads the newest snapshot, checks each file against its checksum, and puts the vault and the passphrase-encrypted key in place, refusing to write over a vault or key that is already there. After it, the passphrase is the only thing needed. `envkeep recovery-sheet` writes a page to print with the bucket, the exact command and a line for the passphrase; it holds no secret and no key.
- **Doctor** — `envkeep doctor` checks the tools, file permissions, whether agents can read without a person, sync, the age of the newest snapshot against the vault, when the backup was last test-restored, whether a recovery sheet exists, and whether the Mac app matches the CLI. Exit 1 only for problems that stop envkeep working.
- **MCP server** — `envkeep mcp` (stdio). Tools: `list_secrets`, `list_projects`, `describe_secret`, `run_with_secrets`, `scan_for_leaks`. `run_with_secrets` puts the values in the command's environment and replaces any that appear in its output with a placeholder. This narrows what reaches the conversation; an agent with a shell can still run `envkeep get`.
- **Leak check** — `envkeep scan` looks for vault values (current, earlier, and secret-looking fields) in files and reports the file, line and secret name. It exits 1 when it finds something, so it works as a pre-commit hook (`envkeep scan --install-hook`). If the vault is locked the hook lets the commit through with a warning rather than blocking work.
- **Revealed values hide themselves** — a value shown in the app is masked again after a minute.
- **The app's page is locked down** — a Content-Security-Policy allows only the page's own script and only requests back to the local server, and the session token is removed from the address bar once the page has loaded.
- **Key rotation cannot lock you out** — `rotate-identity` asks its questions and re-encrypts first; if anything fails, the old key and recipients are put back untouched.
- **Sync problems are visible** — if a git push or a backup fails after a save, the app shows it in the sidebar instead of only printing a warning.
- The access log is rolled over at 5 MB, and the 2FA secret is kept in the Keychain rather than in `config.json`.

### Honest caveats
- Only **ciphertext** is ever stored or pushed — a stolen repo / laptop-at-rest exposes nothing.
- **The CLI runs as you**, so a coding agent you trust to run commands can read any secret it's pointed at. Prefer `envkeep run project -- command`, which puts the values in that one command's environment and never prints them into a transcript.
- The Touch ID / 2FA gates protect the **app reveal path**; they don't gate the CLI (agents need it). For true at-rest protection of the key, use **passphrase encryption**.
- Removing a member re-encrypts going forward — **rotate** anything they knew.
- Back up your key/passphrase (e.g. a password manager); lose them and you lose access.
- Lightweight by design — **not** a replacement for HashiCorp Vault / an HSM.

## 🧪 Development

`envkeep` ships as one stdlib-only file, built from parts so it can be reviewed:

```bash
$EDITOR src/70_backup.py          # the script, in sections (joined in name order)
$EDITOR gui/index.html            # the app's page (HTML, CSS, JS)
python3 scripts/build.py          # write ./envkeep from both — never edit it by hand
python3 -m unittest discover tests   # end-to-end tests, throwaway vaults only
node scripts/test-e2b.mjs            # the same suite in an e2b cloud sandbox
node tests/ui.test.mjs               # the app's page in a real browser (needs Playwright)
```

The parts in `src/` are sections of one script, not importable modules: they share a
namespace exactly as they do in the built file. CI fails if `envkeep` and its sources
drift apart.

`test-e2b.mjs` uploads the tracked source to a fresh [e2b](https://e2b.dev) sandbox and
runs the suite there, so nothing heavy runs on your machine. It needs the e2b CLI signed
in (or `E2B_API_KEY`). The sandbox is Linux, so the Keychain tests are skipped there and
run in CI on macOS.

To run the Mac app against a working copy:
`ENVKEEP_BIN="$PWD/envkeep" ./Envkeep.app/Contents/MacOS/Envkeep`.

To release: `scripts/release.sh 1.2.0` tags the version, pushes the tag and fills in
the checksum in `Formula/envkeep.rb`.

## 📦 Requirements

macOS · `age` + `age-keygen` (`brew install age`) · Python 3 (system Python is fine) · Xcode CLT (`swiftc`) for the native app.

## ☕ Support

If Envkeep saves you from leaking another API key, you can
[buy me a coffee](https://buymeacoffee.com/jackcodes).

## 📄 License

[MIT](LICENSE) © 2026 Jack Baum
