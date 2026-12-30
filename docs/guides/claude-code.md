# Using Envkeep with Claude Code

[Claude Code](https://claude.com/claude-code) runs shell commands on your behalf, so it can
fetch secrets the same way you would — without you ever pasting an API key into the chat.

The pattern: **tell Claude the *name* of the secret, let it run `envkeep`.**

## One value, on demand

In your prompt, just point at the vault:

> The OpenAI key is in **envkeep** — grab `my-app/OPENAI_API_KEY` when you need it.

Claude runs:

```bash
envkeep get my-app/OPENAI_API_KEY
```

`get` prints exactly one value to stdout with no decoration, so it's safe to capture:

```bash
export OPENAI_API_KEY="$(envkeep get my-app/OPENAI_API_KEY)"
```

## A whole project at once

To load every secret in a project into the environment for the command it's about to run:

```bash
eval "$(envkeep env my-app)"        # export INTO the current shell
envkeep env my-app --dotenv > .env  # …or write a throwaway .env (gitignore it)
```

`envkeep env my-app` emits `export KEY=...` lines for everything under the `my-app/`
folder — nothing is written to disk unless you ask for `--dotenv`.

## Keep keys out of the transcript

Prefer **injecting via the environment** over printing values. Instead of asking Claude to
"show me the key," tell it to run the command that *needs* the key:

```bash
# good — the value flows through the env, never into the chat log
OPENAI_API_KEY="$(envkeep get my-app/OPENAI_API_KEY)" python run.py

# avoid — this echoes the secret into the transcript
envkeep get my-app/OPENAI_API_KEY
```

## Writing a secret: the value goes on stdin

An agent that stores a secret must not put it on the command line. `argv` is readable by
every process on the Mac via `ps`, and most agent harnesses record the command lines they
run — so `envkeep set NAME VALUE` leaks the value to the harness log *before* envkeep ever
receives it, which is the exact leak envkeep exists to close.

Pipe it instead:

```bash
printf '%s' "$VALUE" | envkeep set my-app/CRM_API_KEY
```

`set` reads the value from stdin whenever stdin is not a terminal, and strips one trailing
newline (so `echo "$V" |` and `printf '%s' "$V" |` both store the same bytes). It confirms
with the value's *shape*, never the value:

```
✓ Added my-app/CRM_API_KEY  (44 chars, url-safe base64, sha256:1a2b3c4d)
```

That is the same vocabulary as `envkeep show`, so an agent can verify it stored the right
thing — compare the length and digest — without printing a secret into the transcript.

`envkeep get NAME | envkeep set OTHER` is byte-exact: `get` writes no trailing newline when
its stdout is a pipe.

The remaining forms:

| how it's invoked | what happens |
|---|---|
| stdin is a pipe or file | reads the value from stdin |
| stdin is empty and there's no terminal | **refuses**, naming the `stdin` channel — it will not prompt into the void |
| a terminal is attached, nothing on stdin | hidden prompt (for a human) |
| `envkeep set NAME VALUE` | still works, with a warning that the value was exposed on argv |

**Extra fields work the same way.** A field is as likely to hold a credential as the primary
value is — a password beside its URL, a client secret beside its ID — so `field` takes
`--set` and reads the value off stdin under exactly the same rules:

```bash
printf '%s' "$VALUE" | envkeep field my-app/LOGIN PASSWORD --set
# ✓ Set field PASSWORD on my-app/LOGIN  (19 chars, sha256:1806b3fd)
```

The older `envkeep field NAME KEY=VALUE` form still works and still warns. Reading
(`envkeep field NAME KEY`), listing (`envkeep field NAME`) and `--rm` are unchanged.

## "envkeep is broken" vs. envkeep never ran

If the agent's local-exec channel cannot start the process, the failure looks identical to
envkeep failing: no output, no stderr, sometimes just `Command failed to spawn`. Reporting
that as "envkeep is down" is wrong and sends the fix to the wrong place.

Every failure envkeep produces starts with `envkeep: error:` on stderr, and names the
channel at fault on the line after it. So the rule is mechanical:

> **A failed envkeep command with no `envkeep: error:` line ⇒ envkeep never ran.**
> That is an exec/machine-bind failure, not a vault failure — say so, and don't report
> the vault as down.

`envkeep ping` makes that check cheap and safe to run first. Every line it prints is
`envkeep`-prefixed, so *no output at all* is the same signal without needing an error to
happen. It never decrypts, shells out to git, touches the Keychain, or prompts, so it cannot
hang: it answers in milliseconds, or the process never started.

```bash
$ envkeep ping
envkeep 1.0.0 · pid 4711 · ok
envkeep   vault  /Users/you/env-secrets-vault/vault.age
envkeep   key    not passphrase-protected
envkeep   cache  none — decrypt-on-demand, the Keychain is not on the read path
envkeep   stdin  pipe, file or /dev/null
envkeep   tty    none — prompts are refused, never hung
```

Exit 0 when a read or write would work, 1 with the blocker named otherwise.
`envkeep ping --json` gives the same thing machine-readably.

When envkeep *does* run and cannot proceed, it fails hard and names the channel rather than
blocking on a prompt nobody can answer:

```
envkeep: error: the vault key is passphrase-locked, so nothing can be decrypted
envkeep: channel: TTY (passphrase prompt)
envkeep: fix: run `envkeep unlock` in a terminal on this Mac, or unlock in Envkeep.app —
              the passphrase prompt cannot be answered from a non-interactive shell
```

The three channels an agent can hit, and who fixes them:

| channel | symptom | fix |
|---|---|---|
| exec / machine bind | no `envkeep` line at all; harness reports a spawn failure | the agent harness — retry the machine bind; envkeep is not involved |
| TTY | `envkeep: channel: TTY` | a human runs `envkeep unlock` (or the prompting command) in a terminal on that Mac |
| stdin | `envkeep: channel: stdin` | pipe the value in |

## Make it a project convention

Add a line to your repo's `CLAUDE.md` so every session knows where secrets live:

```md
## Secrets
Secrets live in **envkeep**, not in `.env`. To use one, run
`envkeep get <project>/<KEY>` or load a project with `eval "$(envkeep env <project>)"`.
Names are forgiving: case and separators (`/ . _ -` and spaces) are interchangeable,
so `envkeep get zone cloudflare email` and `envkeep get "zone/cloudflare/email"` both
work. `envkeep list` shows the exact names; a wrong name suggests the closest ones.
`envkeep show <name>` describes an entry — value length and digest, extra field
names, tags, note — without printing any secret, so check there before assuming the
value is the credential you want; fetch a field with `envkeep get <name> --field KEY`.
To store a secret, pipe the value in — never put it on the command line, because
argv is logged: `printf '%s' "$VALUE" | envkeep set <project>/<KEY>`. It confirms
with the value's length and digest, not the value.
If something looks broken, `envkeep doctor` checks the whole setup in one pass.
Every envkeep failure prints `envkeep: error:` on stderr, then the channel at
fault. A command that failed *without* such a line means envkeep never ran — a
shell/exec failure to report as such, not a vault failure. `envkeep ping` confirms
envkeep can run at all (it never decrypts, prompts, or touches git).
Never print secret values into the conversation — inject them via the environment.
```

## Allow the command without a prompt

If you want Claude Code to run `envkeep get`/`env` without asking each time, add them to your
allowlist in `.claude/settings.json`:

```json
{
  "permissions": {
    "allow": ["Bash(envkeep get:*)", "Bash(envkeep env:*)", "Bash(envkeep ping:*)"]
  }
}
```

## Why this is safe(r)

- **Nothing in the transcript** — Claude calls `envkeep`, you don't paste keys.
- **Scoped** — hand it one secret or one project, not your entire `.env`.
- **Audited** — every read is logged by *name* (never the value) in `~/.config/envkeep/access.log`.
- **Honest caveat** — the CLI runs as *you*, so an agent you let run commands can read any
  secret it's pointed at. Point it at names, not your whole vault, and rotate anything that
  does end up in a log you don't control.

See the [README](https://github.com/jackofshadowz/envkeep#readme) for the full CLI reference.
