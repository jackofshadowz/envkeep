# --------------------------------------------------------------------------- #
# MCP server: tools for an agent that never hand over a raw value
# --------------------------------------------------------------------------- #

MCP_TOOLS = [
    {"name": "list_secrets",
     "description": "List the secrets in the vault: names, projects, field names, tags "
                    "and dates. Never values.",
     "inputSchema": {"type": "object", "properties": {
         "project": {"type": "string", "description": "only this project/folder"},
         "tag": {"type": "string", "description": "only secrets with this tag"}}}},
    {"name": "list_projects",
     "description": "List the projects in the vault with how many secrets each holds.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "describe_secret",
     "description": "Describe one secret without revealing it: the shape of its value "
                    "(length, character set, short hash), its field names, notes, tags, "
                    "when it last changed and when it is due to be rotated.",
     "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}},
                     "required": ["name"]}},
    {"name": "run_with_secrets",
     "description": "Run a command with a project's secrets set as environment variables. "
                    "Returns the exit code and the output, with any secret value that "
                    "appears in it replaced by a placeholder. Use this instead of reading "
                    "a secret: the command gets the value, the conversation does not.",
     "inputSchema": {"type": "object", "properties": {
         "command": {"description": "a shell command line, or a list of arguments",
                     "anyOf": [{"type": "string"},
                               {"type": "array", "items": {"type": "string"}}]},
         "project": {"type": "string",
                     "description": "project name(s), comma-separated. Default: the one "
                                    "named in the .envkeep file at or above cwd"},
         "cwd": {"type": "string", "description": "folder to run in"},
         "timeout_seconds": {"type": "integer", "description": "default 120, at most 1800"}},
         "required": ["command"]}},
    {"name": "scan_for_leaks",
     "description": "Check a file or folder for secret values left in plain text. Reports "
                    "the file, line and the secret's name, never the value.",
     "inputSchema": {"type": "object", "properties": {
         "path": {"type": "string"},
         "include_ignored": {"type": "boolean",
                             "description": "also read files git ignores"}},
         "required": ["path"]}},
]
MCP_OUTPUT_LIMIT = 30_000


def redact(text: bytes, needles: list) -> str:
    for needle, what in needles:
        if needle in text:
            text = text.replace(needle, f"[redacted: {what}]".encode())
    out = text.decode(errors="replace")
    if len(out) > MCP_OUTPUT_LIMIT:
        out = out[:MCP_OUTPUT_LIMIT] + f"\n… ({len(out) - MCP_OUTPUT_LIMIT} more characters cut)"
    return out


def mcp_call(cfg: dict, tool: str, a: dict) -> str:
    data = decrypt_vault(cfg)
    names = sorted(data["secrets"])
    if tool == "list_secrets":
        if a.get("project"):
            names = [n for n in names if under_prefix(n, a["project"])]
        if a.get("tag"):
            names = [n for n in names if norm_tag(a["tag"]) in secret_tags(data["secrets"][n])]
        return json.dumps(secret_rows(data, names), indent=1)
    if tool == "list_projects":
        counts = {}
        for n in names:
            proj = "/".join(path_parts(n)[:-1]) or "(no project)"
            counts[proj] = counts.get(proj, 0) + 1
        return json.dumps(counts, indent=1)
    if tool == "describe_secret":
        name = match_name(data["secrets"], a.get("name") or "")
        if name is None:
            raise ValueError(f'no secret named "{a.get("name")}". Use list_secrets.')
        entry = data["secrets"][name]
        log_access(cfg, "show", name, "mcp")
        row = secret_rows(data, [name])[0]
        row.update(shape=value_shape(secret_value(entry)) if secret_value(entry) else "",
                   notes=secret_notes(entry), earlier_values=len(secret_history(entry)))
        return json.dumps(row, indent=1)
    if tool == "scan_for_leaks":
        needles = scan_needles(data)
        lines, files = [], 0
        for label, load in scan_targets([a.get("path") or "."], bool(a.get("include_ignored"))):
            try:
                if Path(label).stat().st_size > SCAN_MAX_BYTES:
                    continue
                blob = load()
            except OSError:
                continue
            files += 1
            lines += [f"{label}:{line}  holds {what}" for line, what in scan_blob(blob, needles)]
        log_access(cfg, "scan", f"{len(lines)} found in {files} file(s)", "mcp")
        return "\n".join(lines + [f"{len(lines)} found in {files} file(s)."])
    if tool == "run_with_secrets":
        command = a.get("command")
        if not command or not isinstance(command, (str, list)):
            raise ValueError("command is required: a shell command line or a list of arguments")
        cwd = a.get("cwd") or None
        if cwd and not Path(cwd).is_dir():
            raise ValueError(f"no such folder: {cwd}")
        project = a.get("project") or repo_project(Path(cwd) if cwd else None)[0]
        if not project:
            raise ValueError("no project given, and no .envkeep file at or above the folder. "
                             "Pass project, or use list_projects to find it.")
        extra = project_env(data, project)
        if not extra:
            raise ValueError(f"no secrets under '{project}'. Use list_projects.")
        try:
            timeout = max(1, min(1800, int(a.get("timeout_seconds") or 120)))
        except (TypeError, ValueError):
            timeout = 120
        log_access(cfg, "run", f"{project} ({len(extra)})", "mcp")
        env = dict(os.environ)
        env.update(extra)
        try:
            r = subprocess.run(command, shell=isinstance(command, str), cwd=cwd, env=env,
                               stdin=subprocess.DEVNULL, capture_output=True, timeout=timeout)
            code, out, err = r.returncode, r.stdout, r.stderr
        except subprocess.TimeoutExpired as e:
            code, out, err = f"none (stopped after {timeout}s)", e.stdout or b"", e.stderr or b""
        except OSError as e:
            raise ValueError(f"could not run the command: {e.strerror or e}")
        needles = scan_needles(data)
        return (f"exit code: {code}\n--- stdout ---\n{redact(out, needles)}\n"
                f"--- stderr ---\n{redact(err, needles)}")
    raise ValueError(f"unknown tool: {tool}")


def cmd_mcp(args):
    """Serve the vault to an agent over the Model Context Protocol (stdio).

        claude mcp add envkeep -- envkeep mcp

    The tools list, describe, scan and run commands with secrets. None of them
    returns a raw value.
    """
    cfg = require_config()
    out = sys.stdout
    sys.stdout = sys.stderr                  # nothing but protocol on the real stdout

    def send(msg):
        out.write(json.dumps(msg) + "\n")
        out.flush()

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            send({"jsonrpc": "2.0", "id": None,
                  "error": {"code": -32700, "message": "parse error"}})
            continue
        if not isinstance(req, dict):
            continue
        rid, method, params = req.get("id"), req.get("method"), req.get("params") or {}
        if rid is None:                      # a notification: nothing to answer
            continue
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": rid, "result": {
                "protocolVersion": params.get("protocolVersion") or "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "envkeep", "version": __version__},
                "instructions": "Secrets for this machine's projects. Prefer "
                                "run_with_secrets: it gives a command the values "
                                "without putting them in the conversation."}})
        elif method == "ping":
            send({"jsonrpc": "2.0", "id": rid, "result": {}})
        elif method == "tools/list":
            send({"jsonrpc": "2.0", "id": rid, "result": {"tools": MCP_TOOLS}})
        elif method == "tools/call":
            try:
                text, failed = mcp_call(cfg, params.get("name") or "",
                                        params.get("arguments") or {}), False
            except Locked:
                text, failed = ("The vault is locked. A person has to unlock it: "
                                "`envkeep unlock` in a terminal, or the Envkeep app."), True
            except (ValueError, SystemExit) as e:
                text, failed = str(getattr(e, "msg", None) or e), True
            send({"jsonrpc": "2.0", "id": rid, "result": {
                "content": [{"type": "text", "text": text}], "isError": failed}})
        else:
            send({"jsonrpc": "2.0", "id": rid,
                  "error": {"code": -32601, "message": f"method not found: {method}"}})


