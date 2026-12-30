# --------------------------------------------------------------------------- #
# TOTP (RFC 6238) — Authy / Google Authenticator compatible, pure stdlib
# --------------------------------------------------------------------------- #

def totp_gen_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode().rstrip("=")


def totp_at(secret: str, when: float, step: int = 30, digits: int = 6) -> str:
    pad = "=" * (-len(secret) % 8)
    key = base64.b32decode(secret + pad, casefold=True)
    counter = struct.pack(">Q", int(when // step))
    h = hmac.new(key, counter, hashlib.sha1).digest()
    off = h[-1] & 0x0F
    code = (struct.unpack(">I", h[off:off + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_verify(secret: str, code: str, window: int = 1) -> bool:
    code = (code or "").strip()
    if not (secret and code.isdigit()):
        return False
    now = time.time()
    return any(totp_at(secret, now + w * 30) == code for w in range(-window, window + 1))


def totp_uri(secret: str, account: str) -> str:
    from urllib.parse import quote
    label = quote(f"Envkeep:{account}")
    return f"otpauth://totp/{label}?secret={secret}&issuer=Envkeep&period=30&digits=6"


def die(msg: str, code: int = 1):
    # Prefixed with the tool name on purpose: a caller that sees no line starting
    # with "envkeep:" on either stream did not get a failure out of envkeep — it
    # failed to start envkeep at all. See `cmd_ping`.
    print(f"envkeep: error: {msg}", file=sys.stderr)
    raise Die(msg, code)


def info(msg: str):
    print(msg, file=sys.stderr)


def need(tool: str):
    if shutil.which(tool) is None:
        die(f"`{tool}` not found on PATH. Install with: brew install age")


