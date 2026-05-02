import re
import socket

_VALID_TARGET_RE = re.compile(r"[^\w.:/\-]")


def sanitize_target(raw: str) -> str:
    """Strip characters that cannot appear in an IP, CIDR, hostname, or host:port."""
    return _VALID_TARGET_RE.sub("", raw.strip())


def parse_and_resolve(raw: str) -> tuple[str | None, int | None, str | None]:
    """Parse 'host', 'host:port', 'ip', or 'ip:port' input.

    Returns (resolved_ip, port, original_host).
    resolved_ip is None if resolution fails; error message is in original_host.
    """
    raw = sanitize_target(raw)
    if not raw:
        return None, None, None

    # Split host and port
    host, port = raw, None
    if raw.count(":") == 1:
        # host:port or ipv4:port
        parts = raw.rsplit(":", 1)
        if parts[1].isdigit():
            host, port = parts[0], int(parts[1])
    elif raw.startswith("["):
        # [ipv6]:port
        bracket_end = raw.find("]")
        if bracket_end != -1:
            host = raw[1:bracket_end]
            rest = raw[bracket_end + 1 :]
            if rest.startswith(":") and rest[1:].isdigit():
                port = int(rest[1:])

    # Already an IP — no resolution needed
    try:
        socket.inet_pton(socket.AF_INET, host)
        return host, port, host
    except OSError:
        pass
    try:
        socket.inet_pton(socket.AF_INET6, host)
        return host, port, host
    except OSError:
        pass

    # Resolve hostname
    try:
        resolved = socket.getaddrinfo(host, None, socket.AF_INET)[0][4][0]
        return resolved, port, host
    except socket.gaierror as exc:
        return None, port, f"Could not resolve '{host}': {exc}"


def api_error_message(exc: Exception) -> str:
    msg = str(exc)
    if "Connection refused" in msg or "ConnectError" in msg or "ECONNREFUSED" in msg:
        return "Cannot reach the backend API (localhost:8000). Is the FastAPI server running?"
    return f"API error: {msg}"
