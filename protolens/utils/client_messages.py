from __future__ import annotations

import re
from typing import Any

from protolens.protocols import normalize_protocol
from protolens.tools.wire_protocols import BINARY_METHODS


PROTOCOL_METHODS: dict[str, set[str]] = {
    "ftp": {
        "ABOR", "ACCT", "ALLO", "APPE", "AUTH", "CCC", "CDUP", "CWD", "DELE", "EPRT",
        "EPSV", "FEAT", "HELP", "LIST", "MDTM", "MFMT", "MKD", "MLSD", "MLST", "MODE",
        "NLST", "NOOP", "OPTS", "PASS", "PASV", "PBSZ", "PORT", "PROT", "PWD", "QUIT",
        "REIN", "REST", "RETR", "RMD", "RNFR", "RNTO", "SITE", "SIZE", "SMNT", "STAT",
        "STOR", "STOU", "STRU", "SYST", "TYPE", "USER", "XCUP", "XCWD", "XMKD", "XPWD",
        "XRMD",
    },
    "rtsp": {
        "ANNOUNCE", "DESCRIBE", "GET_PARAMETER", "OPTIONS", "PAUSE", "PLAY", "PLAY_NOTIFY",
        "RECORD", "REDIRECT", "SET_PARAMETER", "SETUP", "TEARDOWN",
    },
    "smtp": {"AUTH", "DATA", "EHLO", "EXPN", "HELO", "HELP", "MAIL", "NOOP", "QUIT", "RCPT", "RSET", "STARTTLS", "VRFY"},
    "http": {"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"},
    "daap-http": {"CONNECT", "DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT", "TRACE"},
    "sip": {"ACK", "BYE", "CANCEL", "INFO", "INVITE", "MESSAGE", "NOTIFY", "OPTIONS", "PRACK", "PUBLISH", "REFER", "REGISTER", "SUBSCRIBE", "UPDATE"},
    **BINARY_METHODS,
}
EXTENSIBLE_METHOD_PROTOCOLS = {"rtsp"}

_CLIENT_SEND_TYPES = {
    "client_send",
    "client-send",
    "client.send",
    "client request",
    "client_request",
    "client-request",
}
_SERVER_OR_INTERNAL_TYPES = {
    "accept",
    "ftp_client_thread",
    "ftpmain",
    "main",
    "recvcmd",
    "server_send",
    "server_internal",
    "workerthreadcleanup",
}
_SEMANTIC_ARGUMENT_LEADERS = {
    "after",
    "and",
    "before",
    "command",
    "fails",
    "failure",
    "for",
    "from",
    "is",
    "on",
    "or",
    "request",
    "returns",
    "succeeds",
    "success",
    "to",
    "valid",
    "via",
    "when",
    "with",
}
_INTERNAL_TOKENS = {
    "accept",
    "bind",
    "client_thread",
    "clientsocket",
    "connection_handler",
    "fork",
    "getpeername",
    "getsockname",
    "invalid_socket",
    "listen",
    "poll",
    "select",
    "server",
    "socket",
    "thread",
    "worker",
}


_HTTP_PATH_RE = re.compile(r"^/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%{}-]*$")
_TEMPLATE_PLACEHOLDER_RE = re.compile(r"\{[A-Za-z0-9_.-]+\}")
_REGEX_DIGIT_RE = re.compile(r"\[\[:digit:\]\]\+?|\[0-9\]\+?|\(\?:[^)]+\)|\\d\+?")
_SIP_URI_RE = re.compile(r"^(?:sips?:)[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+$", re.IGNORECASE)
_HTTP_PREFIX_QUALIFIERS = {"http", "daap", "dacp", "rsp", "daap-http"}


def _clean_http_path_token(token: str) -> str | None:
    cleaned = token.strip(",;()\"'")
    if cleaned.startswith("^/"):
        cleaned = cleaned[1:]
    if cleaned.endswith("$"):
        cleaned = cleaned[:-1]
    if not cleaned.startswith("/") or len(cleaned) < 2 and cleaned != "/":
        return None
    cleaned = _REGEX_DIGIT_RE.sub("1", cleaned)
    cleaned = _TEMPLATE_PLACEHOLDER_RE.sub("1", cleaned)
    cleaned = cleaned.replace("...", "1")
    if not _HTTP_PATH_RE.match(cleaned):
        return None
    return cleaned


def _extract_http_path(tokens: list[str]) -> str | None:
    for token in tokens:
        cleaned = _clean_http_path_token(token)
        if cleaned:
            return cleaned
    return None


def _is_escaped_multiline_text_request(text: str, commands: set[str] | None) -> bool:
    if "\n" in text or "\\r\\n" not in text:
        return False
    first = text.split("\\r\\n", 1)[0].split()
    return bool(first and commands and first[0].upper() in commands)


def _sanitize_protocol_arguments(protocol_key: str, method: str, arguments: list[str]) -> list[str]:
    if not arguments:
        return []
    if protocol_key in {"http", "daap-http"}:
        # Only retain a valid HTTP request-target path; discard natural-language prose.
        path = _extract_http_path(arguments)
        return [path] if path else []
    if protocol_key == "sip":
        for token in arguments:
            cleaned = token.strip("<>,;()\"'")
            if _SIP_URI_RE.match(cleaned):
                return [cleaned]
        return []
    if protocol_key in {"tls", "dtls", "ssh", "dicom"}:
        # Binary templates do not accept free-form prose arguments (directives start with --).
        return []
    if _semantic_argument(arguments[0]):
        return []
    return arguments


def is_client_send_transition(transition: Any) -> bool:
    message_type = str(getattr(transition, "message_type", "") or "").strip().lower()
    if not message_type:
        return False
    normalized = re.sub(r"[^a-z0-9]+", "_", message_type).strip("_")
    if message_type in _CLIENT_SEND_TYPES or normalized in _CLIENT_SEND_TYPES:
        return True
    if normalized.startswith("client_") and any(token in normalized for token in ("send", "request")):
        return True
    # Recognize explicit protocol-typed client requests emitted by source FSM builders
    # (e.g., "HTTP GET /stream.mp3", "HTTP request /login", "DACP HTTP request" with a concrete /path,
    # "SIP request" with a SIP method, "SSH2_MSG_USERAUTH_REQUEST").
    # Do NOT treat abstract prose-only HTTP dispatch edges (no concrete /path) as client_send, or
    # PathPlanner would prune them as unencodable client prerequisites and sever the graph.
    if normalized.startswith(("ssh_msg_", "ssh2_msg_")):
        return True
    if "http" in normalized and any(tok in normalized for tok in ("request", "get", "post", "put", "delete", "head", "patch")):
        raw_type = str(getattr(transition, "message_type", "") or "")
        raw_trigger = str(getattr(transition, "trigger", "") or "")
        if _extract_http_path(raw_trigger.split()) or _extract_http_path(raw_type.split()):
            return True
    if normalized == "sip_request":
        raw_trigger = str(getattr(transition, "trigger", "") or "")
        if client_seed_message(raw_trigger, "sip"):
            return True
    return False


def transition_client_seed_message(transition: Any, protocol: str) -> str | None:
    if not is_client_send_transition(transition):
        return None
    trigger_msg = client_seed_message(str(getattr(transition, "trigger", "") or ""), protocol)
    if trigger_msg:
        return trigger_msg
    return client_seed_message(str(getattr(transition, "message_type", "") or ""), protocol)


def normalize_transition_client_send(transition: Any, protocol: str) -> None:
    """Mark protocol-command transitions as client_send while leaving server/internal events intact."""

    message_type = str(getattr(transition, "message_type", "") or "").strip()
    normalized_type = re.sub(r"[^a-z0-9]+", "_", message_type.lower()).strip("_")
    if is_client_send_transition(transition) or normalized_type in _SERVER_OR_INTERNAL_TYPES:
        return
    if normalized_type in _INTERNAL_TOKENS:
        return
    trigger_message = client_seed_message(str(getattr(transition, "trigger", "") or ""), protocol)
    type_message = client_seed_message(message_type, protocol) if message_type else None
    if trigger_message or type_message:
        setattr(transition, "message_type", "client_send")


def client_seed_message(message: str, protocol: str) -> str | None:
    text = str(message).strip()
    if not text:
        return None
    lowered = text.lower()
    if lowered.startswith(("raw:", "raw-b64:", "base64:")):
        return str(message).lstrip()

    protocol_key = normalize_protocol(protocol)
    commands = PROTOCOL_METHODS.get(protocol_key)
    # Unescape double-escaped literal CRLF multi-line requests emitted by LLMs (e.g. "GET /api HTTP/1.1\\r\\n\\r\\n").
    if _is_escaped_multiline_text_request(text, commands):
        text = text.replace("\\r\\n", "\r\n").replace("\\n", "\n")
        message = text
    # Full text requests are wire material, not whitespace-separated templates.
    # Preserve headers, bodies and significant whitespace verbatim.
    if "\r\n" in message or "\n" in message:
        first = message.splitlines()[0].split()
        if first and commands and first[0].upper() in commands:
            return message
    parts = text.split()
    if len(parts) >= 2 and parts[0].lower().replace("_", "-").rstrip(":") == protocol_key:
        parts = parts[1:]
    if protocol_key in {"http", "daap-http"}:
        # Strip leading HTTP/DAAP/DACP/RSP qualifier words (e.g., "HTTP GET /stream.mp3",
        # "DAAP HTTP request /databases/{db}/containers") and support concrete route patterns
        # like "path matches ^/ctrl-int/[[:digit:]]+/stop$".
        while len(parts) >= 2 and parts[0].lower().rstrip(":") in _HTTP_PREFIX_QUALIFIERS:
            parts = parts[1:]
        if parts and parts[0].lower().rstrip(":") == "request":
            path = _extract_http_path(parts[1:])
            if path:
                return f"GET {path}"
        if parts and parts[0].upper().rstrip(":,;") not in (commands or set()):
            regex_path = next(
                (
                    cleaned
                    for tok in parts
                    if tok.strip(",;()\"'").startswith("^/")
                    for cleaned in [_clean_http_path_token(tok)]
                    if cleaned
                ),
                None,
            )
            if regex_path:
                return f"GET {regex_path}"
    if not parts:
        return None

    # Allow binary protocol triggers phrased as "receive DTLS_HT_CLIENT_HELLO" or containing an explicit method token.
    if protocol_key in {"tls", "dtls", "ssh"} and commands:
        raw_head = parts[0].upper().rstrip(":,;")
        if raw_head not in commands:
            upper_tokens = [re.sub(r"[^A-Z0-9_-]+", "", tok.upper()) for tok in parts]
            matched = _match_binary_trigger_token(protocol_key, upper_tokens, commands)
            if matched:
                directives = [token for token in parts if token.startswith("--") and len(token) > 2]
                return " ".join([matched, *directives]).strip()

    method = parts[0].upper().rstrip(":,;")
    if _looks_internal(parts[0]):
        return None
    if commands is not None and method not in commands and protocol_key not in EXTENSIBLE_METHOD_PROTOCOLS:
        return None
    if (commands is None or method not in commands) and not re.fullmatch(r"[A-Z][A-Z0-9_.-]{1,24}", method):
        return None

    directives = [token for token in parts[1:] if token.startswith("--") and len(token) > 2]
    arguments = [token for token in parts[1:] if not token.startswith("--")]
    arguments = _sanitize_protocol_arguments(protocol_key, method, arguments)
    # Reject bare HTTP/DAAP-HTTP prose triggers that lack a valid request path and directives.
    if protocol_key in {"http", "daap-http"} and not arguments and not any(
        d.startswith(("--path=", "--target=")) for d in directives
    ) and len(parts) > 1:
        return None
    normalized = " ".join([method, *arguments, *directives]).strip()
    return normalized or None


def _match_binary_trigger_token(protocol_key: str, tokens: list[str], commands: set[str]) -> str | None:
    aliases: dict[str, dict[str, str]] = {
        "dtls": {
            "DTLS_HT_CLIENT_HELLO": "CLIENT_HELLO",
            "DTLS_HT_CLIENT_KEY_EXCHANGE": "CLIENT_KEY_EXCHANGE",
            "DTLS_HT_CERTIFICATE": "CERTIFICATE",
            "DTLS_HT_CERTIFICATE_VERIFY": "CERTIFICATE_VERIFY",
            "DTLS_HT_FINISHED": "FINISHED",
            "DTLS_CT_CHANGE_CIPHER_SPEC": "CHANGE_CIPHER_SPEC",
            "DTLS_CT_ALERT": "ALERT",
            "CLIENT_HELLO": "CLIENT_HELLO",
            "CLIENTHELLO": "CLIENT_HELLO",
        },
        "tls": {
            "CLIENT_HELLO": "CLIENT_HELLO",
            "CLIENTHELLO": "CLIENT_HELLO",
            "CLIENT_KEY_EXCHANGE": "CLIENT_KEY_EXCHANGE",
            "CLIENTKEYEXCHANGE": "CLIENT_KEY_EXCHANGE",
            "CHANGE_CIPHER_SPEC": "CHANGE_CIPHER_SPEC",
            "FINISHED": "FINISHED",
            "CLOSE_NOTIFY": "CLOSE_NOTIFY",
            "ALERT": "ALERT",
        },
        "ssh": {
            "SSH2_MSG_KEXINIT": "SSH_MSG_KEXINIT",
            "SSH_MSG_KEXINIT": "SSH_MSG_KEXINIT",
            "SSH2_MSG_NEWKEYS": "SSH_MSG_NEWKEYS",
            "SSH_MSG_NEWKEYS": "SSH_MSG_NEWKEYS",
            "SSH2_MSG_KEXDH_INIT": "SSH_MSG_KEXDH_INIT",
            "SSH_MSG_KEXDH_INIT": "SSH_MSG_KEXDH_INIT",
            "SSH2_MSG_SERVICE_REQUEST": "SSH_MSG_SERVICE_REQUEST",
            "SSH_MSG_SERVICE_REQUEST": "SSH_MSG_SERVICE_REQUEST",
            "SSH2_MSG_USERAUTH_REQUEST": "SSH_MSG_USERAUTH_REQUEST",
            "SSH_MSG_USERAUTH_REQUEST": "SSH_MSG_USERAUTH_REQUEST",
            "SSH2_MSG_CHANNEL_OPEN": "SSH_MSG_CHANNEL_OPEN",
            "SSH_MSG_CHANNEL_OPEN": "SSH_MSG_CHANNEL_OPEN",
            "SSH2_MSG_CHANNEL_REQUEST": "SSH_MSG_CHANNEL_REQUEST",
            "SSH_MSG_CHANNEL_REQUEST": "SSH_MSG_CHANNEL_REQUEST",
            "SSH2_MSG_CHANNEL_DATA": "SSH_MSG_CHANNEL_DATA",
            "SSH_MSG_CHANNEL_DATA": "SSH_MSG_CHANNEL_DATA",
            "SSH2_MSG_CHANNEL_EOF": "SSH_MSG_CHANNEL_EOF",
            "SSH_MSG_CHANNEL_EOF": "SSH_MSG_CHANNEL_EOF",
            "SSH2_MSG_CHANNEL_CLOSE": "SSH_MSG_CHANNEL_CLOSE",
            "SSH_MSG_CHANNEL_CLOSE": "SSH_MSG_CHANNEL_CLOSE",
        },
    }
    proto_map = aliases.get(protocol_key, {})
    for token in tokens:
        mapped = proto_map.get(token)
        if mapped and mapped in commands:
            return mapped
        if token in commands:
            return token
    return None


def _looks_internal(text: str) -> bool:
    lowered = text.lower()
    normalized = re.sub(r"[^a-z0-9]+", "_", lowered).strip("_")
    if "()" in text or any(token in normalized for token in _INTERNAL_TOKENS):
        return True
    return " returns " in lowered or lowered.startswith(("return ", "on ", "when "))


def _semantic_argument(token: str) -> bool:
    cleaned = token.lower().strip(",:;()[]{}")
    return cleaned in _SEMANTIC_ARGUMENT_LEADERS or cleaned.endswith("succeeds") or cleaned.endswith("fails")
