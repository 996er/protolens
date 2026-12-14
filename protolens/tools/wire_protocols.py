"""Initial wire probes and lossless framing, not full protocol clients.

Layouts: RFC 1035, RFC 5246, RFC 6347, RFC 4253 and DICOM PS3.8 §9.3.
Stateful/encrypted continuations must be supplied as captured raw bytes.
"""
from __future__ import annotations

import re
import struct

from protolens.protocols import normalize_protocol


BINARY_METHODS = {
    "dns": {"QUERY", "DNS_QUERY"},
    "tls": {
        "CLIENT_HELLO", "CLIENTHELLO", "CLIENT_KEY_EXCHANGE", "CERTIFICATE",
        "CHANGE_CIPHER_SPEC", "FINISHED", "ALERT", "CLOSE_NOTIFY",
    },
    "dtls": {
        "CLIENT_HELLO", "CLIENTHELLO", "CLIENT_KEY_EXCHANGE", "CERTIFICATE",
        "CERTIFICATE_VERIFY", "CHANGE_CIPHER_SPEC", "FINISHED", "ALERT", "CLOSE_NOTIFY",
    },
    "ssh": {
        "IDENTIFICATION", "VERSION",
        "KEXINIT", "SSH_MSG_KEXINIT",
        "KEXDH_INIT", "SSH_MSG_KEXDH_INIT",
        "NEWKEYS", "SSH_MSG_NEWKEYS",
        "SERVICE_REQUEST", "SSH_MSG_SERVICE_REQUEST",
        "USERAUTH_REQUEST", "SSH_MSG_USERAUTH_REQUEST",
        "CHANNEL_OPEN", "SSH_MSG_CHANNEL_OPEN",
        "CHANNEL_REQUEST", "SSH_MSG_CHANNEL_REQUEST",
        "CHANNEL_DATA", "SSH_MSG_CHANNEL_DATA",
        "CHANNEL_EOF", "SSH_MSG_CHANNEL_EOF",
        "CHANNEL_CLOSE", "SSH_MSG_CHANNEL_CLOSE",
    },
    "dicom": {"A-ASSOCIATE-RQ", "A_ASSOCIATE_RQ", "A-RELEASE-RQ", "A_RELEASE_RQ", "A-ABORT", "A_ABORT"},
}

_SSH_TYPE_NAMES: dict[int, str] = {
    1: "DISCONNECT",
    5: "SERVICE_REQUEST",
    6: "SERVICE_ACCEPT",
    20: "KEXINIT",
    21: "NEWKEYS",
    30: "KEXDH_INIT",
    31: "KEXDH_REPLY",
    50: "USERAUTH_REQUEST",
    51: "USERAUTH_FAILURE",
    52: "USERAUTH_SUCCESS",
    80: "GLOBAL_REQUEST",
    90: "CHANNEL_OPEN",
    91: "CHANNEL_OPEN_CONFIRMATION",
    93: "CHANNEL_WINDOW_ADJUST",
    94: "CHANNEL_DATA",
    96: "CHANNEL_EOF",
    97: "CHANNEL_CLOSE",
    98: "CHANNEL_REQUEST",
}

_TLS_HANDSHAKE_NAMES: dict[int, str] = {
    1: "CLIENT_HELLO",
    2: "SERVER_HELLO",
    3: "HELLO_VERIFY_REQUEST",
    11: "CERTIFICATE",
    12: "SERVER_KEY_EXCHANGE",
    13: "CERTIFICATE_REQUEST",
    14: "SERVER_HELLO_DONE",
    15: "CERTIFICATE_VERIFY",
    16: "CLIENT_KEY_EXCHANGE",
    20: "FINISHED",
}


def encode_binary(message: str, protocol: str, sequence: int = 1) -> bytes:
    protocol = normalize_protocol(protocol)
    parts = message.split()
    method = parts[0].upper()
    args = [p for p in parts[1:] if not p.startswith("--")]
    options = dict(p[2:].split("=", 1) for p in parts[1:] if p.startswith("--") and "=" in p)
    if method not in BINARY_METHODS.get(protocol, set()):
        raise ValueError(f"unsupported {protocol} template {method}; use raw-b64 for exact wire bytes")
    if protocol == "dns":
        name = options.get("name", args[0] if args else "test.com").rstrip(".")
        labels = [label.encode("idna") for label in name.split(".")] if name else []
        if any(not label or len(label) > 63 for label in labels):
            raise ValueError("DNS labels must contain 1..63 bytes")
        qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
        if len(qname) > 255:
            raise ValueError("DNS name exceeds 255 wire bytes")
        qtype = options.get("type", args[1] if len(args) > 1 else "A").upper()
        types = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16,
                 "AAAA": 28, "SRV": 33, "OPT": 41, "DS": 43, "DNSKEY": 48, "ANY": 255}
        number = types[qtype] if qtype in types else int(qtype)
        return struct.pack("!6H", int(options.get("id", sequence)) & 65535, 0x0100, 1, 0, 0, 0) + qname + struct.pack("!HH", number, 1)
    if protocol in {"tls", "dtls"}:
        dtls = protocol == "dtls"
        version_opt = options.get("version", "").lower()
        if version_opt == "bad":
            version = b"\xfe\xf0" if dtls else b"\x03\x00"
        else:
            version = b"\xfe\xfd" if dtls else b"\x03\x03"
        content_type = 22
        if method in {"CLIENT_HELLO", "CLIENTHELLO"}:
            body = version + bytes(range(32)) + b"\x00"  # empty session ID
            if dtls:
                cookie = bytes.fromhex(options.get("cookie", ""))
                if len(cookie) > 255:
                    raise ValueError("DTLS cookie exceeds 255 bytes")
                body += bytes([len(cookie)]) + cookie
            suite_opt = options.get("suite", "").lower()
            if dtls:
                if suite_opt == "psk":
                    suites = b"\xc0\xa8"  # TLS_PSK_WITH_AES_128_CCM_8
                elif suite_opt == "ecdhe":
                    suites = b"\xc0\xae\xc0\x2b"  # TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 / GCM
                elif suite_opt == "malformed":
                    suites = b"\xff\xff"
                else:
                    suites = b"\xc0\xa8\xc0\xae\xc0\x2b"
            else:
                if suite_opt == "rsa":
                    suites = b"\x00\x2f\x00\x35"
                elif suite_opt == "ecdhe":
                    suites = b"\xc0\x2f\xc0\x30\xc0\x2b\xc0\x2c\xc0\x13\xc0\x14"
                elif suite_opt == "malformed":
                    suites = b"\xff\xff"
                else:
                    # Modern TLS 1.3 + TLS 1.2 ECDHE-GCM/CBC + RSA cipher suites for OpenSSL coverage.
                    suites = (
                        b"\x13\x01\x13\x02\x13\x03"
                        b"\xc0\x2f\xc0\x30\xc0\x2b\xc0\x2c\xc0\x13\xc0\x14"
                        b"\x00\x9c\x00\x9d\x00\x2f\x00\x35"
                    )
            body += struct.pack("!H", len(suites)) + suites + b"\x01\x00"
            if dtls:
                # Supported groups (secp256r1) + EC point formats + renegotiation_info for TinyDTLS.
                extensions = (
                    b"\x00\x0a\x00\x04\x00\x02\x00\x17"
                    b"\x00\x0b\x00\x02\x01\x00"
                    b"\xff\x01\x00\x01\x00"
                )
            elif version_opt == "tls12":
                extensions = (
                    b"\x00\x0a\x00\x06\x00\x04\x00\x1d\x00\x17"
                    b"\x00\x0b\x00\x02\x01\x00"
                    b"\x00\x0d\x00\x0a\x00\x08\x04\x03\x08\x04\x04\x01\x05\x03"
                    b"\xff\x01\x00\x01\x00"
                )
            else:
                # TLS 1.3 + TLS 1.2 compatible extensions: supported_versions, supported_groups,
                # signature_algorithms, ec_point_formats, key_share (x25519), renegotiation_info.
                x25519_pub = bytes((i + 32) & 0xFF for i in range(32))
                key_share_entry = b"\x00\x1d\x00\x20" + x25519_pub
                key_share_ext = b"\x00\x33" + struct.pack("!HH", len(key_share_entry) + 2, len(key_share_entry)) + key_share_entry
                extensions = (
                    b"\x00\x2b\x00\x05\x04\x03\x04\x03\x03"
                    b"\x00\x0a\x00\x06\x00\x04\x00\x1d\x00\x17"
                    b"\x00\x0b\x00\x02\x01\x00"
                    b"\x00\x0d\x00\x0a\x00\x08\x04\x03\x08\x04\x04\x01\x05\x03"
                    + key_share_ext
                    + b"\xff\x01\x00\x01\x00"
                )
            body += struct.pack("!H", len(extensions)) + extensions
            body = _wrap_handshake(1, body, dtls=dtls, sequence=sequence)
        elif method == "CLIENT_KEY_EXCHANGE":
            # PSK identity ("Client_identity") for DTLS or minimal ECDHE point for TLS.
            if dtls:
                ident = options.get("identity", "Client_identity").encode("ascii", errors="replace")
                kex_body = struct.pack("!H", len(ident)) + ident
            else:
                pub = b"\x04" + bytes((i + 1) & 0xFF for i in range(64))
                kex_body = bytes([len(pub)]) + pub
            body = _wrap_handshake(16, kex_body, dtls=dtls, sequence=sequence)
        elif method == "CERTIFICATE":
            body = _wrap_handshake(11, b"\x00\x00\x00", dtls=dtls, sequence=sequence)
        elif method == "CERTIFICATE_VERIFY":
            sig = b"\x04\x03\x00\x08" + b"\x30\x06\x02\x01\x01\x02\x01\x01"
            body = _wrap_handshake(15, sig, dtls=dtls, sequence=sequence)
        elif method == "FINISHED":
            body = _wrap_handshake(20, b"\x00" * 12, dtls=dtls, sequence=sequence)
        elif method == "CHANGE_CIPHER_SPEC":
            content_type, body = 20, b"\x01"
        else:
            content_type = 21
            body = bytes([int(options.get("level", "1")), int(options.get("description", "0"))])
        header = bytes([content_type]) + version
        if dtls:
            header += int(options.get("epoch", "0")).to_bytes(2, "big") + (sequence - 1).to_bytes(6, "big")
        return header + struct.pack("!H", len(body)) + body
    if protocol == "ssh":
        if method in {"IDENTIFICATION", "VERSION"}:
            banner = options.get("banner", "SSH-2.0-ProtoLens")
            return f"{banner}\r\n".encode("ascii", errors="replace")

        def string(value: bytes) -> bytes:
            return struct.pack("!I", len(value)) + value

        if method.endswith("NEWKEYS"):
            payload = b"\x15"
        elif method.endswith("KEXDH_INIT"):
            # SSH_MSG_KEXDH_INIT (30): mpint e
            payload = b"\x1e" + string(b"\x02")
        elif method.endswith("SERVICE_REQUEST"):
            service = options.get("service", "ssh-userauth").encode("ascii", errors="replace")
            payload = b"\x05" + string(service)
        elif method.endswith("USERAUTH_REQUEST"):
            user = options.get("user", "ubuntu").encode("ascii", errors="replace")
            service = options.get("service", "ssh-connection").encode("ascii", errors="replace")
            auth_method = options.get("method", "password").encode("ascii", errors="replace")
            payload = b"\x32" + string(user) + string(service) + string(auth_method)
            if auth_method == b"password":
                passwd = options.get("password", "ubuntu").encode("ascii", errors="replace")
                payload += b"\x00" + string(passwd)
        elif method.endswith("CHANNEL_OPEN"):
            chan_type = options.get("type", "session").encode("ascii", errors="replace")
            chan_id = int(options.get("channel", "0")) & 0xFFFFFFFF
            payload = b"\x5a" + string(chan_type) + struct.pack("!III", chan_id, 0x200000, 0x8000)
        elif method.endswith("CHANNEL_REQUEST"):
            chan_id = int(options.get("channel", "0")) & 0xFFFFFFFF
            req_type = options.get("request", "exec").encode("ascii", errors="replace")
            payload = b"\x62" + struct.pack("!I", chan_id) + string(req_type) + b"\x01"
            if req_type == b"exec":
                payload += string(options.get("command", "id").encode("ascii", errors="replace"))
        elif method.endswith("CHANNEL_DATA"):
            chan_id = int(options.get("channel", "0")) & 0xFFFFFFFF
            data = options.get("data", "exit\n").encode("ascii", errors="replace")
            payload = b"\x5e" + struct.pack("!I", chan_id) + string(data)
        elif method.endswith("CHANNEL_EOF"):
            chan_id = int(options.get("channel", "0")) & 0xFFFFFFFF
            payload = b"\x60" + struct.pack("!I", chan_id)
        elif method.endswith("CHANNEL_CLOSE"):
            chan_id = int(options.get("channel", "0")) & 0xFFFFFFFF
            payload = b"\x61" + struct.pack("!I", chan_id)
        else:
            algorithms = [b"diffie-hellman-group14-sha1", b"ssh-rsa", b"aes128-ctr", b"aes128-ctr",
                          b"hmac-sha1", b"hmac-sha1", b"none", b"none", b"", b""]
            payload = b"\x14" + bytes(range(16)) + b"".join(string(v) for v in algorithms) + b"\x00" * 5
        padding = 8 - ((5 + len(payload)) % 8)
        if padding < 4:
            padding += 8
        return struct.pack("!IB", 1 + len(payload) + padding, padding) + payload + b"\x00" * padding
    method = method.replace("_", "-")
    if method == "A-ASSOCIATE-RQ":
        def item(kind: int, value: bytes) -> bytes:
            return bytes([kind, 0]) + struct.pack("!H", len(value)) + value
        def ae(key: str, default: str) -> bytes:
            value = options.get(key, default).encode("ascii")
            if not value.strip() or len(value) > 16:
                raise ValueError("DICOM AE titles must contain 1..16 ASCII characters")
            return value.ljust(16, b" ")
        body = b"\x00\x01\x00\x00" + ae("called-ae", "ACME_STORE") + ae("calling-ae", "PROTOLENS") + b"\x00" * 32
        body += item(0x10, b"1.2.840.10008.3.1.1.1")
        body += item(0x20, b"\x01\x00\x00\x00" + item(0x30, b"1.2.840.10008.1.1") + item(0x40, b"1.2.840.10008.1.2"))
        body += item(0x50, item(0x51, struct.pack("!I", 16384)) + item(0x52, b"2.25.329800735698586629295641978511506172918"))
        kind = 1
    elif method == "A-RELEASE-RQ":
        kind, body = 5, b"\x00" * 4
    else:
        kind, body = 7, b"\x00\x00\x00\x00"
    return bytes([kind, 0]) + struct.pack("!I", len(body)) + body


def _wrap_handshake(msg_type: int, body: bytes, *, dtls: bool, sequence: int) -> bytes:
    size = len(body).to_bytes(3, "big")
    handshake = bytes([msg_type]) + size
    if dtls:
        handshake += (sequence - 1).to_bytes(2, "big") + b"\x00" * 3 + size
    return handshake + body


def dns_message_end(payload: bytes, start: int = 0) -> int:
    """Find DNS boundaries using section counts, including compressed names."""
    if len(payload) - start < 12:
        raise ValueError("truncated DNS header")
    counts = struct.unpack_from("!4H", payload, start + 4)
    cursor = start + 12

    def name_end(pos: int) -> int:
        for _ in range(128):
            if pos >= len(payload):
                break
            size = payload[pos]
            pos += 1
            if size == 0:
                return pos
            if size & 0xC0 == 0xC0:
                if pos >= len(payload):
                    break
                return pos + 1
            if size > 63:
                break
            pos += size
        raise ValueError("invalid or truncated DNS name")

    for section, count in enumerate(counts):
        for _ in range(count):
            cursor = name_end(cursor)
            if section == 0:
                cursor += 4
            else:
                if cursor + 10 > len(payload):
                    raise ValueError("truncated DNS resource record")
                cursor += 10 + int.from_bytes(payload[cursor + 8:cursor + 10], "big")
            if cursor > len(payload):
                raise ValueError("truncated DNS message")
    return cursor


def split_wire_messages(payload: bytes, protocol: str) -> list[bytes]:
    """Never discard bytes; keep an unframeable remainder as one opaque message."""
    protocol = normalize_protocol(protocol)
    chunks: list[bytes] = []
    offset = 0
    smtp_data = False
    while offset < len(payload):
        remaining = payload[offset:]
        end = -1
        if protocol in {"tls", "dtls", "dicom", "ssh"}:
            if protocol == "ssh" and remaining.startswith(b"SSH-"):
                mark = remaining.find(b"\n")
                end = mark + 1 if mark >= 0 else -1
            else:
                header, size_start, size_end = {"tls": (5, 3, 5), "dtls": (13, 11, 13),
                                                "dicom": (6, 2, 6), "ssh": (4, 0, 4)}[protocol]
                if len(remaining) >= header:
                    end = header + int.from_bytes(remaining[size_start:size_end], "big")
                    # AFLNet's patched OpenSSH format appends an 8-byte MAC to
                    # post-key-exchange packets (e.g. SERVICE_REQUEST, USERAUTH, CHANNEL_*).
                    if protocol == "ssh":
                        if len(remaining) < 6:
                            end = -1
                        elif 20 <= remaining[5] <= 49:
                            pass  # cleartext KEX packet: 4 + pkt_len
                        elif remaining[5] in _SSH_TYPE_NAMES:
                            if end + 8 <= len(remaining) and (
                                end + 8 == len(remaining)
                                or (
                                    end + 14 <= len(remaining)
                                    and remaining[end + 13] in _SSH_TYPE_NAMES
                                )
                            ):
                                end = end + 8
                            elif end > len(remaining):
                                end = -1
                        else:
                            end = -1
        elif protocol == "dns":
            try:
                end = dns_message_end(remaining)
            except ValueError:
                pass
        elif protocol in {"rtsp", "http", "daap-http", "sip"}:
            mark = remaining.find(b"\r\n\r\n")
            if mark >= 0:
                headers = remaining[:mark]
                length = re.findall(rb"(?im)^(?:content-length|l):\s*(\d+)\s*$", headers)
                if not re.search(rb"(?im)^transfer-encoding:", headers) and len(length) <= 1:
                    end = mark + 4 + (int(length[0]) if length else 0)
        else:
            separator = b"\r\n.\r\n" if smtp_data else b"\r\n"
            mark = remaining.find(separator)
            if mark >= 0:
                end = mark + len(separator)
                smtp_data = protocol == "smtp" and not smtp_data and remaining[:end].strip().upper() == b"DATA"
        if end <= 0 or end > len(remaining):
            chunks.append(remaining)
            break
        chunks.append(remaining[:end])
        offset += end
    return chunks


def wire_method(payload: bytes, protocol: str) -> str:
    protocol = normalize_protocol(protocol)
    if not payload:
        return "RAW"
    if protocol == "dns":
        return "QUERY" if len(payload) >= 12 and not payload[2] & 0x80 else "RAW"
    if protocol in {"tls", "dtls"}:
        header = 13 if protocol == "dtls" else 5
        if len(payload) > header and payload[0] == 22:
            return _TLS_HANDSHAKE_NAMES.get(payload[header], "HANDSHAKE")
        return {20: "CHANGE_CIPHER_SPEC", 21: "ALERT", 23: "APPLICATION_DATA"}.get(payload[0], "RAW")
    if protocol == "dicom":
        return {1: "A-ASSOCIATE-RQ", 2: "A-ASSOCIATE-AC", 3: "A-ASSOCIATE-RJ",
                4: "P-DATA-TF", 5: "A-RELEASE-RQ", 6: "A-RELEASE-RP", 7: "A-ABORT"}.get(payload[0], "RAW")
    if protocol == "ssh":
        if payload.startswith(b"SSH-"):
            return "IDENTIFICATION"
        return _SSH_TYPE_NAMES.get(payload[5], "RAW") if len(payload) > 5 else "RAW"
    return payload.split(None, 1)[0].decode("ascii", errors="replace") if payload.strip() else "RAW"
