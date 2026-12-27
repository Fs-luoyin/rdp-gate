#!/usr/bin/env python3
"""RDP Account Gate v2 - learning mode + whitelist CredSSP client + splice.

v1 behavior (learning mode, non-whitelist) is preserved byte-for-byte:
TLS terminate -> T1/T2 -> parse TYPE3 -> extract username -> whitelist verdict -> close.

v2 adds the whitelist path (PHASE2-SPEC.md 搂2.2, seven-step state machine):
  /client-verify -> send pubKeyAuth -> drop client authInfo -> buffer client bytes
  -> upstream 13389 (X.224 CR HYBRID -> CC -> TLS#2 -> PC TSRequest version echo
  -> gate T1 (mstsc 40B raw TYPE1) -> PC TYPE2 -> /pc-type3 -> TYPE3 -> PC pubKeyAuth
  (local verify) -> /pc-authinfo -> authInfo -> flush buffer -> bidirectional splice.

Security invariants (spec 搂5):
  - gate never holds MS passwords or client-side session keys (client authInfo dropped)
  - engine failure never degrades to passthrough
  - upstream negotiation is HYBRID, never SSL-only
"""
import asyncio
import argparse
import datetime
import hashlib
import hmac
import json
import os
import secrets
import ssl
import struct
import sys
import urllib.request

BASE = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE, "config.json")
CERT = os.path.join(BASE, "gate-cert.pem")
KEY = os.path.join(BASE, "gate-key.pem")
LOG_PATH = "/var/log/rdp-gate.log"
LOG_MAX = 50 * 1024 * 1024
NTLM_SIG = b"NTLMSSP\x00"
PHASE_TIMEOUT = 15.0          # seconds per phase (incl. waiting for TYPE3)
MAX_BUF = 131072
RAW_BUF_MAX = 262144

# TPKT(4) + X.224 CC(7) + RDP_NEG_RSP(type=02 flags=00 len=0008 proto=00000002)
X224_CC = bytes.fromhex("030000130ed000001234000200080002000000")

# UNICODE | REQUEST_TARGET | SIGN | SEAL | NEGOTIATE_NTLM | ALWAYS_SIGN |
# EXTENDED_SESSION_SECURITY | NEGOTIATE_128 | NEGOTIATE_KEY_EXCH
NTLM_SUPPORTED = 0x60088235
NTLM_FLAGS = 0x00000205  # UNICODE | REQUEST_TARGET | NEGOTIATE_NTLM (fallback)

# ---- v2 whitelist-path constants (PHASE2-SPEC.md 搂2.2) ----

# xfreerdp negotiation prologue: TPKT + X.224 CR + RDP_NEG_REQ(proto=SSL|HYBRID=3).
# Never downgrade to SSL-only (spec 搂5).
X224_CR_HYBRID = bytes.fromhex("030000130ee000000000000100080003000000")

# mstsc-identical 40-byte raw NTLM TYPE1 (real Win11 mstsc capture, flags
# 0xe20882b7, version 10.0.26100 rev 15). Reused verbatim toward the PC.
T1_MSTSC = bytes.fromhex(
    "4e544c4d5353500001000000b78208e200000000000000000000000000000000"
    "0a00f4650000000f")

# "CredSSP Server-To-Client Binding Hash\0" (38 bytes incl. trailing NUL)
SERVER_CLIENT_HASH_MAGIC = (
    b"CredSSP Server-To-Client Binding Hash\x00")

NTLM_KEYEXCH = 0x40000000
NTLM_VERSION_FLAG = 0x02000000

# MS-NLMP 3.4.3 key-derivation magics (winpr ntlm_compute.c NTLM_*_MAGIC);
# the trailing NUL is part of the MD5 input.  NOTE: the PHASE2-SPEC 搂1.1.3
# strings ("NTLMSSP ... magic constant") are WRONG 鈥?verified against
# FreeRDP 2.6.1 source and TestNTLM vectors.
NTLM_CLIENT_SIGN_MAGIC = b"session key to client-to-server signing key magic constant\x00"
NTLM_SERVER_SIGN_MAGIC = b"session key to server-to-client signing key magic constant\x00"
NTLM_CLIENT_SEAL_MAGIC = b"session key to client-to-server sealing key magic constant\x00"
NTLM_SERVER_SEAL_MAGIC = b"session key to server-to-client sealing key magic constant\x00"


def validate_config(cfg):
    """Validate user-editable port fields and return a clean copy."""
    if not isinstance(cfg, dict):
        raise ValueError("config must be a JSON object")
    cfg = dict(cfg)
    port = cfg.get("listen_port", 3389)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("listen_port must be an integer between 1 and 65535")
    cfg["listen_port"] = port
    cfg["upstream"] = _check_hostport(cfg.get("upstream", "127.0.0.1:13390"), "upstream")
    if cfg.get("upstream_reencode"):
        cfg["upstream_reencode"] = _check_hostport(cfg["upstream_reencode"], "upstream_reencode")
    if cfg.get("mode", "learning") not in ("learning", "enforce"):
        raise ValueError("mode must be 'learning' or 'enforce'")
    if cfg.get("route", "direct") not in ("direct", "reencode"):
        raise ValueError("route must be 'direct' (transparent passthrough) or 'reencode' (FreeRDP proxy decode/re-encode)")
    return cfg


def _check_hostport(value, name):
    host, sep, port_s = str(value).rpartition(":")
    try:
        up_port = int(port_s)
    except ValueError:
        raise ValueError("%s must be host:port" % name)
    if not sep or not host or not 1 <= up_port <= 65535:
        raise ValueError("%s must be host:port with a valid port" % name)
    return "%s:%d" % (host, up_port)


def upstream_for_route(cfg):
    """Return the upstream for the configured graphics route.

    direct   -> cfg["upstream"] (FreeRDP proxy with GFX passthrough)
    reencode -> cfg["upstream_reencode"] if set, else cfg["upstream"]
                (operator has switched the shared proxy to GFX=false)
    """
    route = cfg.get("route", "direct")
    if route == "reencode":
        return cfg.get("upstream_reencode") or cfg.get("upstream", "127.0.0.1:13390")
    return cfg.get("upstream", "127.0.0.1:13390")


def load_config(path=None):
    with open(path or CONFIG_PATH, "r", encoding="utf-8") as f:
        return validate_config(json.load(f))


def log(event, **kw):
    rec = {"ts": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
           "event": event}
    rec.update(kw)
    line = json.dumps(rec, ensure_ascii=False)
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > LOG_MAX:
            os.replace(LOG_PATH, LOG_PATH + ".1")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except Exception as e:
        print("[gate] log write failed: %r" % (e,), file=sys.stderr, flush=True)
    print("[gate] " + line, file=sys.stderr, flush=True)


class BadProto(Exception):
    pass


class PcAuthError(Exception):
    """The PC answered our TYPE3 with a CredSSP errorCode (auth rejected)."""

    def __init__(self, code):
        super().__init__("pc_error_code=0x%08x" % (code & 0xFFFFFFFF))
        self.code = code & 0xFFFFFFFF


class EngineError(Exception):
    pass


# ---------------------------------------------------------------------------
# DER helpers
# ---------------------------------------------------------------------------

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_parse_at(buf, pos=0):
    """Parse one DER TLV at buf[pos].

    Return (tag, value_bytes, total_consumed), or None when the TLV is
    incomplete (caller should wait for more bytes)."""
    if pos >= len(buf):
        return None
    tag = buf[pos]
    i = pos + 1
    if i >= len(buf):
        return None
    b = buf[i]
    i += 1
    if b < 0x80:
        length = b
    else:
        n = b & 0x7F
        if n == 0 or n > 4 or i + n > len(buf):
            return None
        length = int.from_bytes(buf[i:i + n], "big")
        i += n
    end = i + length
    if end > len(buf):
        return None
    return tag, buf[i:end], end - pos


def der_parse_tsrequest(msg):
    """Parse a TSRequest SEQUENCE into {context_tag: value_bytes} (tags 0-5)."""
    if not msg or msg[0] != 0x30:
        raise BadProto("not_tsrequest")
    parsed = der_parse_at(msg, 0)
    if not parsed:
        raise BadProto("tsrequest_incomplete")
    _tag, content, _n = parsed
    out = {}
    pos = 0
    while pos < len(content):
        t = der_parse_at(content, pos)
        if not t:
            break
        tag, value, consumed = t
        if 0xA0 <= tag <= 0xA5:
            out[tag - 0xA0] = value
        pos += consumed
    return out


def der_octet_string(value):
    """Extract the payload of an OCTET STRING TLV value (04 xx ...)."""
    if not value or value[0] != 0x04:
        raise BadProto("not_octet_string")
    parsed = der_parse_at(value, 0)
    if not parsed:
        raise BadProto("octet_string_incomplete")
    return parsed[1]


def der_integer(value):
    """Decode a DER INTEGER TLV value (02 xx ...) as a signed int."""
    if not value or value[0] != 0x02:
        raise BadProto("not_integer")
    parsed = der_parse_at(value, 0)
    if not parsed or not parsed[1]:
        raise BadProto("integer_incomplete")
    return int.from_bytes(parsed[1], "big", signed=True)


def pubkey_bits_from_spki(spki_der):
    """Raw public key bit string from a SubjectPublicKeyInfo DER.

    SPKI ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }.
    The BIT STRING content is prefixed by one "unused bits" octet (0)."""
    parsed = der_parse_at(spki_der, 0)
    if not parsed or parsed[0] != 0x30:
        raise BadProto("not_spki")
    _tag, content, _n = parsed
    alg = der_parse_at(content, 0)
    if not alg or alg[0] != 0x30:
        raise BadProto("bad_algorithm")
    bits_pos = alg[2]
    bits = der_parse_at(content, bits_pos)
    if not bits or bits[0] != 0x03 or not bits[1]:
        raise BadProto("bad_bitstring")
    return bits[1][1:]  # skip "unused bits" octet


def pubkey_sha256(spki_der, mode):
    """SHA256 over the certificate public key; two accepted 鍙ｅ緞 (spec 搂1.1.5):
    mode="spki" -> whole SubjectPublicKeyInfo (FreeRDP i2d_PUBKEY, matches
    Windows SSPI interop); mode="raw" -> bare key bit string only."""
    if mode == "raw":
        return hashlib.sha256(pubkey_bits_from_spki(spki_der)).digest()
    return hashlib.sha256(spki_der).digest()


_GATE_SPKI_CACHE = None


def gate_pubkey_spki():
    """SubjectPublicKeyInfo DER of the gate TLS#1 certificate (cached)."""
    global _GATE_SPKI_CACHE
    if _GATE_SPKI_CACHE is None:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat)
        with open(CERT, "rb") as f:
            cert = x509.load_pem_x509_certificate(f.read())
        _GATE_SPKI_CACHE = cert.public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    return _GATE_SPKI_CACHE


# ---------------------------------------------------------------------------
# NTLM/CredSSP helpers (v2)
# ---------------------------------------------------------------------------

def rc4_keystream(key, n):
    """First n bytes of the RC4 keystream for `key` (fresh stream)."""
    S = list(range(256))
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & 0xFF
        S[i], S[j] = S[j], S[i]
    out = bytearray()
    i = j = 0
    for _ in range(n):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def derive_key(esk, magic):
    return hashlib.md5(esk + magic).digest()


def pc_key_candidates(resp):
    """Candidate (sign_key, seal_key) pairs for verifying the PC's pubKeyAuth.

    The PC acts as the CredSSP/NTLM server, so its outbound blobs use the
    server-to-client key magic.  The engine's /pc-type3 naming (client_*) is
    taken first per spec 搂1.4; explicit server_* fields and a derivable
    exported_session_key are also accepted so either naming convention works."""
    cands = []

    def add(sign, seal):
        if isinstance(sign, str) and isinstance(seal, str):
            try:
                pair = (bytes.fromhex(sign), bytes.fromhex(seal))
            except ValueError:
                return
            if pair not in cands:
                cands.append(pair)

    # PC pubKeyAuth is sealed with the PC's outbound (server-to-client) keys;
    # the engine returns them explicitly (lead correction #4).
    add(resp.get("server_sign_key"), resp.get("server_seal_key"))
    add(resp.get("client_sign_key"), resp.get("client_seal_key"))
    esk_hex = resp.get("exported_session_key") or resp.get("esk")
    if isinstance(esk_hex, str):
        try:
            esk = bytes.fromhex(esk_hex)
        except ValueError:
            esk = None
        if esk:
            for pair in (
                (derive_key(esk, NTLM_SERVER_SIGN_MAGIC),
                 derive_key(esk, NTLM_SERVER_SEAL_MAGIC)[:16]),
                (derive_key(esk, NTLM_CLIENT_SIGN_MAGIC),
                 derive_key(esk, NTLM_CLIENT_SEAL_MAGIC)[:16]),
            ):
                if pair not in cands:
                    cands.append(pair)
    return cands


def ntlm_ap_decrement_le(data):
    """ap_integer_decrement_le (nla.c public-key echo convention)."""
    out = bytearray(data)
    for i in range(len(out)):
        out[i] = (out[i] - 1) & 0xFF
        if out[i] != 0xFF:
            break
    return bytes(out)


def verify_pc_pubkeyauth(blob, pc_pubkey_hash, key_candidates,
                         client_nonce=b"", expected_pubkey_bits=None):
    """Locally verify the PC's pubKeyAuth (spec 搂1.4 / 搂2.2 step 5).

    Hash variant (TSRequest >= 5): blob = 16B NTLM signature + RC4-sealed
    SHA256(ServerClientHashMagic + ClientNonce + pubkey_bytes).  The RC4
    stream (FreeRDP ntlm.c Encrypt/DecryptMessage) runs data first, then the
    8-byte signature checksum.  Echo variant (legacy) is also attempted.

    NOTE (nla.c:1222/1459): the SHA256 input is the RAW public key bytes
    (i2d_PublicKey == SPKI BIT STRING content), NOT a hash of them.  The
    pc_pubkey_hash parameter therefore carries the raw key bytes.

    Return ("hash"|"echo", candidate_index, sig_ok) or None on failure."""
    if len(blob) < 48:
        return None
    sig = blob[:16]
    data = blob[16:]
    for idx, (sign_key, seal_key) in enumerate(key_candidates):
        ks = rc4_keystream(seal_key, len(data) + 8)
        dec = bytes(a ^ b for a, b in zip(data, ks[:len(data)]))
        expected = hashlib.sha256(
            SERVER_CLIENT_HASH_MAGIC + client_nonce + pc_pubkey_hash).digest()
        if len(dec) == len(expected) and hmac.compare_digest(dec, expected):
            sig_ok = _check_ntlm_signature(sig, dec, sign_key, ks, len(data), 0)
            return ("hash", idx, sig_ok)
        if expected_pubkey_bits is not None:
            if hmac.compare_digest(ntlm_ap_decrement_le(dec), expected_pubkey_bits):
                sig_ok = _check_ntlm_signature(sig, dec, sign_key, ks, len(data), 0)
                return ("echo", idx, sig_ok)
    return None


def _check_ntlm_signature(sig, plaintext, sign_key, ks, data_len, seqnum):
    """Best-effort NTLM signature check (16B: version + RC4'd checksum + seq).
    The checksum RC4 stream position follows the data (ntlm.c)."""
    if len(sig) != 16 or len(sign_key) != 16:
        return None
    digest = hmac.new(sign_key,
                      struct.pack("<I", seqnum) + plaintext,
                      hashlib.md5).digest()
    checksum = bytes(a ^ b for a, b in zip(sig[4:12], ks[data_len:data_len + 8]))
    ok = checksum == digest[:8]
    seq_ok = struct.unpack_from("<I", sig, 12)[0] == seqnum
    return ok and seq_ok


def parse_type2(msg):
    """Parse a NTLM TYPE2 CHALLENGE; return (challenge, target_info, flags)."""
    if len(msg) < 48 or msg[8:12] != b"\x02\x00\x00\x00":
        raise BadProto("bad_type2")
    flags = struct.unpack_from("<I", msg, 20)[0]
    challenge = msg[24:32]
    ti_len, _ti_max, ti_off = struct.unpack_from("<HHI", msg, 40)
    if ti_off + ti_len > len(msg):
        raise BadProto("bad_type2_targetinfo")
    return challenge, msg[ti_off:ti_off + ti_len], flags


def ntlm_msg_length(msg):
    """Full NTLM message length (header + fixed extras + payload) starting
    from the NTLMSSP signature.  Used to cut messages out of the stream."""
    if len(msg) < 32:
        raise BadProto("short_ntlm")
    mtype = int.from_bytes(msg[8:12], "little")
    if mtype == 1:   # NEGOTIATE: flags@12, domain@16, workstation@24, version@32
        flags = struct.unpack_from("<I", msg, 12)[0]
        end = 32
        for off in (16, 24):
            l, _mx, o = struct.unpack_from("<HHI", msg, off)
            end = max(end, o + l)
        if flags & NTLM_VERSION_FLAG:
            end = max(end, 40)
        return end
    if mtype == 2:   # CHALLENGE: targetname@12, flags@20, targetinfo@40
        flags = struct.unpack_from("<I", msg, 20)[0]
        ti_len, _mx, ti_off = struct.unpack_from("<HHI", msg, 40)
        end = max(48, ti_off + ti_len)
        if flags & NTLM_VERSION_FLAG:
            end = max(end, 56)
        return end
    if len(msg) < 64:
        raise BadProto("short_ntlm")
    end = 64
    for off in (12, 20, 28, 36, 44, 52):
        l, _mx, o = struct.unpack_from("<HHI", msg, off)
        end = max(end, o + l)
    flags = struct.unpack_from("<I", msg, 60)[0]
    if flags & NTLM_VERSION_FLAG:
        end = max(end, 72)
    if flags & NTLM_KEYEXCH:      # MIC occupies 64..79
        end = max(end, 80)
        if flags & NTLM_VERSION_FLAG:
            end = max(end, 88)
    return end


# ---------------------------------------------------------------------------
# TSRequest wrappers
# ---------------------------------------------------------------------------

def wrap_tsrequest(ntlm_msg, spnego=False, version=5):
    # MS-CSSP: TSRequest { version INTEGER, negoToken [1] NegoData }
    # NegoData ::= SEQUENCE OF NegoDataItem
    # NegoDataItem ::= SEQUENCE { negoToken [0] OCTET STRING }
    # Newer Windows clients (mstsc TSRequest v6) reset the connection if the
    # server replies with a lower version 鈥?echo the client's version back.
    if spnego:  # NegTokenResp: A2 { SEQUENCE { responseToken [2] OCTET STRING } }
        inner = b"\xa2" + der_len(len(ntlm_msg)) + ntlm_msg
        ntlm_msg = b"\x30" + der_len(len(inner)) + inner
    octet = b"\x04" + der_len(len(ntlm_msg)) + ntlm_msg
    a0 = b"\xa0" + der_len(len(octet)) + octet   # [0] negoToken = OCTET STRING
    item = b"\x30" + der_len(len(a0)) + a0
    seq = b"\x30" + der_len(len(item)) + item
    a1 = b"\xa1" + der_len(len(seq)) + seq
    ver = b"\xa0\x03\x02\x01" + bytes([version])
    body = ver + a1
    return b"\x30" + der_len(len(body)) + body


def wrap_tsrequest_pubkeyauth(blob, version=5):
    # TSRequest { version, pubKeyAuth [3] OCTET STRING } (server -> client)
    octet = b"\x04" + der_len(len(blob)) + blob
    a3 = b"\xa3" + der_len(len(octet)) + octet
    body = b"\xa0\x03\x02\x01" + bytes([version]) + a3
    return b"\x30" + der_len(len(body)) + body


def wrap_tsrequest_authinfo(authinfo, version=5):
    # TSRequest { version, authInfo [2] OCTET STRING } (client -> server)
    octet = b"\x04" + der_len(len(authinfo)) + authinfo
    a2 = b"\xa2" + der_len(len(octet)) + octet
    body = b"\xa0\x03\x02\x01" + bytes([version]) + a2
    return b"\x30" + der_len(len(body)) + body


def parse_tsrequest_version(buf):
    """Extract the TSRequest version INTEGER from a client T1 (default 5).
    Wire shape: 30 <len> A0 03 [02 01 <v>] 鈥?the pattern A0 03 02 01 ends
    right before the version value byte, so value = buf[i + 4].
    Unit-verified against real captures: v6=3037a003020106a1..., v2=302fa003020102a1..."""
    try:
        i = buf.find(b"\xa0\x03\x02\x01", 0, 16)
        if i >= 0:
            v = buf[i + 4]
            if 1 <= v <= 7:
                return v
    except Exception:
        pass
    return 5


# ---------------------------------------------------------------------------
# Engine client (hinas password engine via frp 10809; spec 搂1)
# ---------------------------------------------------------------------------

def engine_post(cfg, path, payload):
    url = cfg.get("engine_url", "").rstrip("/") + path
    if not url or url in ("/" + path):
        raise EngineError("engine_not_configured")
    if not cfg.get("engine_token"):
        raise EngineError("engine_token_missing")
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method="POST",
        headers={"Content-Type": "application/json",
                 "X-Token": cfg.get("engine_token", "")})
    ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=10.0, context=ctx) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except EngineError:
        raise
    except Exception as e:   # URLError/HTTPError/timeout/JSON 鈥?all engine failures
        raise EngineError("%s: %r" % (type(e).__name__, str(e)[:150]))
    if not isinstance(body, dict):
        raise EngineError("engine_bad_response")
    return body


async def engine_call(cfg, path, payload):
    loop = asyncio.get_event_loop()
    return await loop.run_in_executor(None, engine_post, cfg, path, payload)


# ---------------------------------------------------------------------------
# v1 learning-mode protocol pieces (unchanged)
# ---------------------------------------------------------------------------

def build_type2():
    """Faithful replica of a real Windows RDP server CHALLENGE.

    Byte-verified against a live capture from the user's own Win11 RDP
    (10.0.26100): flags 0xe28a8235, target name + full target info AV pairs.
    Never mirror client flags 鈥?a real server offers a fixed capability set,
    and omitting KEY_EXCH/128 makes Windows SSPI clients abort (mstsc resets).

    Returns (msg, challenge)."""
    flags = 0xe28a8235
    name = "FANSH".encode("utf-16le")
    ti = b""
    ti += struct.pack("<HH", 2, 10) + name              # MsvAvNbDomainName
    ti += struct.pack("<HH", 1, 10) + name              # MsvAvNbComputerName
    ti += struct.pack("<HH", 4, 10) + name              # MsvAvDnsDomainName
    ti += struct.pack("<HH", 3, 10) + "Fansh".encode("utf-16le")  # MsvAvDnsComputerName
    ti += struct.pack("<HH", 7, 8) + secrets.token_bytes(8)       # MsvAvTimestamp
    ti += b"\x00\x00\x00\x00"                           # MsvAvEOL
    challenge = secrets.token_bytes(8)
    msg = NTLM_SIG + struct.pack("<I", 2)
    msg += struct.pack("<HHI", len(name), len(name), 56)          # target name @56
    msg += struct.pack("<I", flags)
    msg += challenge
    msg += b"\x00" * 8                                            # reserved
    msg += struct.pack("<HHI", len(ti), len(ti), 56 + len(name))  # target info @66
    msg += b"\x0a\x00\xf4\x65\x00\x00\x00\x0f"                    # version 10.0.26100 rev 15
    msg += name + ti
    return msg, challenge


def parse_type3(msg):
    """Return (username, domain, flags) parsed from NTLM TYPE3 at msg start."""
    try:
        if len(msg) < 64 or msg[8:12] != b"\x03\x00\x00\x00":
            return None, None, 0
        d_len, _dm, d_off = struct.unpack_from("<HHI", msg, 28)
        u_len, _um, u_off = struct.unpack_from("<HHI", msg, 36)
        flags = struct.unpack_from("<I", msg, 60)[0]
        enc = "utf-16le" if flags & 0x00000001 else "latin-1"
        user = msg[u_off:u_off + u_len].decode(enc, "replace") if u_len else ""
        dom = msg[d_off:d_off + d_len].decode(enc, "replace") if d_len else ""
        return user, dom, flags
    except Exception:
        return None, None, 0


async def read_x224_cr(reader):
    hdr = await asyncio.wait_for(reader.readexactly(4), PHASE_TIMEOUT)
    if hdr[0] != 3:
        raise BadProto("bad_tpkt")
    tlen = int.from_bytes(hdr[2:4], "big")
    if tlen < 12 or tlen > 8192:
        raise BadProto("bad_tpkt_len")
    return await asyncio.wait_for(reader.readexactly(tlen - 4), PHASE_TIMEOUT)


def neg_req_protocols(body):
    n = len(body)
    for i in range(max(0, n - 7)):
        if body[i] == 0x01 and body[i + 1] == 0x00 and body[i + 2] == 0x08 and body[i + 3] == 0x00:
            return int.from_bytes(body[i + 4:i + 8], "little")
    return None


async def upgrade_tls(reader, writer):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT, KEY)
    try:  # scanners may use old TLS; relax OpenSSL security level
        ctx.minimum_version = ssl.TLSVersion.TLSv1
        ctx.set_ciphers("DEFAULT@SECLEVEL=0")
    except Exception:
        pass
    loop = asyncio.get_event_loop()
    transport = writer.transport
    protocol = transport.get_protocol()
    new_tr = await asyncio.wait_for(
        loop.start_tls(transport, protocol, ctx, server_side=True), PHASE_TIMEOUT)
    writer._transport = new_tr
    return reader, writer


# ---------------------------------------------------------------------------
# v2 upstream (gate acts as CredSSP client toward the real PC)
# ---------------------------------------------------------------------------

async def upstream_tls(reader, writer, host):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Windows schannel does not support NTLM/CredSSP over TLS 1.3 (no
    # transcript binding); RDP NLA requires TLS 1.2.  Without this cap the
    # PC's NTLM layer hangs silently after a valid AUTHENTICATE.
    ctx.maximum_version = ssl.TLSVersion.TLSv1_2
    loop = asyncio.get_event_loop()
    transport = writer.transport
    protocol = transport.get_protocol()
    new_tr = await asyncio.wait_for(
        loop.start_tls(transport, protocol, ctx, server_side=False,
                       server_hostname=host), PHASE_TIMEOUT)
    writer._transport = new_tr
    return reader, writer


async def read_der_message(reader):
    """Read one complete DER TLV (TSRequest) from the decrypted stream."""
    first = await asyncio.wait_for(reader.readexactly(1), PHASE_TIMEOUT)
    if first[0] != 0x30:
        raise BadProto("expected_tsrequest")
    hdr = bytearray(first)
    b = await asyncio.wait_for(reader.readexactly(1), PHASE_TIMEOUT)
    hdr += b
    if b[0] < 0x80:
        length = b[0]
    else:
        n = b[0] & 0x7F
        if n == 0 or n > 4:
            raise BadProto("bad_der_len")
        rest = await asyncio.wait_for(reader.readexactly(n), PHASE_TIMEOUT)
        hdr += rest
        length = int.from_bytes(rest, "big")
    body = await asyncio.wait_for(reader.readexactly(length), PHASE_TIMEOUT)
    return bytes(hdr) + body


def extract_ntlm_message(buf, expected_type):
    """Locate the NTLM message of `expected_type` inside a TSRequest buffer;
    return (msg_bytes, offset)."""
    idx = buf.find(NTLM_SIG)
    if idx < 0:
        raise BadProto("no_ntlm_message")
    mtype = int.from_bytes(buf[idx + 8:idx + 12], "little")
    if mtype != expected_type:
        raise BadProto("unexpected_ntlm_type_%d" % mtype)
    length = ntlm_msg_length(buf[idx:])
    return buf[idx:idx + length], idx


def compute_epa_avs(cert_der, spn_host="rdp.example.com"):
    """CredSSP EPA: build the MsvAvChannelBindings and MsvAvTargetName AV
    pairs the PC's NTLM expects in the client blob (AvId 10 / 9 per
    winpr ntlm.h enum; AvId order verified against FreeRDP 2.6.1 source).

    CBT (RFC 5929 tls-server-end-point) = "tls-server-end-point:" +
    SHA256(server cert DER); the server cert here is the PC certificate from
    the TLS#2 session (the PC validates the binding against its own session).
    MsvAvChannelBindings value = MD5(SEC_CHANNEL_BINDINGS) with zeroed
    initiator/acceptor fields and cbApplicationDataLength=32 (FreeRDP
    tls.c:611-647).  MsvAvTargetName = "TERMSRV/<spn_host>" UTF16LE.
    """
    cbt = hashlib.sha256(b"tls-server-end-point:" + cert_der).digest()
    mode = os.environ.get("GATE_CB_MODE", "0")
    if mode == "0":      # all-zero CB: xfreerdp sends zeros and Windows accepts
        cb_value = b"\x00" * 16
        channel_bindings_av = struct.pack("<HH", 10, len(cb_value)) + cb_value
        spn = ("TERMSRV/" + spn_host).encode("utf-16le")
        return channel_bindings_av, struct.pack("<HH", 9, len(spn)) + spn
    if mode == "1":      # SEC_CHANNEL_BINDINGS (20B zero header + app data)
        cb_value = hashlib.md5(
            struct.pack("<5I", 0, 0, 0, 0, len(cbt)) + cbt).digest()
    elif mode == "2":    # GSS octet form: initiator len + acceptor len + cbt
        cb_value = hashlib.md5(
            struct.pack("<3I", 0, 0, len(cbt)) + cbt).digest()
    elif mode == "3":    # SecPkgContext_Bindings incl. BindingsLength field
        cb_value = hashlib.md5(
            struct.pack("<6I", 52, 0, 0, 0, 0, len(cbt)) + cbt).digest()
    else:                # raw CBT hash unhashed
        cb_value = cbt
    channel_bindings_av = struct.pack("<HH", 10, len(cb_value)) + cb_value
    spn = ("TERMSRV/" + spn_host).encode("utf-16le")
    target_name_av = struct.pack("<HH", 9, len(spn)) + spn
    return channel_bindings_av, target_name_av


async def upstream_start(cfg, src, username, domain, dbg=False,
                         client_type3=None):
    """Build the gate->PC CredSSP client flow (spec 搂2.2 step 5).

    Returns (reader2, writer2, pc_version, pc_pubkey_hash, pc_pubkey_bits).
    Raises BadProto / PcAuthError / EngineError on failure."""
    upstream = cfg.get("upstream", "127.0.0.1:13389")
    host, _, port = upstream.rpartition(":")
    if not host:
        host, port = "127.0.0.1", upstream
    ur, uw = await asyncio.open_connection(host, int(port))
    try:
        uw.write(X224_CR_HYBRID)
        await uw.drain()
        cc = await asyncio.wait_for(ur.readexactly(19), PHASE_TIMEOUT)
        if cc[0] != 3 or cc[4] != 0x0E:   # X.224 CC LI=14 (d0+dst+src+class+NEG_RSP)
            raise BadProto("bad_upstream_cc")
        if cc[11] == 0x03:
            raise BadProto("upstream_neg_failure_0x%02x" % cc[17])
        if cc[11] != 0x02 or int.from_bytes(cc[15:19], "little") & 2 == 0:
            raise BadProto("upstream_not_hybrid")
        ur, uw = await upstream_tls(ur, uw, host)
        ssl_obj = uw.get_extra_info("ssl_object")
        cert_der = ssl_obj.getpeercert(binary_form=True)
        if not cert_der:
            raise BadProto("no_pc_cert")
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import (
            Encoding, PublicFormat)
        pc_spki = x509.load_der_x509_certificate(cert_der).public_key().public_bytes(
            Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        mode = cfg.get("pubkey_hash_mode", "raw")
        pc_pubkey_bits = pubkey_bits_from_spki(pc_spki)
        pc_pubkey_hash = (pc_spki if mode == "spki" else pc_pubkey_bits)
        # CredSSP EPA: PC validates the blob's MsvAvChannelBindings against
        # its own TLS session (server cert = the PC cert from TLS#2).
        channel_bindings_av, target_name_av = compute_epa_avs(
        cert_der, cfg.get("spn_host", "rdp.example.com"))
        log("upstream_tls", src_ip=src, result="ok", tls2=True,
            pubkey_hash_mode=mode, pubkey_len=len(pc_pubkey_hash))

        # RDP CredSSP is client-first: the gate sends its T1 immediately
        # (a real PC sends no TSRequest before the client's TYPE1).
        # T1 = mstsc-identical 40B raw TYPE1 + [5] clientNonce (32B), TSRequest v6
        pc_client_nonce = secrets.token_bytes(32)
        nonce_octet = b"\x04" + der_len(len(pc_client_nonce)) + pc_client_nonce
        a5 = b"\xa5" + der_len(len(nonce_octet)) + nonce_octet
        t1_wrap = wrap_tsrequest(T1_MSTSC, False, version=6)
        body6 = t1_wrap[2:]
        if dbg:
            log("dbg_out", src_ip=src, stage="gate_t1", hex=T1_MSTSC.hex())
        uw.write(b"\x30" + der_len(len(body6) + len(a5)) + body6 + a5)
        await uw.drain()

        # PC -> gate: TSRequest { version, negoToken = TYPE2 }
        tsreq = await read_der_message(ur)
        pc_ver = parse_tsrequest_version(tsreq)
        t2, _idx = extract_ntlm_message(tsreq, 2)
        pc_challenge, pc_target_info, pc_flags = parse_type2(t2)
        log("pc_type2", src_ip=src, result="ok", pc_version=pc_ver,
            pc_challenge=pc_challenge.hex(), pc_flags=hex(pc_flags))

        # engine builds the gate's TYPE3 toward the PC (spec 搂1.2)
        # type1/type2/type2_flags let the engine compute the real MIC
        # (lead correction #4, recommended).
        # Identity form: Windows maps an empty-domain UPN to a local SAM
        # lookup that fails (PC LSA 0xC0000225 STATUS_NOT_FOUND, seen in the
        # PC Security log).  Real Windows clients use "MicrosoftAccount\<UPN>"
        # for MS accounts (cmdkey TYPE3 capture evidence) 鈥?pass that form.
        pc_domain = domain or ""
        if (os.environ.get("GATE_IDENTITY_FORM", "msa") == "msa"
                and not pc_domain and "@" in (username or "")):
            pc_domain = "MicrosoftAccount"
        if client_type3 is not None:
            # DEBUG discriminator: forward the client's own TYPE3 (self-
            # consistent proof/MIC/CB) instead of the engine-built one, to
            # isolate whether the PC's rejection is TYPE3-content or
            # session-context.  No pubKeyAuth verification possible here.
            log("upstream_debug_client_type3", src_ip=src, type3_len=len(client_type3))
            uw.write(wrap_tsrequest(client_type3, False, version=pc_ver))
            await uw.drain()
            try:
                tsreq = await read_der_message(ur)
                fields = der_parse_tsrequest(tsreq)
                if 4 in fields:
                    log("pc_debug_clienttype3", src_ip=src,
                        result="errorCode", code="0x%08x" % der_integer(fields[4]))
                elif 3 in fields:
                    log("pc_debug_clienttype3", src_ip=src,
                        result="PC_ACCEPTED_TYPE3 pubKeyAuth sent len=%d"
                        % len(der_octet_string(fields[3])))
                else:
                    log("pc_debug_clienttype3", src_ip=src,
                        result="unexpected", tags=sorted(fields.keys()))
            except asyncio.IncompleteReadError:
                log("pc_debug_clienttype3", src_ip=src, result="eof")
            raise BadProto("debug_client_type3_stop")
        resp_payload = {
            "username": username, "domain": pc_domain,
            "pc_challenge": pc_challenge.hex(),
            "pc_target_info": pc_target_info.hex(),
            "type1": T1_MSTSC.hex(),
            "type2": t2.hex(),
            "type2_flags": pc_flags,
            "channel_bindings_av": channel_bindings_av.hex(),
            "target_name_av": target_name_av.hex()}
        # temporary: exact /pc-type3 request dump for engine-dev reproduction
        # (GATE_DUMP_ENGINE_REQ=1; independent fields, pc_target_info is the
        # PC TYPE2's TI verbatim including its own EOL)
        if os.environ.get("GATE_DUMP_ENGINE_REQ") == "1":
            try:
                with open("/tmp/pc-type3-request.json", "w") as df:
                    json.dump(resp_payload, df, indent=2)
                log("engine_req_dump", src_ip=src, path="/tmp/pc-type3-request.json",
                    ti_len=len(pc_target_info), ti_tail=pc_target_info[-8:].hex())
            except Exception as e:
                log("engine_req_dump_fail", err=repr(e)[:120])
        resp = await engine_call(cfg, "/pc-type3", resp_payload)
        if not resp.get("type3_hex"):
            raise EngineError("pc_type3_missing_type3")
        type3 = bytes.fromhex(resp["type3_hex"])
        log("pc_type3", src_ip=src, result="ok", username=username,
            type3_len=len(type3), keys=len(pc_key_candidates(resp)))

        # TYPE3 TSRequest also carries [5] clientNonce (real clients put it
        # in every TSRequest; PC's schannel may validate wrapper structure)
        t3wrap = wrap_tsrequest(type3, False, version=pc_ver)
        t3body = t3wrap[2:]
        uw.write(b"\x30" + der_len(len(t3body) + len(a5)) + t3body + a5)
        await uw.drain()

        # PC answer: pubKeyAuth [3] (or errorCode [4] = PC rejected credentials)
        tsreq = await read_der_message(ur)
        fields = der_parse_tsrequest(tsreq)
        if 4 in fields:
            code = der_integer(fields[4])
            raise PcAuthError(code)
        if 3 not in fields:
            raise BadProto("pc_no_pubkeyauth")
        blob = der_octet_string(fields[3])
        res = verify_pc_pubkeyauth(blob, pc_pubkey_hash,
                                   pc_key_candidates(resp),
                                   client_nonce=pc_client_nonce,
                                   expected_pubkey_bits=pc_pubkey_bits)
        if not res:
            raise BadProto("pc_pubkeyauth_mismatch")
        variant, cand_idx, sig_ok = res
        log("pc_pubkeyauth", src_ip=src, result="ok", variant=variant,
            key_candidate=cand_idx, signature=sig_ok)

        # engine builds the sealed TSCredentials (spec 搂1.3, SeqNum=0);
        # stateless engine needs the session keys from /pc-type3
        # (lead correction #3).
        resp = await engine_call(cfg, "/pc-authinfo", {
            "username": username, "domain": pc_domain,
            "pc_challenge": pc_challenge.hex(),
            "client_sign_key": resp.get("client_sign_key", ""),
            "client_seal_key": resp.get("client_seal_key", "")})
        if not resp.get("authinfo_hex"):
            raise EngineError("pc_authinfo_missing_blob")
        authinfo = bytes.fromhex(resp["authinfo_hex"])
        uw.write(wrap_tsrequest_authinfo(authinfo, version=pc_ver))
        await uw.drain()
        log("pc_authinfo", src_ip=src, result="ok", authinfo_len=len(authinfo))
        return ur, uw, pc_ver, pc_pubkey_hash, pc_pubkey_bits
    except BaseException:
        try:
            uw.close()
        except Exception:
            pass
        raise


# ---------------------------------------------------------------------------
# v2 client drain (post-pubKeyAuth: drop authInfo TSRequests, buffer RDP)
# ---------------------------------------------------------------------------

async def drain_client(reader, st):
    """Background reader after the gate sent pubKeyAuth to the client.

    Strips complete leading TSRequest (0x30 ...) messages 鈥?the client's
    authInfo (CredSSP completion, per spec 搂2.2 step 4) 鈥?and buffers all
    remaining bytes (TPKT 03 00 = MCS Connect and beyond) for the splice
    flush (spec 搂2.2 step 6)."""
    try:
        while True:
            chunk = await reader.read(65536)
            if not chunk:
                st["eof"] = True
                return
            st["pending"] += chunk
            if len(st["pending"]) > RAW_BUF_MAX:
                st["oversize"] = True
                return
            drops = 0
            while st["pending"] and st["pending"][0] == 0x30 and drops < 8:
                parsed = der_parse_at(bytes(st["pending"]), 0)
                if not parsed:
                    break  # incomplete TSRequest, wait for more bytes
                st["authinfo"] = True
                del st["pending"][:parsed[2]]
                drops += 1
    except Exception:
        st["error"] = True


async def drain_finish(drain_task, st):
    """Wait until the client finished CredSSP (authInfo seen) and any
    partially received TSRequest at the buffer head is complete."""
    deadline = asyncio.get_event_loop().time() + PHASE_TIMEOUT
    while asyncio.get_event_loop().time() < deadline:
        if st.get("oversize"):
            raise BadProto("client_buffer_oversize")
        if st.get("error"):
            raise BadProto("client_drain_error")
        pending = st["pending"]
        head_open = bool(pending) and pending[0] == 0x30 and \
            der_parse_at(bytes(pending), 0) is None
        if st["authinfo"] and not head_open:
            break
        if st["eof"]:
            if st["authinfo"] and not head_open:
                break
            raise BadProto("client_closed_before_authinfo")
        await asyncio.sleep(0.05)
    else:
        raise BadProto("client_authinfo_timeout")
    drain_task.cancel()
    try:
        await drain_task
    except (asyncio.CancelledError, Exception):
        pass
    return bytes(st["pending"])


# ---------------------------------------------------------------------------
# v2 splice (spec 搂2.2 step 6)
# ---------------------------------------------------------------------------

async def splice(reader1, writer1, reader2, writer2, src):
    """Bidirectional pipe: TLS#1<->TLS#2.  Either side EOF/error closes both."""
    counters = {"c2p": 0, "p2c": 0}

    async def pump(reader, writer, key):
        try:
            while True:
                data = await reader.read(65536)
                if not data:
                    break
                counters[key] += len(data)
                writer.write(data)
                await writer.drain()
        except Exception:
            pass
        finally:
            try:
                writer.close()
            except Exception:
                pass

    t1 = asyncio.ensure_future(pump(reader1, writer2, "c2p"))
    t2 = asyncio.ensure_future(pump(reader2, writer1, "p2c"))
    try:
        await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in (t1, t2):
            if not t.done():
                t.cancel()
        for w in (writer1, writer2):
            try:
                w.close()
            except Exception:
                pass
    try:
        await asyncio.wait({t1, t2})
    except Exception:
        pass
    log("splice_closed", src_ip=src, client_to_pc=counters["c2p"],
        pc_to_client=counters["p2c"])


# ---------------------------------------------------------------------------
# v2 whitelist path (spec 搂2.2)
# ---------------------------------------------------------------------------

async def whitelist_flow(reader, writer, cfg, src, username, domain,
                         type3_msg, gate_challenge, client_ver,
                         client_nonce=b""):
    """Engine-assisted CredSSP toward the client, then toward the PC,
    then transparent splice.  Never degrades on engine failure."""
    dbg = os.environ.get("GATE_DEBUG") == "1"
    mode = cfg.get("pubkey_hash_mode", "raw")
    spki = gate_pubkey_spki()
    # The CredSSP hash input is the RAW key bytes (nla.c:1222/1459), so the
    # engine's server_pubkey_hash field carries the raw key (name per spec).
    server_pubkey = (spki if mode == "spki" else pubkey_bits_from_spki(spki))
    reader2 = writer2 = None
    try:
        # the learning loop may have broken out before the full TYPE3
        # arrived; complete it here (learning path itself stays untouched)
        try:
            need = ntlm_msg_length(type3_msg)
        except BadProto:
            need = len(type3_msg)
        while len(type3_msg) < need:
            more = await asyncio.wait_for(reader.read(4096), PHASE_TIMEOUT)
            if not more:
                raise BadProto("type3_truncated")
            type3_msg += more
        if len(type3_msg) > need:
            type3_msg = type3_msg[:need]

        # step 2: engine verifies the client's NTLMv2 (spec 搂1.1)
        resp = await engine_call(cfg, "/client-verify", {
            "username": username, "domain": domain or "",
            "challenge": gate_challenge.hex(),
            "type3": type3_msg.hex(),
            "server_pubkey_hash": server_pubkey.hex(),
            "server_pubkey": server_pubkey.hex(),
            "client_nonce": client_nonce.hex()})
        if not resp.get("verified"):
            reason = resp.get("reason") or "password_fail"
            log("client_verify", src_ip=src, username=username,
                verdict=reason if reason in ("password_fail", "unknown_user")
                else "password_fail", reason=reason, verified=False)
            return
        blob = bytes.fromhex(resp["pubkeyauth_hex"])

        # step 3: send pubKeyAuth to the client (TSRequest version echoed)
        writer.write(wrap_tsrequest_pubkeyauth(blob, version=client_ver))
        await writer.drain()
        log("client_pubkeyauth", src_ip=src, username=username, result="ok",
            blob_len=len(blob), version=client_ver)

        # steps 4-6: drain client (drop authInfo, buffer RDP) while the
        # upstream leg runs; client bytes are never lost.
        st = {"pending": bytearray(), "authinfo": False, "eof": False}
        drain_task = asyncio.ensure_future(drain_client(reader, st))
        try:
            reader2, writer2, pc_ver, pc_hash, _bits = await upstream_start(
                cfg, src, username, domain, dbg=dbg,
                client_type3=(type3_msg if os.environ.get(
                    "GATE_UPSTREAM_TYPE3") == "client" else None))
        finally:
            leftover = await drain_finish(drain_task, st)
        log("client_authinfo", src_ip=src, result="ok",
            buffered=len(leftover), tail=leftover[:16].hex())

        # step 6: flush buffered client bytes, then splice
        if leftover:
            writer2.write(leftover)
            await writer2.drain()
        log("splice", src_ip=src, result="ok", username=username,
            pc_version=pc_ver)
        await splice(reader, writer, reader2, writer2, src)
    except PcAuthError as e:
        # PC rejected the engine's credentials at NTLM level.  Expected when
        # the stored password does not match the PC account (spec 搂4 test 2).
        log("pc_error", src_ip=src, username=username,
            verdict="pc_auth_fail", error_code="0x%08x" % e.code)
    except EngineError as e:
        log("engine_fail", src_ip=src, username=username,
            verdict="fail_engine", detail=repr(e)[:200])
    except BadProto as e:
        log("whitelist_proto_fail", src_ip=src, username=username,
            verdict=str(e), detail=str(e))
    except asyncio.TimeoutError:
        log("whitelist_timeout", src_ip=src, username=username,
            verdict="fail_timeout")
    except (ConnectionResetError, BrokenPipeError, ssl.SSLError,
            asyncio.IncompleteReadError, OSError) as e:
        log("whitelist_io_fail", src_ip=src, username=username,
            verdict="fail_io", detail=repr(e)[:200])
    except Exception as e:
        log("whitelist_crash", src_ip=src, username=username,
            verdict="fail_error", err=repr(e)[:300])
    finally:
        if writer2 is not None:
            try:
                writer2.close()
            except Exception:
                pass


async def relay_upstream(cfg, src):
    """Open the relay upstream leg: X.224 CR (HYBRID) -> CC -> TLS client."""
    upstream = upstream_for_route(cfg)
    host, _, port = upstream.rpartition(":")
    if not host:
        host, port = "127.0.0.1", upstream
    ur, uw = await asyncio.open_connection(host, int(port))
    try:
        uw.write(X224_CR_HYBRID)
        await uw.drain()
        cc = await asyncio.wait_for(ur.readexactly(19), PHASE_TIMEOUT)
        if cc[0] != 3 or cc[4] != 0x0E:
            raise BadProto("bad_upstream_cc")
        if cc[11] != 0x02 or int.from_bytes(cc[15:19], "little") & 2 == 0:
            raise BadProto("upstream_not_hybrid")
        ur, uw = await upstream_tls(ur, uw, host)
        return ur, uw
    except BaseException:
        try:
            uw.close()
        except Exception:
            pass
        raise


async def handle_relay(reader, writer, cfg, src, t1_bytes):
    """Pure TCP byte passthrough for real clients (40B T1 with version field).

    After T1 fingerprinting, the gate opens a TLS client connection to the
    freerdp-proxy (hinas:3390 via frp tunnel) and pipes everything raw:
    the proxy's server leg does CredSSP/NLA (SAM validation) with the
    client's Windows-native messages, then the proxy's client leg dials
    the PC with libfreerdp (EPA-compatible).  The gate holds no passwords
    and no session keys 鈥?it's a transparent pipe after the fingerprint."""
    ur = uw = None
    try:
        ur, uw = await relay_upstream(cfg, src)
        log("relay_upstream", src_ip=src, result="ok")
        uw.write(t1_bytes)
        await uw.drain()
        log("relay_t1", src_ip=src, result="forwarded", t1_len=len(t1_bytes))
        route = "reencode" if cfg.get("route", "direct") == "reencode" else "passthrough"
        log("splice", src_ip=src, result="ok", mode=route, route=route,
            upstream=upstream_for_route(cfg))
        if route == "reencode":
            # The gate transport stays byte-transparent; the requested graphics
            # route is selected on the backend FreeRDP proxy (GFX/channel
            # passthrough disabled -> proxy decodes and re-encodes RDPGFX).
            log("route_requested", src_ip=src, route="reencode",
                proxy_hint="disable GFX/channel passthrough on the FreeRDP proxy")
        await splice(reader, writer, ur, uw, src)
    except EngineError as e:
        log("engine_fail", src_ip=src, verdict="fail_engine",
            detail=repr(e)[:200])
    except BadProto as e:
        log("relay_proto_fail", src_ip=src, verdict=str(e))
    except asyncio.TimeoutError:
        log("relay_timeout", src_ip=src, verdict="fail_timeout")
    except (ConnectionResetError, BrokenPipeError, ssl.SSLError,
            asyncio.IncompleteReadError, OSError) as e:
        log("relay_io_fail", src_ip=src, verdict="fail_io",
            detail=repr(e)[:200])
    except Exception as e:
        log("relay_crash", src_ip=src, verdict="fail_error",
            err=repr(e)[:300])
    finally:
        for w in (ur, uw):
            if w is not None:
                try:
                    w.close()
                except Exception:
                    pass


# ---------------------------------------------------------------------------
# connection handler (learning path unchanged + relay branch)
# ---------------------------------------------------------------------------

async def handle(reader, writer):
    cfg = load_config()
    peer = writer.get_extra_info("peername")
    src = peer[0] if isinstance(peer, tuple) else (str(peer) if peer else "unknown")
    spnego = os.environ.get("GATE_NTLM_WRAP", "raw") == "spnego"
    username = domain = None
    ntlm_flags = 0
    event = "unknown"
    client_ver = 5
    gate_challenge = b""
    client_nonce = b""
    raw_all = bytearray()      # full post-TLS client stream (for clientNonce)
    type3_msg = None
    try:
        body = await read_x224_cr(reader)
        writer.write(X224_CC)
        await writer.drain()
        reader, writer = await upgrade_tls(reader, writer)
        dbg = os.environ.get("GATE_DEBUG") == "1"
        buf = b""
        sent_type2 = False
        while True:
            try:
                chunk = await asyncio.wait_for(reader.read(4096), PHASE_TIMEOUT)
            except asyncio.TimeoutError:
                event = "no_ntlm" if not sent_type2 else "no_type3"
                break
            if not chunk:
                event = "client_closed"
                break
            if dbg:
                log("dbg_in", src_ip=src, hex=chunk[:128].hex())
            buf += chunk
            if len(raw_all) < RAW_BUF_MAX:
                raw_all += chunk
            if len(buf) > MAX_BUF:
                event = "oversize"
                break
            idx = buf.find(NTLM_SIG)
            if idx < 0:
                if len(buf) > 8:  # keep tail: signature may straddle records
                    buf = buf[-7:]
                continue
            if len(buf) < idx + 12:
                continue
            mtype = int.from_bytes(buf[idx + 8:idx + 12], "little")
            if mtype == 1 and not sent_type2:
                # T1 fingerprint: real clients send 40B TYPE1 with the
                # NEGOTIATE_VERSION flag; scanners send 32B without it.
                # Real clients -> transparent relay; scanners -> learning
                # mode (zero forwarding, unchanged).
                if len(buf) < idx + 16:
                    continue  # flags field not yet buffered
                t1_flags = int.from_bytes(buf[idx + 12:idx + 16], "little")
                if t1_flags & NTLM_VERSION_FLAG:
                    t1_bytes = None
                    for _ in range(64):
                        parsed = der_parse_at(buf, 0)
                        if parsed and parsed[0] == 0x30:
                            t1_bytes = buf[:parsed[2]]
                            break
                        more = await asyncio.wait_for(
                            reader.read(4096), PHASE_TIMEOUT)
                        if not more:
                            break
                        buf += more
                    if t1_bytes:
                        await handle_relay(reader, writer, cfg, src, t1_bytes)
                        return
                ver = parse_tsrequest_version(buf)
                out, gate_challenge = build_type2()
                out = wrap_tsrequest(out, spnego, version=ver)
                client_ver = ver
                if dbg:
                    log("dbg_out", src_ip=src, ver=ver, hex=out.hex())
                writer.write(out)
                await writer.drain()
                sent_type2 = True
                buf = b""
            elif mtype == 3 and sent_type2:
                username, domain, ntlm_flags = parse_type3(buf[idx:])
                event = "ntlm_type3"
                type3_msg = buf[idx:]
                break
            else:
                event = "unexpected_ntlm_type"
                buf = b""
        if event == "ntlm_type3":
            wl = {w.lower() for w in cfg.get("whitelist", []) if isinstance(w, str)}
            hit = bool(username) and username.lower() in wl
            if hit:
                # clientNonce [5] of the client's T1 TSRequest (lead
                # correction #2): the T1 is fully received by now, so parse
                # from the accumulated raw stream (empty if absent).
                client_nonce = extract_client_nonce(raw_all)
            log(event, src_ip=src, username=username, domain=domain,
                verdict="whitelist_hit" if hit else "reject",
                whitelist_hit=hit, mode=cfg.get("mode"), ntlm_flags=ntlm_flags,
                cap_type3=type3_msg.hex() if (dbg and hit) else "",
                cap_challenge=gate_challenge.hex() if (dbg and hit) else "")
            if hit and type3_msg:
                await whitelist_flow(reader, writer, cfg, src, username,
                                     domain, type3_msg, gate_challenge,
                                     client_ver, client_nonce)
        else:
            log(event, src_ip=src, verdict="reject", mode=cfg.get("mode"))
    except BadProto as e:
        log(str(e), src_ip=src, verdict="reject", mode=cfg.get("mode"))
    except asyncio.TimeoutError:
        log("timeout_x224", src_ip=src, verdict="reject", mode=cfg.get("mode"))
    except (asyncio.IncompleteReadError, ConnectionResetError, BrokenPipeError,
            ssl.SSLError, OSError) as e:
        log("io_" + type(e).__name__, src_ip=src, verdict="reject",
            detail=repr(e)[:200], mode=cfg.get("mode"))
    except Exception as e:
        log("handler_crash", src_ip=src, verdict="error", err=repr(e)[:300],
            mode=cfg.get("mode"))
    finally:
        try:
            writer.close()
        except Exception:
            pass
        try:
            await writer.wait_closed()
        except Exception:
            pass


def extract_client_nonce(raw):
    """clientNonce [5] from the client's first TSRequest (T1), if any.
    FreeRDP clients send 32 bytes; mstsc sends none (hash nonce is empty)."""
    try:
        parsed = der_parse_at(bytes(raw), 0)
        if not parsed or parsed[0] != 0x30:
            return b""
        fields = der_parse_tsrequest(bytes(raw)[:parsed[2]])
    except Exception:
        return b""
    if 5 not in fields:
        return b""
    try:
        return der_octet_string(fields[5])
    except Exception:
        return b""


async def main(config_path=None, listen_port=None):
    global CONFIG_PATH, CERT, KEY, LOG_PATH
    if config_path:
        CONFIG_PATH = os.path.abspath(config_path)
        base = os.path.dirname(CONFIG_PATH)
        CERT = os.path.join(base, "gate-cert.pem")
        KEY = os.path.join(base, "gate-key.pem")
    cfg = load_config(CONFIG_PATH)
    port = int(listen_port or cfg.get("listen_port", 3389))
    if not 1 <= port <= 65535:
        raise ValueError("listen_port must be between 1 and 65535")
    if cfg.get("log_path"):
        LOG_PATH = cfg["log_path"]
    server = await asyncio.start_server(handle, "0.0.0.0", port)
    log("listening", listen_port=port, mode=cfg.get("mode"),
        route=cfg.get("route", "direct"),
        whitelist=len(cfg.get("whitelist", [])),
        engine_url=cfg.get("engine_url", ""),
        pubkey_hash_mode=cfg.get("pubkey_hash_mode", "spki"))
    async with server:
        await server.serve_forever()


def parse_args(argv=None):
    p = argparse.ArgumentParser(description="RDP account gate (RDP edge guard)")
    p.add_argument("--config", help="path to config.json (default: next to gate.py)")
    p.add_argument("--listen-port", type=int, help="override listen_port from config")
    return p.parse_args(argv)


if __name__ == "__main__":
    args = parse_args()
    try:
        asyncio.run(main(config_path=args.config, listen_port=args.listen_port))
    except KeyboardInterrupt:
        pass
    except Exception as e:
        log("fatal", err=repr(e))
        sys.exit(1)
