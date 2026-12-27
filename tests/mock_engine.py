#!/usr/bin/env python3
"""Mock CredSSP password engine (self-test only, gate-v2-dev).

Implements the engine API of PHASE2-SPEC.md §1 with real NTLMv2 math so the
gate<->PC protocol can be exercised end-to-end before the real hinas engine
is online.  Passwords come from the JSON file given as argv[1]
({"<username>": "<password>"}).  Never used in production.

Endpoints (POST JSON, hex-encoded fields):
  /client-verify {username,domain,challenge,type3,server_pubkey_hash,client_nonce}
                 -> {verified, pubkeyauth_hex}
  /pc-type3      {username,domain,pc_challenge,pc_target_info}
                 -> {type3_hex, client_sign_key, client_seal_key,
                     server_sign_key, server_seal_key, exported_session_key}
  /pc-authinfo   {username,domain,pc_challenge} -> {authinfo_hex}

Note on key naming (per engine contract, lead corrections #3/#4):
  - /pc-type3 client_sign_key/client_seal_key = the GATE's outbound keys
    (client-to-server magic) used to seal authInfo; the gate relays them
    into /pc-authinfo because the stateless engine cannot recompute the
    random-session-dependent keys.
  - server_sign_key/server_seal_key = the PC's outbound keys
    (server-to-client magic) used by the gate to locally verify the PC's
    pubKeyAuth.
"""
import hashlib
import hmac
import http.server
import json
import os
import ssl
import struct
import sys
import time

NTLM_SIG = b"NTLMSSP\x00"
SERVER_CLIENT_HASH_MAGIC = b"CredSSP Server-To-Client Binding Hash\x00"
CLIENT_SIGN_MAGIC = b"session key to client-to-server signing key magic constant\x00"
SERVER_SIGN_MAGIC = b"session key to server-to-client signing key magic constant\x00"
CLIENT_SEAL_MAGIC = b"session key to client-to-server sealing key magic constant\x00"
SERVER_SEAL_MAGIC = b"session key to server-to-client sealing key magic constant\x00"
# NTLM VERSION blob (10.0.26100 rev 15); MOCK_VERSION_BYTES overrides (hex)
VERSION_BYTES = bytes.fromhex(
    os.environ.get("MOCK_VERSION_BYTES", "0a00f4650000000f"))

USERS = {}


# ---------------------------------------------------------------- MD4 / RC4

def _lrot(x, n):
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def md4(msg):
    a0, b0, c0, d0 = 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476
    ml = len(msg)
    msg = msg + b"\x80" + b"\x00" * ((55 - ml) % 64) + struct.pack("<Q", ml * 8)
    for off in range(0, len(msg), 64):
        m = struct.unpack("<16I", msg[off:off + 64])
        a, b, c, d = a0, b0, c0, d0
        for i, s in [(0, 3), (1, 7), (2, 11), (3, 19), (4, 3), (5, 7),
                     (6, 11), (7, 19), (8, 3), (9, 7), (10, 11), (11, 19),
                     (12, 3), (13, 7), (14, 11), (15, 19)]:
            a = _lrot((a + ((b & c) | (~b & d)) + m[i]) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        order = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15]
        shifts = [3, 5, 9, 13] * 4
        for k in range(16):
            i, s = order[k], shifts[k]
            a = _lrot((a + ((b & c) | (b & d) | (c & d)) + m[i]
                       + 0x5A827999) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        order3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15]
        shifts3 = [3, 9, 11, 15] * 4
        for k in range(16):
            i, s = order3[k], shifts3[k]
            a = _lrot((a + (b ^ c ^ d) + m[i] + 0x6ED9EBA1) & 0xFFFFFFFF, s)
            a, b, c, d = d, a, b, c
        a0 = (a0 + a) & 0xFFFFFFFF
        b0 = (b0 + b) & 0xFFFFFFFF
        c0 = (c0 + c) & 0xFFFFFFFF
        d0 = (d0 + d) & 0xFFFFFFFF
    return struct.pack("<4I", a0, b0, c0, d0)


def rc4_keystream(key, n):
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


def rc4(key, data):
    return bytes(a ^ b for a, b in zip(data, rc4_keystream(key, len(data))))


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


# ------------------------------------------------------------ NTLM helpers

def ntlm_hash(pw):
    return md4(pw.encode("utf-16le"))


def ntlmv2_hash(user, pw, domain):
    return hmac.new(ntlm_hash(pw),
                    (user.upper() + domain).encode("utf-16le"),
                    hashlib.md5).digest()


def nt_fields(msg, off):
    return struct.unpack_from("<HHI", msg, off)


def user_password(user):
    pw = USERS.get(user)
    if pw is None:
        pw = USERS.get(user.lower())
    return pw


# ------------------------------------------------------------- /client-verify

def parse_type3_meta(type3):
    flags = struct.unpack_from("<I", type3, 60)[0]
    lm_len, _m, lm_off = nt_fields(type3, 12)
    nt_len, _m, nt_off = nt_fields(type3, 20)
    sk_len, _m, sk_off = nt_fields(type3, 52)
    return (flags, type3[nt_off:nt_off + nt_len], type3[sk_off:sk_off + sk_len],
            type3[lm_off:lm_off + lm_len], lm_off, lm_len, nt_off, nt_len)


def keys_from_esk(esk):
    return {
        "server_sign_key": hashlib.md5(esk + SERVER_SIGN_MAGIC).digest(),
        "server_seal_key": hashlib.md5(esk + SERVER_SEAL_MAGIC).digest()[:16],
        "client_sign_key": hashlib.md5(esk + CLIENT_SIGN_MAGIC).digest(),
        "client_seal_key": hashlib.md5(esk + CLIENT_SEAL_MAGIC).digest()[:16],
    }


def handle_client_verify(p):
    user, domain = p["username"], p.get("domain", "")
    pw = user_password(user)
    if pw is None:
        return {"verified": False, "reason": "unknown_user"}
    type3 = bytes.fromhex(p["type3"])
    challenge = bytes.fromhex(p["challenge"])
    spk_hash = bytes.fromhex(p["server_pubkey_hash"])
    nonce = bytes.fromhex(p.get("client_nonce") or "")
    flags, nt, ersk, lm, lm_off, lm_len, nt_off, nt_len = parse_type3_meta(type3)
    proof, blob = nt[:16], nt[16:]
    v2h = ntlmv2_hash(user, pw, domain)
    calc = hmac.new(v2h, challenge + blob, hashlib.md5).digest()
    dbg = {"user": user, "challenge": challenge.hex(), "nt_len": len(nt),
           "proof": proof.hex(), "calc": calc.hex(),
           "blob": blob.hex(),
           "lm": lm.hex(), "lm_off": lm_off, "lm_len": lm_len,
           "nt_off": nt_off, "nt_len": nt_len, "t3_len": len(type3),
           "t3": type3.hex(),
           "identity": (user.upper() + domain).encode("utf-16le").hex(),
           "nonce_len": len(nonce), "flags": hex(flags)}
    sys.stderr.write("[mock-engine] client-verify %s\n" % json.dumps(dbg))
    sys.stderr.flush()
    if not hmac.compare_digest(calc, proof):
        return {"verified": False, "reason": "password_fail"}
    sbk = hmac.new(v2h, proof, hashlib.md5).digest()
    if flags & 0x40000000:
        esk = rc4(sbk, ersk)     # KeyExchangeKey = SessionBaseKey (NTLMv2)
    else:
        esk = sbk
    keys = keys_from_esk(esk)
    h = hashlib.sha256(SERVER_CLIENT_HASH_MAGIC + nonce + spk_hash).digest()
    ks = rc4_keystream(keys["server_seal_key"], 40)
    enc_hash = _xor(h, ks[:32])
    digest = hmac.new(keys["server_sign_key"], struct.pack("<I", 0) + h,
                      hashlib.md5).digest()
    checksum = _xor(digest[:8], ks[32:40])
    sig = struct.pack("<I", 1) + checksum + struct.pack("<I", 0)
    dbg2 = {"esk": esk.hex(), "server_sign": keys["server_sign_key"].hex(),
            "server_seal": keys["server_seal_key"].hex(),
            "spk_hash": spk_hash.hex(), "nonce": nonce.hex(),
            "hash32": h.hex(), "blob": (sig + enc_hash).hex()}
    sys.stderr.write("[mock-engine] pubkeyauth %s\n" % json.dumps(dbg2))
    sys.stderr.flush()
    return {"verified": True, "pubkeyauth_hex": (sig + enc_hash).hex()}


# ----------------------------------------------------------------- /pc-type3

def derive_session(user, pw, domain, pc_challenge, pc_target_info):
    """NTLMv2 pieces for one PC challenge (stateless engine)."""
    v2h = ntlmv2_hash(user, pw, domain)
    timestamp = int((time.time() + 11644473600) * 10_000_000).to_bytes(8, "little")
    # pc_target_info already ends with its own MsvAvEOL — do NOT append another
    # one (Windows rejects any bytes after EOL: SEC_E_INVALID_TOKEN)
    cc = (struct.pack("<BB", 1, 1) + b"\x00" * 6 + b"\x00" * 4
          + timestamp + os.urandom(8) + b"\x00" * 4
          + pc_target_info)
    nt_resp = hmac.new(v2h, pc_challenge + cc, hashlib.md5).digest() + cc
    proof = nt_resp[:16]
    sbk = hmac.new(v2h, proof, hashlib.md5).digest()
    # ESK is random per session; the gate relays client_sign_key/client_seal_key
    # into /pc-authinfo (lead correction #3), so no cross-call state is needed.
    esk = os.urandom(16)
    return v2h, nt_resp, proof, sbk, esk


def add_msv_av_flags(target_info):
    """Replicate xfreerdp's client blob AV list (PC-accepted shape):
    insert MsvAvFlags(0x2 = MIC present) + MsvAvSingleHost + MsvAvTargetName
    ("TERMSRV/<gate upstream host>") before the EOL pair."""
    if b"\x06\x00\x04\x00" in target_info:
        return target_info
    body = target_info[:-4]        # strip MsvAvEOL
    host = "127.0.0.1"
    spn = ("TERMSRV/" + host).encode("utf-16le")
    cb = b"\x00" * 16      # MsvAvChannelBindings: FreeRDP sends zero hash when
    av = (                 # the challenge offered no channel bindings
          struct.pack("<HH", 6, 4) + struct.pack("<I", 0x00000002)
          + struct.pack("<HH", 10, len(cb)) + cb
          + struct.pack("<HH", 9, len(spn)) + spn)
    return body + av + b"\x00\x00\x00\x00"


def build_type3(user, domain, pc_challenge, pc_target_info,
                type1=b"", type2=b"", type2_flags=None):
    pw = user_password(user)
    ti_for_blob = add_msv_av_flags(pc_target_info)
    v2h, nt_resp, proof, sbk, esk = derive_session(
        user, pw, domain, pc_challenge, ti_for_blob)
    client_challenge = nt_resp[16 + 24:16 + 32]   # cc.ClientChallenge
    lmv2 = (hmac.new(v2h, pc_challenge + client_challenge,
                     hashlib.md5).digest() + client_challenge)
    # xfreerdp sends 24B ZERO LM response (LM Compatibility < 2); real PC
    # rejects LMv2-shaped LM with SEC_E_INVALID_TOKEN — replicate zeros.
    lmv2 = b"\x00" * 24
    ersk = rc4(sbk, esk)
    dom_b = domain.encode("utf-16le")
    user_b = user.encode("utf-16le")
    ws_b = "FANSH-GATE".encode("utf-16le")
    # LM/WS empty-shape experiment: set MOCK_EMPTY_LMW=1 to replicate the
    # real engine's shape (LM len 0, workstation len 0)
    if os.environ.get("MOCK_EMPTY_LMW") == "1":
        lmv2 = b""
        ws_b = b""
    # echo the PC TYPE2 flags exactly (subset rule: client flags must not
    # contain bits the challenge didn't offer; Windows returns
    # SEC_E_INVALID_TOKEN otherwise)
    flags = 0xE2090231
    if type2_flags is not None:
        flags = type2_flags & 0xFFFFFFFF
    mic = b"\x00" * 16   # real MIC computed below when type1+type2 provided
    base = 88  # 64-byte header + MIC(16, KEY_EXCH) + VERSION(8)
    off = base
    o_dom, off = off, off + len(dom_b)
    o_user, off = off, off + len(user_b)
    o_ws, off = off, off + len(ws_b)
    o_lm, off = off, off + len(lmv2)
    o_nt, off = off, off + len(nt_resp)
    o_sk, off = off, off + len(ersk)
    msg = NTLM_SIG + struct.pack("<I", 3)
    msg += struct.pack("<HHI", 24, 24, o_lm)
    msg += struct.pack("<HHI", len(nt_resp), len(nt_resp), o_nt)
    msg += struct.pack("<HHI", len(dom_b), len(dom_b), o_dom)
    msg += struct.pack("<HHI", len(user_b), len(user_b), o_user)
    msg += struct.pack("<HHI", len(ws_b), len(ws_b), o_ws)
    msg += struct.pack("<HHI", len(ersk), len(ersk), o_sk)
    msg += struct.pack("<I", flags)
    msg += VERSION_BYTES + mic   # MS-NLMP order: Version@64, MIC@72
    msg += dom_b + user_b + ws_b + lmv2 + nt_resp + ersk
    if type1 and type2:
        mic = hmac.new(esk, type1 + type2 + msg, hashlib.md5).digest()
        msg = msg[:72] + mic + msg[88:]
    return msg, sbk, esk


def handle_pc_type3(p):
    user, domain = p["username"], p.get("domain", "")
    pw = user_password(user)
    if pw is None:
        return {"error": "unknown_user"}
    pc_challenge = bytes.fromhex(p["pc_challenge"])
    pc_target_info = bytes.fromhex(p["pc_target_info"])
    t1 = bytes.fromhex(p["type1"]) if p.get("type1") else b""
    t2 = bytes.fromhex(p["type2"]) if p.get("type2") else b""
    t2_flags = p.get("type2_flags")
    if isinstance(t2_flags, str):
        t2_flags = int(t2_flags, 16) if t2_flags.lower().startswith("0x") else int(t2_flags)
    msg, sbk, esk = build_type3(user, domain, pc_challenge, pc_target_info,
                                type1=t1, type2=t2, type2_flags=t2_flags)
    keys = keys_from_esk(esk)
    return {
        "type3_hex": msg.hex(),
        "client_sign_key": keys["client_sign_key"].hex(),
        "client_seal_key": keys["client_seal_key"].hex(),
        "server_sign_key": keys["server_sign_key"].hex(),
        "server_seal_key": keys["server_seal_key"].hex(),
        "exported_session_key": esk.hex(),
    }


# --------------------------------------------------------------- /pc-authinfo

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def der_ctx_octet(tag, data):
    octet = b"\x04" + der_len(len(data)) + data
    return bytes([tag]) + der_len(len(octet)) + octet


def build_ts_credentials(user, pw, domain):
    domain_b = (domain or "").encode("utf-16le")
    user_b = user.encode("utf-16le")
    pw_b = pw.encode("utf-16le")
    tsp = (b"\x30" + der_len(
        len(der_ctx_octet(0xA0, domain_b))
        + len(der_ctx_octet(0xA1, user_b))
        + len(der_ctx_octet(0xA2, pw_b)))
        + der_ctx_octet(0xA0, domain_b)
        + der_ctx_octet(0xA1, user_b)
        + der_ctx_octet(0xA2, pw_b))
    creds_octet = b"\x04" + der_len(len(tsp)) + tsp
    a1 = b"\xa1" + der_len(len(creds_octet)) + creds_octet
    body = b"\xa0\x03\x02\x01\x01" + a1
    return b"\x30" + der_len(len(body)) + body


def handle_pc_authinfo(p):
    user, domain = p["username"], p.get("domain", "")
    pw = user_password(user)
    if pw is None:
        return {"error": "unknown_user"}
    sign_hex = p.get("client_sign_key")
    seal_hex = p.get("client_seal_key")
    if not sign_hex or not seal_hex:
        return {"error": "missing_session_keys"}
    keys = {"client_sign_key": bytes.fromhex(sign_hex),
            "client_seal_key": bytes.fromhex(seal_hex)}
    creds = build_ts_credentials(user, pw, domain)
    ks = rc4_keystream(keys["client_seal_key"], len(creds) + 8)
    enc = _xor(creds, ks[:len(creds)])
    digest = hmac.new(keys["client_sign_key"], struct.pack("<I", 0) + creds,
                      hashlib.md5).digest()
    checksum = _xor(digest[:8], ks[len(creds):len(creds) + 8])
    sig = struct.pack("<I", 1) + checksum + struct.pack("<I", 0)
    return {"authinfo_hex": (sig + enc).hex()}


# ------------------------------------------------------------------ server

class Handler(http.server.BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("[mock-engine] %s\n" % (fmt % args))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        token = self.headers.get("X-Token", "")
        if token != TOKEN:
            self.send_response(401)
            self.end_headers()
            return
        body = self.rfile.read(length)
        try:
            p = json.loads(body.decode("utf-8"))
            if self.path == "/client-verify":
                out = handle_client_verify(p)
            elif self.path == "/pc-type3":
                out = handle_pc_type3(p)
            elif self.path == "/pc-authinfo":
                out = handle_pc_authinfo(p)
            else:
                out = {"error": "not_found"}
        except Exception as e:
            out = {"error": repr(e)}
        data = json.dumps(out).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


TOKEN = ""

if __name__ == "__main__":
    users_file, port, cert, key, tok = (
        sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5])
    TOKEN = tok
    with open(users_file, "r", encoding="utf-8") as f:
        USERS = json.load(f)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    sys.stderr.write("[mock-engine] listening on %d, users=%d\n"
                     % (port, len(USERS)))
    sys.stderr.flush()
    httpd.serve_forever()
