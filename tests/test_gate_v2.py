#!/usr/bin/env python3
"""Unit self-tests for gate v2 + mock engine (run on VPS, test dir).

Covers (task 3a/d, spec §4.1):
  - MD4 known vectors
  - DER TSRequest parsing on real captures (mstsc v6 / scanner v2 T1, TYPE3)
  - TYPE2 build/parse round-trip, ntlm_msg_length
  - pubkey hash modes (spki/raw), SPKI bit-string extraction
  - client-verify round-trip (right/wrong password) with a synthetic TYPE3
  - PC pubKeyAuth local verification round-trip (hash + echo variant, sig)
  - authInfo (TSCredentials) build + seal format sanity
"""
import hashlib
import hmac
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
import gate  # noqa: E402
import mock_engine as me  # noqa: E402

# Test-only self-signed cert: never commit a real private key. Generate once per run.
_td = tempfile.TemporaryDirectory(prefix="gate-test-")
_cert = os.path.join(_td.name, "gate-cert.pem")
_key = os.path.join(_td.name, "gate-key.pem")
try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    import datetime
    _k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    _name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "rdp-gate-test")])
    _c = (x509.CertificateBuilder().subject_name(_name).issuer_name(_name)
          .public_key(_k.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(datetime.datetime.now(datetime.timezone.utc))
          .not_valid_after(datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1))
          .sign(_k, hashes.SHA256()))
    with open(_key, "wb") as _f:
        _f.write(_k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))
    with open(_cert, "wb") as _f:
        _f.write(_c.public_bytes(serialization.Encoding.PEM))
except Exception as _e:  # pragma: no cover
    raise SystemExit("cryptography is required for the certificate tests: %s" % _e)
gate.CERT, gate.KEY = _cert, _key
os.environ.setdefault("GATE_CB_MODE", "1")  # exercise the RFC 5929 binding mode asserted below

PASS = []
FAIL = []


def check(name, ok, detail=""):
    (PASS if ok else FAIL).append(name)
    print(("PASS " if ok else "FAIL ") + name + ("  " + str(detail) if detail and not ok else ""))


def main():
    # --- MD4 vectors (verified against openssl dgst -md4 -provider legacy) ---
    check("md4_empty", me.md4(b"").hex() == "31d6cfe0d16ae931b73c59d7e0c089c0")
    check("md4_abc", me.md4(b"abc").hex() == "a448017aaf21d8525fc10ae87aa6729d")
    check("md4_a", me.md4(b"a").hex() == "bde52cb31de33e46245e05fbdbd6fb24")

    # --- real-capture TSRequest parsing ----------------------------------
    mstsc_t1 = bytes.fromhex(
        "3037a003020106a130302e302ca02a04284e544c4d5353500001000000"
        "b78208e2000000000000000000000000000000000a00f4650000000f")
    f = gate.der_parse_tsrequest(mstsc_t1)
    check("tsrequest_mstsc_version", gate.der_integer(f[0]) == 6)
    t1_in = gate.extract_ntlm_message(f[1], 1)[0]
    check("tsrequest_mstsc_t1_len", len(t1_in) == 40)
    check("tsrequest_mstsc_no_nonce", 5 not in f)
    scanner_t1 = bytes.fromhex(
        "302fa003020102a12830263024a02204204e544c4d5353500001000000"
        "3582086000000000000000000000000000000000")
    f2 = gate.der_parse_tsrequest(scanner_t1)
    check("tsrequest_scanner_version", gate.der_integer(f2[0]) == 2)
    check("parse_tsrequest_version_compat",
          gate.parse_tsrequest_version(mstsc_t1) == 6
          and gate.parse_tsrequest_version(scanner_t1) == 2)

    # --- TYPE2 build/parse ------------------------------------------------
    t2msg, chal = gate.build_type2()
    c2, ti, fl = gate.parse_type2(t2msg)
    check("type2_roundtrip", c2 == chal and len(ti) > 0 and fl == 0xe28a8235)

    # --- ntlm_msg_length on a real scanner TYPE3 (DER-wrapped in log) ------
    scanner_type3_wrap = bytes.fromhex(
        "30820205a003020102a18200d6308200d2308200cea08200ca048200c6"
        "4e544c4d5353500003000000180018005a00000044004400720000000000000040"
        "0000001a001a0040000000000000005a00000010001000b6000000358208604100"
        "444d4d494e495354520000")  # truncated on purpose
    idx = scanner_type3_wrap.find(gate.NTLM_SIG)
    try:
        ln = gate.ntlm_msg_length(scanner_type3_wrap[idx:])
        check("ntlm_msg_length_header", ln >= 64)
    except gate.BadProto:
        check("ntlm_msg_length_header", False, "raised on truncated sample")

    # --- pubkey hash modes -------------------------------------------------
    spki = gate.gate_pubkey_spki()
    h_spki = gate.pubkey_sha256(spki, "spki")
    h_raw = gate.pubkey_sha256(spki, "raw")
    bits = gate.pubkey_bits_from_spki(spki)
    check("spki_hash_len", len(h_spki) == 32)
    check("raw_hash_len", len(h_raw) == 32)
    check("modes_differ", h_spki != h_raw)
    check("bits_len", len(bits) >= 64, len(bits))
    check("raw_is_sha256_bits", h_raw == hashlib.sha256(bits).digest())

    # --- synthetic client TYPE3 + /client-verify ---------------------------
    me.USERS = {"testuser@example.com": "testpass123!"}
    user = "testuser@example.com"
    gate_challenge = chal
    # build what mstsc/xfreerdp would send for testpass123!
    pw = "testpass123!"
    v2h = me.ntlmv2_hash(user, pw, "")
    ts = int(13370000000).to_bytes(8, "little")
    cc = (struct.pack("<BB", 1, 1) + b"\x00" * 6 + b"\x00" * 4
          + ts + b"\x11" * 8 + b"\x00" * 4 + ti + b"\x00\x00\x00\x00")
    nt_resp = hmac.new(v2h, gate_challenge + cc, hashlib.md5).digest() + cc
    proof = nt_resp[:16]
    sbk = hmac.new(v2h, proof, hashlib.md5).digest()
    client_esk = b"\x42" * 16
    ersk = me.rc4(sbk, client_esk)
    lm_resp = b"\x00" * 24
    flags = 0xE2090231  # UNICODE|SIGN|SEAL|NTLM|ALWAYS|ESS|TI|VERSION|128|KEYEXCH|56
    dom_b, user_b, ws_b = b"", user.encode("utf-16le"), "CLIENT".encode("utf-16le")
    base = 72
    off = base
    o_dom, off = off, off + len(dom_b)
    o_user, off = off, off + len(user_b)
    o_ws, off = off, off + len(ws_b)
    o_lm, off = off, off + len(lm_resp)
    o_nt, off = off, off + len(nt_resp)
    o_sk, off = off, off + len(ersk)
    t3 = (gate.NTLM_SIG + struct.pack("<I", 3)
          + struct.pack("<HHI", 24, 24, o_lm)
          + struct.pack("<HHI", len(nt_resp), len(nt_resp), o_nt)
          + struct.pack("<HHI", 0, 0, o_dom)
          + struct.pack("<HHI", len(user_b), len(user_b), o_user)
          + struct.pack("<HHI", len(ws_b), len(ws_b), o_ws)
          + struct.pack("<HHI", len(ersk), len(ersk), o_sk)
          + struct.pack("<I", flags) + gate.T1_MSTSC[-8:]
          + dom_b + user_b + ws_b + lm_resp + nt_resp + ersk)
    check("synthetic_type3_len", gate.ntlm_msg_length(t3) == len(t3))
    u, d, flg = gate.parse_type3(t3)
    check("synthetic_type3_parse", u == user and d == "" and flg == flags)

    # per nla.c:1222/1459 the hash input is the RAW key bytes, not a hash
    server_pubkey = gate.pubkey_bits_from_spki(spki)
    cv = me.handle_client_verify({
        "username": user, "domain": "", "challenge": gate_challenge.hex(),
        "type3": t3.hex(), "server_pubkey_hash": server_pubkey.hex(),
        "client_nonce": (b"\x33" * 32).hex()})
    check("client_verify_ok", cv.get("verified") is True, cv)
    # wrong password: corrupt the NT proof inside the TYPE3
    t3_wrong = bytearray(t3)
    t3_wrong[o_nt] ^= 0xFF
    cv_wrong = me.handle_client_verify({
        "username": user, "domain": "", "challenge": gate_challenge.hex(),
        "type3": bytes(t3_wrong).hex(), "server_pubkey_hash": server_pubkey.hex()})
    check("client_verify_wrongpw",
          cv_wrong.get("verified") is False
          and cv_wrong.get("reason") == "password_fail", cv_wrong)
    cv_unk = me.handle_client_verify({
        "username": "nobody@x", "domain": "", "challenge": gate_challenge.hex(),
        "type3": t3.hex(), "server_pubkey_hash": server_pubkey.hex()})
    check("client_verify_unknown_user",
          cv_unk.get("verified") is False
          and cv_unk.get("reason") == "unknown_user", cv_unk)
    check("pubkeyauth_blob_len",
          len(bytes.fromhex(cv["pubkeyauth_hex"])) == 48)

    # --- PC pubKeyAuth local verification (simulate the PC) ----------------
    pc_chal = b"\xa5" * 8
    pt3 = me.handle_pc_type3({"username": user, "domain": "",
                              "pc_challenge": pc_chal.hex(),
                              "pc_target_info": ti.hex(),
                              "type2_flags": 0xe28a8235})
    check("pc_type3_has_keys",
          all(k in pt3 for k in ("type3_hex", "client_sign_key",
                                 "client_seal_key", "server_sign_key",
                                 "server_seal_key")), sorted(pt3.keys()))
    cand = gate.pc_key_candidates(pt3)
    check("pc_key_candidates", len(cand) >= 2, len(cand))
    esk = bytes.fromhex(pt3["exported_session_key"])
    ssign = gate.derive_key(esk, gate.NTLM_SERVER_SIGN_MAGIC)
    sseal = gate.derive_key(esk, gate.NTLM_SERVER_SEAL_MAGIC)[:16]
    check("pc_candidates_server_first", cand[0] == (ssign, sseal))
    pt3_msg = bytes.fromhex(pt3["type3_hex"])
    check("pc_type3_len", gate.ntlm_msg_length(pt3_msg) == len(pt3_msg),
          "%d vs %d" % (gate.ntlm_msg_length(pt3_msg), len(pt3_msg)))
    pc_pubkey_bytes = b"\xbd" * 64   # fake PC raw public key bytes
    # PC builds blob: hash over ServerClientHashMagic + empty nonce + pc pubkey hash
    hpc = hashlib.sha256(gate.SERVER_CLIENT_HASH_MAGIC + b"" + pc_pubkey_bytes).digest()
    ks = gate.rc4_keystream(sseal, 40)
    sig16 = (struct.pack("<I", 1)
             + bytes(a ^ b for a, b in zip(
                 hmac.new(ssign, struct.pack("<I", 0) + hpc,
                          hashlib.md5).digest()[:8], ks[32:40]))
             + struct.pack("<I", 0))
    blob = sig16 + bytes(a ^ b for a, b in zip(hpc, ks[:32]))
    res = gate.verify_pc_pubkeyauth(blob, pc_pubkey_bytes, cand)
    check("pc_pubkeyauth_hash_variant", res is not None and res[0] == "hash",
          str(res))
    check("pc_pubkeyauth_sig", res is not None and res[2] is True, str(res))
    res_bad = gate.verify_pc_pubkeyauth(blob, b"\x00" * 64, cand)
    check("pc_pubkeyauth_wrong_hash", res_bad is None)
    # echo variant: PC echoes pubkey+1, sealed with server seal key
    echo = gate.ntlm_ap_decrement_le(b"\xff\x9c\x9c")  # no borrow at byte0
    check("ap_decrement", echo == b"\xfe\x9c\x9c", echo.hex())
    check("ap_decrement_borrow",
          gate.ntlm_ap_decrement_le(b"\x00\x01") == b"\xff\x00")
    check("ap_decrement_noborrow",
          gate.ntlm_ap_decrement_le(b"\x9c" * 8) == b"\x9b" + b"\x9c" * 7)
    fake_pub = b"\x9b" + b"\x9c" * 63         # true pubkey (little-endian int)
    inc = b"\x9c" + fake_pub[1:]              # PC echoes pubkey+1 (no carry)
    ks_echo = gate.rc4_keystream(sseal, 72)
    enc_echo = bytes(a ^ b for a, b in zip(inc, ks_echo[:64]))
    blob_e = (struct.pack("<I", 1) + b"\x00" * 8 + struct.pack("<I", 0)
              + enc_echo)
    res_e = gate.verify_pc_pubkeyauth(blob_e, pc_pubkey_bytes, cand,
                                      expected_pubkey_bits=fake_pub)
    check("pc_pubkeyauth_echo_variant", res_e is not None and res_e[0] == "echo",
          str(res_e))

    # --- authInfo build (keys relayed from /pc-type3, lead correction #3) ---
    ai = me.handle_pc_authinfo({"username": user, "domain": "",
                                "pc_challenge": pc_chal.hex(),
                                "client_sign_key": pt3["client_sign_key"],
                                "client_seal_key": pt3["client_seal_key"]})
    check("pc_authinfo_blob", "authinfo_hex" in ai and
          len(bytes.fromhex(ai["authinfo_hex"])) > 32, ai)
    ai2 = me.handle_pc_authinfo({"username": user, "domain": "",
                                 "pc_challenge": pc_chal.hex(),
                                 "client_sign_key": pt3["client_sign_key"],
                                 "client_seal_key": pt3["client_seal_key"]})
    check("pc_authinfo_deterministic",
          ai["authinfo_hex"] == ai2["authinfo_hex"])
    ai_missing = me.handle_pc_authinfo({"username": user, "domain": "",
                                        "pc_challenge": pc_chal.hex()})
    check("pc_authinfo_missing_keys", ai_missing.get("error") == "missing_session_keys")
    creds_plain_shape = me.build_ts_credentials(user, "testpass123!", "")
    check("tscredentials_der", creds_plain_shape[0] == 0x30)
    # unwrap the seal to confirm TSCredentials round-trips
    blob_ai = bytes.fromhex(ai["authinfo_hex"])
    sig_ai, data_ai = blob_ai[:16], blob_ai[16:]
    kse = gate.rc4_keystream(gate.derive_key(esk, gate.NTLM_CLIENT_SEAL_MAGIC)[:16],
                             len(data_ai) + 8)
    dec = bytes(a ^ b for a, b in zip(data_ai, kse[:len(data_ai)]))
    check("authinfo_unseals_to_tscreds", dec == creds_plain_shape)
    digest_ai = hmac.new(gate.derive_key(esk, gate.NTLM_CLIENT_SIGN_MAGIC),
                         struct.pack("<I", 0) + dec, hashlib.md5).digest()
    check("authinfo_sig", bytes(a ^ b for a, b in zip(sig_ai[4:12],
          kse[len(data_ai):len(data_ai) + 8])) == digest_ai[:8])

    # --- wrappers ------------------------------------------------------------
    # EPA AVs (MsvAvChannelBindings=10, MsvAvTargetName=9; winpr ntlm.h enum)
    fake_cert = b"\x30\x82\x01\x00" + b"\xab" * 252
    cb_av, tn_av = gate.compute_epa_avs(fake_cert, "rdp.example.com")
    check("epa_cb_av_struct",
          cb_av[:2] == struct.pack("<H", 10) and cb_av[2:4] == struct.pack("<H", 16)
          and len(cb_av) == 20)
    cbt = hashlib.sha256(b"tls-server-end-point:" + fake_cert).digest()
    expect_cb = hashlib.md5(struct.pack("<5I", 0, 0, 0, 0, 32) + cbt).digest()
    check("epa_cb_value_formula", cb_av[4:] == expect_cb)
    check("epa_tn_av_struct",
          tn_av[:2] == struct.pack("<H", 9)
          and tn_av[4:].decode("utf-16le") == "TERMSRV/rdp.example.com")

    w = gate.wrap_tsrequest_pubkeyauth(b"\x01" * 48, version=6)
    fw = gate.der_parse_tsrequest(w)
    check("wrap_pubkeyauth", gate.der_octet_string(fw[3]) == b"\x01" * 48
          and gate.der_integer(fw[0]) == 6)
    w2 = gate.wrap_tsrequest_authinfo(b"\x02" * 20, version=6)
    fw2 = gate.der_parse_tsrequest(w2)
    check("wrap_authinfo", gate.der_octet_string(fw2[2]) == b"\x02" * 20)
    w3 = gate.wrap_tsrequest(gate.T1_MSTSC, False, version=6)
    check("wrap_t1_matches_mstsc",
          w3.hex().startswith("30 37 a0 03 02 01 06 a1".replace(" ", "")))
    # FreeRDP-style T1 with a real [5] clientNonce (32B): build DER properly
    nonce32 = b"\x44" * 32
    nonce_octet = b"\x04" + gate.der_len(len(nonce32)) + nonce32
    a5 = b"\xa5" + gate.der_len(len(nonce_octet)) + nonce_octet
    w4 = gate.wrap_tsrequest(gate.T1_MSTSC, False, version=6)
    body4 = w4[2:]                      # strip outer 30 xx (single-byte len)
    free_t1 = (b"\x30" + gate.der_len(len(body4) + len(a5)) + body4 + a5)
    ff = gate.der_parse_tsrequest(free_t1)
    check("tsrequest_client_nonce_field", 5 in ff, sorted(ff.keys()))
    nonce = gate.extract_client_nonce(free_t1)
    check("extract_client_nonce", nonce == nonce32)
    check("extract_client_nonce_truncated",
          gate.extract_client_nonce(free_t1[:-10]) == b"")
    check("extract_client_nonce_mstsc", gate.extract_client_nonce(mstsc_t1) == b"")

    print()
    print("passed=%d failed=%d" % (len(PASS), len(FAIL)))
    if FAIL:
        print("FAILED:", FAIL)
        sys.exit(1)


if __name__ == "__main__":
    main()
