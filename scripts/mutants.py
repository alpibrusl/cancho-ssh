#!/usr/bin/env python3
"""Mutants: the package with one check taken out, and the test that must then fail.

    CANCHO=/path/to/cancho python3 scripts/mutants.py

A test that passes on a mutant is a test that does not check what it says. Each mutant is one textual change in a copy
of the repository; the named check is run there and must fail. Not a stage of the gate (it runs the slow checks a
dozen times); run it when a check of the protocol is added or moved. Exit status 0 if every mutant was caught.
"""
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))
from sshd_fixture import cancho  # noqa: E402

UNIT = "unit"
MUTANTS = [
    ("the tag of a packet is not compared", "src/cipher.cho", "    if diff != 0 {\n        return wire.bad_mac();\n    }\n    return 0;\n}\n\n// ---- aes256-gcm", "    return 0;\n}\n\n// ---- aes256-gcm", "hostile.py"),
    ("a packet with a bad tag is decrypted all the same", "src/cipher.cho", "        if diff == 0 {\n            chacha20.xor(key[0..32], 1, nonce, buf[4..body], buf[4..body]);\n        }", "        chacha20.xor(key[0..32], 1, nonce, buf[4..body], buf[4..body]);\n        diff = 0;", "hostile.py"),
    ("any signature logs in", "src/auth.cho", "bytes[at + sig + 23..at + sig + 87]) == 1;", "bytes[at + sig + 23..at + sig + 87]) >= 0;", "hostile.py"),
    ("the signature is not over the session identifier", "src/auth.cho", "let p = wire.put_string(signed, 0, bytes[slot.b_session_id()..slot.b_session_id() + 32]);", "let p = wire.put_string(signed, 0, bytes[slot.b_cookie()..slot.b_cookie() + 32]);", "interop.py"),
    ("failed logins are not counted", "src/auth.cho", "        if ints[slot.i_tries()] >= tries_max() {", "        if ints[slot.i_tries()] >= 1000 {", "hostile.py"),
    ("a key query logs in", "src/auth.cho", "    } else if !slot.has(ints, slot.f_auth_signed()) {\n        region r {", "    } else if !slot.has(ints, slot.f_auth_signed()) {\n        ints[slot.i_phase()] = slot.phase_open();\n        region r {", "hostile.py"),
    ("the host's refusal is not obeyed", "src/auth.cho", "    if !accept {\n        result = failure(ints, bytes, true);\n    } else if", "    if !accept && sig < 0 {\n        result = failure(ints, bytes, true);\n    } else if", "interop.py"),
    ("strict key exchange does not look at the first packet", "src/kex.cho", "        if ints[slot.i_packet_seq()] != 0 {", "        if ints[slot.i_packet_seq()] < 0 {", UNIT),
    ("strict key exchange lets IGNORE through", "src/server.cho", "    if kind == wire.msg_ignore() || kind == wire.msg_debug() || kind == wire.msg_unimplemented() {\n        if strict_first {", "    if kind == wire.msg_ignore() || kind == wire.msg_debug() || kind == wire.msg_unimplemented() {\n        if strict_first && kind == 99 {", UNIT),
    ("the sequence number is not reset at NEWKEYS", "src/kex.cho", "    if slot.has(ints, slot.f_strict()) {\n        ints[slot.i_read_seq()] = 0;\n    }", "", "interop.py"),
    ("a re-key replaces the session identifier", "src/kex.cho", "            if !slot.has(ints, slot.f_first_kex_done()) {\n                copy_into(bytes[slot.b_session_id()..slot.b_session_id() + 32], h);\n            }", "            copy_into(bytes[slot.b_session_id()..slot.b_session_id() + 32], h);", "hostile.py"),
    ("a zero shared secret is accepted", "src/kex.cho", "        if x25519.scalarmult(secret, bytes[at + 5 + theirs - 32..at + 5 + theirs], k) != 0 {", "        if x25519.scalarmult(secret, bytes[at + 5 + theirs - 32..at + 5 + theirs], k) > 0 {", UNIT),
    ("the padding of a packet is not checked", "src/slot.cho", "    if pad < 4 || pad + 2 > n {", "    if pad + 2 > n {", UNIT),
    ("a packet may be longer than the buffer", "src/slot.cho", "    if n > cap(ints) - 20 {\n        return wire.packet_too_large();\n    }", "", UNIT),
    ("channel data is taken during a re-key", "src/server.cho", "    if in_kex {\n        if strict_first {\n            return wire.strict_kex();\n        }\n        return wire.unexpected_message();\n    }", "    if in_kex && phase == slot.phase_kex() {\n        if strict_first {\n            return wire.strict_kex();\n        }\n        return wire.unexpected_message();\n    }", "hostile.py"),
    ("a second session is opened over the first", "src/channel.cho", "    } else if slot.has(ints, slot.f_channel_open()) {\n        // SSH_OPEN_RESOURCE_SHORTAGE\n        reason = 4;\n    }", "    }", "hostile.py"),
    ("the connection protocol is open before a login", "src/server.cho", "    if kind >= 80 && kind <= 100 && phase != slot.phase_open() {", "    if kind >= 80 && kind <= 100 && phase == slot.phase_ended() {", "hostile.py"),
    ("the window is never raised", "src/channel.cho", "    if owed < window() / 2 || !open_to_send(ints) || slot.out_free(ints) < 64 {", "    if owed >= 0 {", "interop.py"),
    ("the exchange hash leaves out this server's KEXINIT", "src/kex.cho", "        let m = our_kexinit(bytes, mine);\n        hash_string(st, mine[0..m]);", "        let m = our_kexinit(bytes, mine);\n        hash_string(st, mine[0..m - 1]);", "interop.py"),
    ("AES-GCM: the tag is not looked at", "src/cipher.cho", "    if gcm.open_in_place_software(ctx, nonce[0..12], buf[0..4], buf[4..len(buf)]) != 0 {", "    if gcm.open_in_place_software(ctx, nonce[0..12], buf[0..4], buf[4..len(buf)]) > 0 {", "hostile.py"),
    ("AES-GCM: the nonce does not move after a packet is opened", "src/slot.cho", "        cipher.gcm_next(bytes[b_read_key() + 32..b_read_key() + 44]);\n    } else if protected {\n        let opened", "    } else if protected {\n        let opened", "hostile.py"),
    ("AES-GCM: the nonce does not move after a packet is sealed", "src/slot.cho", "        cipher.gcm_next(bytes[b_write_key() + 32..b_write_key() + 44]);\n", "", "interop.py"),
    ("AES-GCM: the length is not part of what is authenticated", "src/cipher.cho", "    if gcm.open_in_place_software(ctx, nonce[0..12], buf[0..4], buf[4..len(buf)]) != 0 {", "    if gcm.open_in_place_software(ctx, nonce[0..12], buf[0..0], buf[4..len(buf)]) != 0 {", UNIT),
    ("the cipher is the server's first, not the client's", "src/kex.cho", "fn cipher_of[&l](names: &l [byte]) -> [] int {\n    var chosen = 0;\n    var from = 0;\n    var i = 0;\n    while i <= len(names) && chosen == 0 {", "fn cipher_of[&l](names: &l [byte]) -> [] int {\n    var chosen = 0;\n    var from = 0;\n    var i = 0;\n    if wire.listed(names, \"chacha20-poly1305@openssh.com\") {\n        chosen = slot.cipher_chacha();\n    }\n    while i <= len(names) && chosen == 0 {", "interop.py"),
    ("the key exchange is the server's first, not the client's", "src/kex.cho", "fn kex_of[&l](names: &l [byte]) -> [] int {\n    var chosen = 0;", "fn kex_of[&l](names: &l [byte]) -> [] int {\n    var chosen = 0;\n    if wire.listed(names, kex_name_hybrid()) {\n        chosen = 2;\n    }", UNIT),
    ("a guess of a name that is not this server's first is taken as right", "src/kex.cho", "                if !wire.equal(wire.first_name(names), kex_name_hybrid()) {", "                if kex_of(wire.first_name(names)) == 0 {", UNIT),
    ("the hybrid's secret goes into the hashes as an mpint", "src/kex.cho", "    if hybrid {\n        return hash_string(st, k);\n    }\n", "", "hostile.py"),
    ("the hybrid's secret is X25519's alone", "src/kex.cho", "            sha.update(st, kem);\n", "", "hostile.py"),
    ("the hybrid's secret is ML-KEM's alone", "src/kex.cho", "            sha.update(st, kem);\n            sha.update(st, k);\n", "            sha.update(st, kem);\n", "hostile.py"),
    # Slice 7 (`docs/client.md` section 11): the certificate, the host that signs, and the bound login.
    ("slice 7: the bound login names the user's key where the server's goes", "src/auth_client.cho", "        p = wire.put_string(m, p, bytes[slot.b_peer_host_key()..slot.b_peer_host_key() + 32]);", "        p = wire.put_string(m, p, bytes[slot.b_host_public()..slot.b_host_public() + 32]);", "client_hostile.py"),
    ("slice 7: the certificate sent under the plain key's name", "src/auth_client.cho", "        p = wire.put_string(m, p, certificate_name());", "        p = wire.put_string(m, p, key_name());", "client_hostile.py"),
    ("slice 7: ext-info-c offered with a seed and no certificate", "src/slot.cho", "    return has(ints, f_signer()) || has(ints, f_certificate());", "    return true;", UNIT),
    ("slice 7: bound when the server did not name publickey-hostbound", "src/auth_client.cho", "    if bound && phase == slot.phase_service() {", "    if phase == slot.phase_service() {", "client_interop.py"),
    ("slice 7: with no seed the client signs all the same", "src/auth_client.cho", "    if slot.has(ints, slot.f_signer()) {\n        ints[slot.i_want()] = slot.want_signature();", "    if slot.has(ints, slot.f_signer()) && false {\n        ints[slot.i_want()] = slot.want_signature();", "client_hostile.py"),
    ("slice 7: the server's signature over the session is not kept", "src/kex_client.cho", "                copy_into(bytes[slot.b_exchange_signature()..slot.b_exchange_signature() + 64], sblob[19..83]);\n", "", "client_hostile.py"),
    ("slice 7: EXT_INFO taken any number of times", "src/auth_client.cho", "    if place == 0 {\n        return wire.unexpected_message();\n    }", "", "client_hostile.py"),
    # Slice d (cancho-os docs/ssh-certificates.md 7.4): host certificates.
    ("slice d: certificates offered when the host did not ask", "src/kex_client.cho", "    if certs {\n", "    if true {\n", UNIT),
    ("slice d: the exchange checked by the blob's first key bytes, not the certified key", "src/kex_client.cho", "    let host = blob[key_at..key_at + 32];", "    let host = blob[19..51];", "client_hostile.py"),
    ("slice d: a certificate read where a plain key was agreed", "src/kex_client.cho", "    if slot.has(ints, slot.f_host_cert()) {\n        if bl > slot.host_certificate_cap() {", "    if bl != 51 {\n        if bl > slot.host_certificate_cap() {", "client_hostile.py"),
    ("slice d: a re-key may change the host certificate", "src/kex_client.cho", "same = same && had == bl && wire.equal(blob, bytes[slot.b_peer_certificate()..slot.b_peer_certificate() + had]);", "same = same && had == bl;", "client_hostile.py"),
    ("slice d: the bound login names the certified key where the certificate goes", "src/auth_client.cho", "        if hc > 0 {", "        if hc > 0 && false {", "client_hostile.py"),
    ("slice d: @revoked not read", "examples/ssh/known.cho", "    return marked(text, \"@revoked\", name, list, hashed);", "    return marked(text, \"@never\", name, list, hashed);", "client_hostile.py"),
    ("slice d: a ! pattern takes no name away", "examples/ssh/known.cho", "                if glob(patterns[from + 1..i], name) {\n                    result = -1;", "                if glob(patterns[from + 1..i], name) && false {\n                    result = -1;", "client_interop.py"),
    ("the hybrid's two secrets are hashed in the other order", "src/kex.cho", "            sha.update(st, kem);\n            sha.update(st, k);\n", "            sha.update(st, k);\n            sha.update(st, kem);\n", "hostile.py"),
    ("an encapsulation key ML-KEM refuses is taken", "src/kex.cho", "mine[0..mlkem.ct_len()], kem, work) != mlkem.ok() {", "mine[0..mlkem.ct_len()], kem, work) > 0 {", UNIT),
    ("the hybrid's exchange hash leaves out the ciphertext", "src/kex.cho", "            hash_string(st, mine);\n            hash_secret(st, k, hybrid);", "            hash_string(st, mine[ours - 32..ours]);\n            hash_secret(st, k, hybrid);", "hostile.py"),
    ("the hybrid's share may be a byte long", "src/kex.cho", "    if wire.string_len(bytes[at..at + n], 1) != theirs || n != 5 + theirs {", "    if wire.string_len(bytes[at..at + n], 1) < theirs || n < 5 + theirs {", UNIT),
    ("SHA-256 rotates by one bit too few", "src/sha256.cho", "let s1 = rotr32(we, 6) ^ rotr32(we, 11) ^ rotr32(we, 25);", "let s1 = rotr32(we, 6) ^ rotr32(we, 11) ^ rotr32(we, 24);", UNIT),
    # The client's (docs/client.md section 8), from slice 2.
    ("client: the host key's signature is not checked", "src/kex_client.cho", "if ed25519.verify(host, h, sblob[19..83]) != 1 {", "if ed25519.verify(host, h, sblob[19..83]) < 0 {", "client_hostile.py"),
    ("client: the host's no is not obeyed", "src/client.cho", "    if !accept {\n        return fail(ints, bytes, wire.host_key_refused());\n    }\n", "", "client_hostile.py"),
    ("client: a share of the wrong length is taken", "src/kex_client.cho", "    if qs != theirs {\n        return wire.bad_key_share();\n    }\n", "", "client_hostile.py"),
    ("client: a low-order X25519 half is taken", "src/kex_client.cho", "their_share[theirs - 32..theirs], k) != 0 {", "their_share[theirs - 32..theirs], k) < -100 {", "client_hostile.py"),
    ("client: strict key exchange does not look at the server's first packet", "src/kex_client.cho", "        if ints[slot.i_packet_seq()] != 0 {\n            return wire.strict_kex();\n        }\n", "", "client_hostile.py"),
    ("client: the read sequence number is not reset at NEWKEYS", "src/kex_client.cho", "    if slot.has(ints, slot.f_strict()) {\n        ints[slot.i_read_seq()] = 0;\n    }\n", "", "client_interop.py"),
    ("client: it writes with the server's letters", "src/kex_client.cho", "'A', 'C', ints[slot.i_next_write_cipher()]", "'B', 'D', ints[slot.i_next_write_cipher()]", UNIT),
    ("client: a seventeenth line before the identification is passed over", "src/client.cho", "if ints[slot.i_tries()] >= lines_most() {", "if ints[slot.i_tries()] >= lines_most() + 1 {", UNIT),
    ("client: the host key is not kept for the host to see", "src/kex_client.cho", "            copy_into(bytes[slot.b_peer_host_key()..slot.b_peer_host_key() + 32], host);\n", "", "client_interop.py"),
    # The client's, from slice 3: the login and the session.
    ("client: the login's signature is not over the session identifier", "src/auth_client.cho", "let q = wire.put_string(out, 0, bytes[slot.b_session_id()..slot.b_session_id() + 32]);", "let q = wire.put_string(out, 0, bytes[slot.b_cookie()..slot.b_cookie() + 32]);", "client_hostile.py"),
    ("client: a USERAUTH_FAILURE is passed over", "src/auth_client.cho", "        return wire.unexpected_message();\n    }\n    return wire.auth_refused();", "        return wire.unexpected_message();\n    }\n    return 0;", "client_hostile.py"),
    ("client: channel data is taken before the channel is open", "src/channel_client.cho", "    if n < 5 || !slot.has(ints, slot.f_channel_open()) {", "    if n < 5 {", "client_hostile.py"),
    ("client: exec is sent before the channel is confirmed", "src/channel_client.cho", "    return ints[slot.i_phase()] == slot.phase_open() && ints[slot.i_kex()] == slot.kex_idle() && !held(ints) && slot.has(ints, slot.f_channel_open()) && !slot.has(ints, slot.f_close_sent());", "    return ints[slot.i_phase()] == slot.phase_open() && ints[slot.i_kex()] == slot.kex_idle() && !held(ints) && !slot.has(ints, slot.f_close_sent());", "client_hostile.py"),
    ("client: exec's refusal is not obeyed", "src/channel_client.cho", "    if !granted {\n        return wire.channel_refused();\n    }\n", "", "client_hostile.py"),
    ("client: a second exit status is taken", "src/channel_client.cho", "        if slot.has(ints, slot.f_exit_kept()) {\n            return wire.channel_violation();\n        }\n", "", "client_hostile.py"),
    ("client: a channel request that wants an answer is not answered", "src/channel_client.cho", "    return send_numbers(ints, bytes, wire.msg_channel_failure());", "    return 0;", "client_hostile.py"),
    ("client: the server's CLOSE is not answered", "src/channel_client.cho", "        let sent = send_numbers(ints, bytes, wire.msg_channel_close());", "        let sent = 0;", "client_hostile.py"),
    ("client: EOF is never sent", "src/channel_client.cho", "    if slot.has(ints, slot.f_eof_wanted()) && slot.has(ints, slot.f_exec_sent())", "    if slot.has(ints, slot.f_eof_wanted()) && slot.has(ints, slot.f_exec_sent()) && false", "client_hostile.py"),
    ("client: the server's window is never raised", "src/channel_client.cho", "    if ints[slot.i_stream()] != slot.stream_banner() {\n        ints[slot.i_window_owed()] = ints[slot.i_window_owed()] + took;\n    }\n", "", "client_interop.py"),
    ("client: errors are given as output", "src/channel_client.cho", "        stream = slot.stream_errors();\n        if wire.u32_at", "        stream = slot.stream_output();\n        if wire.u32_at", "client_interop.py"),
    ("client: the command is longer than it may be", "src/client.cho", "    if len(text) > slot.command_cap() {", "    if len(text) > slot.command_cap() + 1000 {", UNIT),
    # The client's, from slice 4: re-keys it starts, what waits meanwhile, a terminal and a shell.
    ("client: it never starts a re-key", "src/client.cho", "    if ints[slot.i_since_kex()] < limit || slot.out_free(ints) < 640 {", "    if ints[slot.i_since_kex()] >= 0 {", "client_hostile.py"),
    ("client: the host's re-key limit is not used", "src/client.cho", "    if limit == 0 {\n        limit = slot.rekey_default();", "    if limit >= 0 {\n        limit = slot.rekey_default();", "client_hostile.py"),
    ("client: what is read does not count towards a re-key", "src/slot.cho", "    ints[i_packet_total()] = total;\n    count_for_rekey(ints, total);", "    ints[i_packet_total()] = total;", "client_interop.py"),
    ("client: what is written does not count towards a re-key", "src/slot.cho", "    ints[i_out_end()] = ints[i_out_end()] + total;\n    count_for_rekey(ints, total);", "    ints[i_out_end()] = ints[i_out_end()] + total;", "client_interop.py"),
    ("client: answers go while its KEXINIT is out", "src/channel_client.cho", "    return slot.has(ints, slot.f_kexinit_sent()) && ints[slot.i_kex()] == slot.kex_idle();", "    return false;", "client_hostile.py"),
    ("client: data goes while its KEXINIT is out", "src/channel.cho", " && !slot.has(ints, slot.f_kexinit_sent()) && slot.has(ints, slot.f_channel_open())", " && slot.has(ints, slot.f_channel_open())", "client_hostile.py"),
    ("client: the answers owed are never sent", "src/channel_client.cho", "    while owed > 0 && slot.out_free(ints) >= 64 {", "    while owed < 0 {", "client_hostile.py"),
    ("client: a CLOSE owed is never answered", "src/channel_client.cho", "    if slot.has(ints, slot.f_close_owed()) {\n        return answer_close(ints, bytes);", "    if false {\n        return answer_close(ints, bytes);", "client_hostile.py"),
    ("client: pty-req's refusal is not obeyed", "src/channel_client.cho", "        if !granted {\n            return wire.channel_refused();\n        }\n", "", "client_hostile.py"),
    ("client: a shell is asked for as exec", "src/channel_client.cho", 'p = wire.put_string(m, p, "shell");', 'p = wire.put_string(m, p, "exec");', "client_hostile.py"),
    ("client: the terminal's columns are sent as its rows", "src/channel_client.cho", "p = wire.put_u32(m, p, ints[slot.i_columns()]);", "p = wire.put_u32(m, p, ints[slot.i_rows()]);", "client_hostile.py"),
    ("client: an answer more than was asked for is taken", "src/channel_client.cho", "    if !slot.has(ints, slot.f_exec_sent()) || slot.has(ints, slot.f_exec_granted()) {", "    if !slot.has(ints, slot.f_exec_sent()) {", "client_hostile.py"),
    ("cert: the reserved field is not empty", "src/cert.cho", "    at = wire.put_u32(out, at, 0);\n    at = put_key_blob(", "    at = wire.put_u32(out, at, 1);\n    at = put_key_blob(", UNIT),
    ("cert: a certificate is good in the second it ends", "src/cert.cho", "    return hi > now_hi || hi == now_hi && lo > now_lo;", "    return hi > now_hi || hi == now_hi && lo >= now_lo;", UNIT),
    ("cert: any critical option is known", "src/cert.cho", '            known = wire.equal(name, "force-command") || wire.equal(name, "source-address");', "            known = true;", UNIT),
    ("cert: a principal not listed is taken", "src/cert.cho", "    if !names(blob, f, principal) {\n        return not_named();", "    if !names(blob, f, principal) {\n        return 0;", UNIT),
    ("cert: bytes after the signature are taken", "src/cert.cho", "    if at + 87 != len(blob) {", "    if at + 87 > len(blob) {", UNIT),
    ("cert: options out of order are made", "src/cert.cho", "            if strict && last >= 0 && !before(", "            if false && strict && last >= 0 && !before(", UNIT),
    ("cert: another CA's certificate is taken", "src/cert.cho", "    if len(ca) < 32 || !wire.equal(blob[f[f_ca()]..f[f_ca()] + 32], ca[0..32]) {\n        return other_ca();", "    if len(ca) < 32 {\n        return other_ca();", UNIT),
    ("example: a banner's control bytes reach the terminal", "examples/ssh/ssh.cho", "                    clean[k] = byte_of('?');", "                    clean[k] = byte_of(c);", "client_hostile.py"),
]


def run_check(copy, check):
    env = dict(os.environ, CANCHO=cancho())
    if check == UNIT:
        return subprocess.run(["sh", "scripts/gate.sh", "--cancho", cancho(), "--only", "tests"], cwd=copy, env=env, capture_output=True, timeout=900)
    return subprocess.run([sys.executable, os.path.join("scripts", check), "--first-failure"], cwd=copy, env=env, capture_output=True, timeout=900)


def main():
    survived = []
    only = sys.argv[1:]
    for name, path, old, new, check in MUTANTS:
        if only and not any(o in name for o in only):
            continue
        copy = tempfile.mkdtemp(prefix="cancho-ssh-mutant-")
        try:
            for d in ("src", "examples", "tests", "scripts"):
                shutil.copytree(os.path.join(ROOT, d), os.path.join(copy, d))
            target = os.path.join(copy, path)
            with open(target) as f:
                text = f.read()
            if text.count(old) != 1:
                print("STALE    %s: the text to change is in %s %d times" % (name, path, text.count(old)))
                survived.append(name)
                continue
            with open(target, "w") as f:
                f.write(text.replace(old, new))
            r = run_check(copy, check)
            if r.returncode == 0:
                print("SURVIVED %s (%s passed)" % (name, check), flush=True)
                survived.append(name)
            else:
                print("caught   %s (%s)" % (name, check), flush=True)
        finally:
            shutil.rmtree(copy, ignore_errors=True)
    print("%d survived" % len(survived) if survived else "every mutant was caught")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
