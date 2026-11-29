#!/usr/bin/env python3
"""Host test for totp.c (build: make -C test).

    python3 test/run.py                           # build, expect everything right
    python3 test/run.py --expect v0.0.1 --host BIN  # binary built from the unfixed code: expect the known defects

Public secrets only (the RFC 6238 seed). Exits 0 if the result matches what
the chosen mode expects.
"""
import argparse, base64, contextlib, hashlib, hmac, io, os, re, struct, subprocess, sys, tempfile
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from gen_vectors import RFC, totp  # noqa: E402
sys.path.insert(0, os.path.join(HERE, "..", "tools"))
import otpauth_enc as enc  # noqa: E402

HOST = os.path.join(HERE, "host")
ENV = dict(os.environ, ASAN_OPTIONS="detect_leaks=0")
URI = "otpauth://totp/{n}?algorithm=SHA1&digits=6&issuer=T&period=30&secret={s}"
B32 = base64.b32encode(RFC).decode().rstrip("=")
VALID = URI.format(n="OK", s=B32).encode()  # t=59 -> "OK 287082"


def run(content, t=59, mode=None):
    """Run the host binary on a key file; returns ('ok', stdout) or ('crash'|'hang', detail)."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "OTPAUTH_KEYS")
        if content is not None:
            open(path, "wb").write(content)
        try:
            args = [HOST, mode, path] if mode else [HOST, path, str(t)]
            p = subprocess.run(args, capture_output=True, env=ENV, timeout=10)
        except subprocess.TimeoutExpired:
            return "hang", ""
    if p.returncode != 0:
        line = next((l for l in p.stderr.decode(errors="replace").splitlines() if "Sanitizer" in l or "runtime error" in l), f"rc={p.returncode}")
        return "crash", line.strip()[:80]
    return "ok", p.stdout.decode()


def emulate_v001(k: bytes):
    """Predict v0.0.1 (defect 1): 'OK', 'WRONG' or 'UNDEF' (reads uninitialised memory)."""
    d = k + b"\0"
    strlen = d.index(b"\0")
    buflen = 21 if strlen < 20 else strlen + 1
    if buflen > len(k) + 1:
        return "UNDEF"
    used = d[:buflen]
    return "OK" if totp(used, 59) == totp(k, 59) and totp(used, 1234567890) == totp(k, 1234567890) else "WRONG"


def matrix(expect):
    lines, failures = [], 0
    cases = {}
    for l in open(os.path.join(HERE, "vectors.txt")):
        n, var, t, code, b32 = l.split()
        cases.setdefault((int(n), var, b32), []).append((int(t), code))
    for (n, var, b32), vec in cases.items():
        k = base64.b32decode(b32 + "=" * (-len(b32) % 8))
        predicted = emulate_v001(k)
        actuals = []
        for t, code in vec:
            st, out = run(URI.format(n="K", s=b32).encode() + b"\n", t)
            actuals.append("CRASH" if st != "ok" else ("OK" if out.strip() == "K " + code else "WRONG"))
        actual = "OK" if set(actuals) == {"OK"} else ("CRASH" if "CRASH" in actuals else "WRONG")
        if expect == "fixed":
            match = actual == "OK"; want = "OK"
        else:
            # UNDEF: reads uninitialised memory; any result without a crash is fine
            match = actual != "CRASH" if predicted == "UNDEF" else actual == predicted; want = predicted
        failures += not match
        lines.append(f"{'ok ' if match else 'XX '} {n:>3} bytes {'with zero ' if var == 'z' else 'no zero   '} actual={actual:<6} expected={want}")
    return lines, failures


def report(cases, expect, lines, failures):
    """Shared by the groups below: case = (name, file content, right output, what v0.0.1 does: ok|fail)."""
    for name, content, right, prev in cases:
        st, out = run(content)
        actual = "ok" if st == "ok" and out == right else "fail"
        want = "ok" if expect == "fixed" else prev
        match = actual == want
        failures += not match
        detail = "" if actual == "ok" else (f"{st}: {out}" if st != "ok" else f"output {out!r}")
        lines.append(f"{'ok ' if match else 'XX '} {name:<26} actual={actual:<5} expected={want:<5} {detail[:70]}")
    return lines, failures


def malformed(expect):
    big = b"otpauth://totp/" + b"A" * 3000
    k11 = RFC[:11]
    pad = base64.b32encode(k11).decode()  # ends in ======
    cases = [
        ("missing file", None, "", "fail"),
        ("empty file", b"", "", "ok"),
        ("blank line", b"\n" + VALID + b"\n", "OK 287082\n", "fail"),
        ("short line", b"abc\n" + VALID + b"\n", "OK 287082\n", "fail"),
        ("no '?'", b"otpauth://totp/X\n" + VALID + b"\n", "OK 287082\n", "fail"),
        ("no secret=", b"otpauth://totp/X?algorithm=SHA1&digits=6\n" + VALID + b"\n", "OK 287082\n", "fail"),
        ("no algorithm=", b"otpauth://totp/X?digits=6&secret=" + B32.encode() + b"\n" + VALID + b"\n", "X 287082\nOK 287082\n", "fail"),  # missing = SHA1
        ("parameter without '='", b"otpauth://totp/X?algorithm=SHA1&digits&secret=" + B32.encode() + b"\n" + VALID + b"\n", "X 287082\nOK 287082\n", "fail"),  # pair ignored, digits = default
        ("secret with '='", URI.format(n="P", s=pad).encode() + b"\n", f"P {totp(k11, 59)}\n", "fail"),
        ("invalid base32", URI.format(n="X", s="!!!!!!!!").encode() + b"\n" + VALID + b"\n", "OK 287082\n", "fail"),
        ("3000 character line", big + b"\n" + VALID + b"\n", "OK 287082\n", "fail"),
        ("CRLF", VALID + b"\r\n", "OK 287082\n", "ok"),
    ]
    return report(cases, expect, [], 0)


def parameters(expect):
    def line(params, after=()):
        return ("otpauth://totp/P?" + "&".join(params + ["secret=" + B32] + list(after)) + "\n").encode()
    cases = [
        ("lowercase sha1", line(["algorithm=sha1", "digits=6", "period=30"]), "P 287082\n", "ok"),
        ("digits missing", line(["algorithm=SHA1", "period=30"]), "P 287082\n", "fail"),
        ("period missing", line(["algorithm=SHA1", "digits=6"]), "P 287082\n", "ok"),
        ("SHA256", line(["algorithm=SHA256", "digits=6", "period=30"]), "P ------\n", "fail"),
        ("8 digits", line(["algorithm=SHA1", "digits=8", "period=30"]), "P ------\n", "fail"),
        ("digits=262", line(["algorithm=SHA1", "digits=262", "period=30"]), "P ------\n", "fail"),
        ("period=60", line(["algorithm=SHA1", "digits=6", "period=60"]), "P ------\n", "fail"),
        # "nx" has the same 8-bit hash as "secret" (defect 9): it must be ignored
        ("name hashing like secret", line(["algorithm=SHA1", "digits=6", "period=30"], ["nx=!!!!!!!!"]), "P 287082\n", "fail"),
        # Names are percent-encoded in exported URIs ("Issuer:me@example.com" below); UTF-8 bytes pass through
        ("percent-encoded name", URI.format(n="Issuer%3Ame%40example.com", s=B32).encode() + b"\n", "Issuer:me@example.com 287082\n", "fail"),
        ("percent-encoded UTF-8", URI.format(n="Caf%C3%A9", s=B32).encode() + b"\n", "Caf\u00e9 287082\n", "fail"),
        # Not a valid escape: kept as written; %00 would cut the name short, so it is kept too
        ("bad or %00 escapes", URI.format(n="A%2G%%00%4", s=B32).encode() + b"\n", "A%2G%%00%4 287082\n", "ok"),
    ]
    return report(cases, expect, [], 0)


def clock(expect):
    cases = [  # time, right footer (compare with: date -u -r <time>)
        (59, "UTC 1970-01-01 00:00:59  1 s"),
        (60, "UTC 1970-01-01 00:01:00  30 s"),
        (1111111109, "UTC 2005-03-18 01:58:29  1 s"),
        (2000000000, "UTC 2033-05-18 03:33:20  10 s"),
        (4102444800, "UTC 2100-01-01 00:00:00  30 s"),  # past 2038
    ]
    lines, failures = [], 0
    for t, right in cases:
        p = subprocess.run([HOST, "--clock", str(t)], capture_output=True, env=ENV)
        out = p.stdout.decode().strip()
        actual = "ok" if p.returncode == 0 and out == right else "fail"
        want = "ok" if expect == "fixed" else "fail"  # v0.0.1 has no footer
        match = actual == want
        failures += not match
        lines.append(f"{'ok ' if match else 'XX '} t={t:<11} actual={actual:<5} expected={want:<5} {'' if actual == 'ok' else repr(out)[:60]}")
    return lines, failures


def checks(expect):
    """Self-test and time zone text; v0.0.1 has neither."""
    cases = [  # host arguments, right output
        (["--selftest"], "self-test ok"),
        (["--zone", "-180", "0"], "UTC-03:00  DST off"),
        (["--zone", "0", "1"], "UTC+00:00  DST on"),
        (["--zone", "330", "0"], "UTC+05:30  DST off"),
        (["--zone", "-210", "1"], "UTC-03:30  DST on"),
    ]
    lines, failures = [], 0
    for args, right in cases:
        p = subprocess.run([HOST] + args, capture_output=True, env=ENV)
        out = p.stdout.decode().strip()
        actual = "ok" if p.returncode == 0 and out == right else "fail"
        want = "ok" if expect == "fixed" else "fail"
        match = actual == want
        failures += not match
        lines.append(f"{'ok ' if match else 'XX '} {' '.join(args):<16} actual={actual:<5} expected={want:<5} {'' if actual == 'ok' else repr(out)[:60]}")
    return lines, failures


def labels(expect):
    """Issuer in front of the name (v0.3.1); v0.0.1 never shows the issuer."""
    def key(name, issuer=None):
        return f"otpauth://totp/{name}?secret={B32}" + (f"&issuer={issuer}" if issuer is not None else "")
    cases = [  # name, key file line, right label
        ("no issuer", key("me"), "me"),
        ("empty issuer", key("me", ""), "me"),
        ("issuer", key("me", "Git"), "Git: me"),
        ("name starts with issuer", key("Git:me", "Git"), "Git:me"),
        ("the same, other case", key("git%3Ame", "GIT"), "git:me"),
        ("percent-encoded issuer", key("me", "My%20Co"), "My Co: me"),
        ("too long: cut to fit", key("a.long.account", "Issuer"), "Issuer: a.long."),
    ]
    lines, failures = [], 0
    for name, content, right in cases:
        st, out = run(content.encode() + b"\n", mode="--labels")
        actual = "ok" if st == "ok" and out == right + "\n" else "fail"
        want = "ok" if expect == "fixed" else "fail"
        match = actual == want
        failures += not match
        lines.append(f"{'ok ' if match else 'XX '} {name:<26} actual={actual:<5} expected={want:<5} {'' if actual == 'ok' else repr(out)[:60]}")
    return lines, failures


PASSWORD = "correct horse battery"   # for the encrypted test files, which hold the RFC 6238 seed
BAD_FILE, BAD_MAC = "not a valid file\n", "wrong password or damaged file\n"


def run_enc(file, password=PASSWORD, t=59):
    """Run the host binary on an encrypted key file (None: no file); returns its output, or 'crash: ...'."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "OTPAUTH_KEYS.ENC")
        if file is not None:
            open(path, "wb").write(file)
        try:
            p = subprocess.run([HOST, "--enc", path, password, str(t)], capture_output=True, env=ENV, timeout=60)
        except subprocess.TimeoutExpired:
            return "crash: hang"
    if p.returncode != 0:
        return "crash: " + next((l for l in p.stderr.decode(errors="replace").splitlines() if "Sanitizer" in l or "runtime error" in l), f"rc={p.returncode}")[:70]
    return p.stdout.decode()


def encrypted(expect):
    """OTPAUTH_KEYS.ENC: the C code against the Mac tool and against changed files; v0.0.1 has none of it."""
    with ThreadPoolExecutor(8) as pool:   # hundreds of runs of the host binary
        many = lambda files: list(pool.map(run_enc, files))
        results = []   # name, True if right, detail when wrong

        # PBKDF2-HMAC-SHA1: RFC 6070 (20 bytes or the start of them; not the 16777216 iterations one), then hashlib
        rfc6070 = [
            (b"password", b"salt", 1, "0c60c80f961f0e71f3a9b524af6012062fe037a6"),
            (b"password", b"salt", 2, "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957"),
            (b"password", b"salt", 4096, "4b007901b765489abead49d926f721d065a429c1"),
            (b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, "3d2eec4fe41c849b80c8d83662c0e44a8b291a96"),
            (b"pass\0word", b"sa\0lt", 4096, "56fa6aa75548099dcc37d7f03425e0c3"),
        ]
        others = [(b"", b"salt", 3), (b"k" * 64, b"s" * 16, 5), (b"k" * 65, b"s" * 16, 5), (bytes(range(200)), bytes(16), 1000)]
        for name, cases in (("PBKDF2: RFC 6070", rfc6070), ("PBKDF2: hashlib", [c + (hashlib.pbkdf2_hmac("sha1", *c, 20).hex(),) for c in others])):
            wrong = []
            for pw, salt, n, right in cases:
                p = subprocess.run([HOST, "--pbkdf2", pw.hex(), salt.hex(), str(n)], capture_output=True, env=ENV)
                if p.returncode != 0 or not p.stdout.decode().strip().startswith(right):
                    wrong.append(f"{n} iterations")
            results.append((name, not wrong, ", ".join(wrong)))

        # A key file with good, unsupported and unusable lines, read the same from text and from its encrypted form
        text = b"".join([URI.format(n="One", s=B32).encode() + b"\n", b"not a key\n\n", URI.format(n="Two%20%C3%A9", s=B32).encode() + b"\r\n",
                         URI.format(n="Old", s=B32).replace("SHA1", "SHA256").encode() + b"\n", URI.format(n="Last", s=B32).encode()])
        plain = run(text)[1]
        file = enc.encrypt_bytes(text, PASSWORD.encode(), 3, bytes(range(16)))
        out = run_enc(file)
        results.append(("round trip", out == plain and out.startswith("One 287082\nTwo \u00e9 287082\nOld ------\n"), repr(out)))
        results.append(("tool decrypts it back", enc.decrypt_bytes(file, PASSWORD.encode()) == text, ""))
        long = text * 40   # many key stream blocks
        results.append(("long file", run_enc(enc.encrypt_bytes(long, PASSWORD.encode(), 2)) == run(long)[1], ""))
        # The format must not drift on both sides at once: a fixed file has a fixed hash
        digest = hashlib.sha256(file).hexdigest()
        results.append(("known answer", digest == "b9962ecb14ae4f4bfe04bbadb7bd064262889e9c25f9794f7f26c01cb58d4dc7", digest))
        results.append(("empty text", run_enc(enc.encrypt_bytes(b"", PASSWORD.encode(), 2)) == "", ""))
        # Locking again frees the keys and reads them anew: the counts must not add up
        out = run(text, mode="--reread")
        results.append(("locked again: keys freed, counts reset", out == ("ok", "4 keys, 1 skipped; 4 keys, 1 skipped\n0 keys, 0 skipped\n"), repr(out)))
        results.append(("no file", run_enc(None) == "no file\n", ""))

        out = run_enc(file, "wrong password")
        results.append(("wrong password", out == BAD_MAC, repr(out)))
        out = run_enc(file, "")
        results.append(("empty password", out == BAD_MAC, repr(out)))

        # Cut anywhere: never read as a key file, never past the end of the buffer.
        # (A one-line file from here on: every case is a run of the host binary.)
        file = enc.encrypt_bytes(URI.format(n="One", s=B32).encode() + b"\n", PASSWORD.encode(), 3)
        outs = many([file[:n] for n in range(len(file))])
        wrong = [n for n, o in enumerate(outs) if o != (BAD_FILE if n < 48 else BAD_MAC)]
        results.append((f"cut at each of {len(file)} sizes", not wrong, f"sizes {wrong[:5]}: {outs[wrong[0]]!r}" if wrong else ""))
        results.append(("bytes added", set(many([file + b"\0", file + file[-20:], file + file])) == {BAD_MAC}, ""))
        results.append(("empty file", run_enc(b"") == BAD_FILE, ""))
        results.append(("larger than the limit", run_enc(enc.MAGIC + (3).to_bytes(4, "big") + bytes(enc.HEADER + enc.MAX_TEXT + enc.TAG - 11)) == BAD_FILE, ""))

        # One bit changed in every byte, field by field
        def flipped(n):
            return file[:n] + bytes([file[n] ^ (1 << n % 8)]) + file[n + 1:]
        outs = many([flipped(n) for n in range(len(file))])
        for name, first, last, right in (("signature and version", 0, 8, {BAD_FILE}), ("iterations", 8, 12, {BAD_FILE, BAD_MAC}),
                                         ("salt", 12, 28, {BAD_MAC}), ("encrypted text", 28, len(file) - 20, {BAD_MAC}),
                                         ("MAC", len(file) - 20, len(file), {BAD_MAC})):
            wrong = [n for n in range(first, last) if outs[n] not in right]
            results.append((f"bit changed: {name}", not wrong, f"bytes {wrong[:5]}: {outs[wrong[0]]!r}" if wrong else ""))
        # An iteration count that would take hours is refused, not tried
        huge = file[:8] + (enc.MAX_ITERATIONS + 1).to_bytes(4, "big") + file[12:]
        results.append(("too many iterations", set(many([huge, file[:8] + b"\xff" * 4 + file[12:], file[:8] + bytes(4) + file[12:]])) == {BAD_FILE}, ""))

    lines, failures = [], 0
    for name, right, detail in results:
        actual = "ok" if right else "fail"
        want = "ok" if expect == "fixed" else "fail"
        match = actual == want
        failures += not match
        lines.append(f"{'ok ' if match else 'XX '} {name:<34} actual={actual:<5} expected={want:<5} {'' if right else detail[:70]}")
    return lines, failures


def tool(expect):
    """tools/otpauth_enc.py from its command line; nothing here depends on the C code."""
    text = URI.format(n="One", s=B32).encode() + b"\nnot a key\n"
    good = "a password of twenty"

    def cli(args, *answers):
        """Returns (exit: None or the message, stdout)."""
        replies, out = list(answers), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                enc.main(args, ask=lambda prompt: replies.pop(0))
        except SystemExit as e:
            return str(e.code), out.getvalue()
        return None, out.getvalue()

    results = []
    with tempfile.TemporaryDirectory() as d:
        src, dst, back = (os.path.join(d, n) for n in ("OTPAUTH_KEYS", "OTPAUTH_KEYS.ENC", "back"))
        open(src, "wb").write(text)
        err, out = cli(["encrypt", src, dst, "--iterations", "2"], good, good)
        results.append(("encrypt", err is None and "1 otpauth://totp/ line(s), 1 other" in out and hashlib.sha256(open(dst, "rb").read()).hexdigest() in out, f"{err} {out}"))
        results.append(("prints no key", B32 not in out and "One" not in out, out))
        first = open(dst, "rb").read()
        err, out = cli(["encrypt", src, dst, "--iterations", "2"], good, good)
        results.append(("output exists: refused", err is not None and open(dst, "rb").read() == first, str(err)))
        err, out = cli(["encrypt", src, dst, "--iterations", "2", "--force"], good, good)
        second = open(dst, "rb").read()
        results.append(("new salt every time", err is None and first != second and first[12:28] != second[12:28], str(err)))
        err, out = cli(["verify", dst], good)
        results.append(("verify", err is None and "2 iterations" in out and B32 not in out, f"{err} {out}"))
        err, out = cli(["verify", dst], "another password!!")
        results.append(("verify, wrong password", err == "wrong password or damaged file", str(err)))
        err, out = cli(["decrypt", dst, back], good)
        results.append(("decrypt", err is None and open(back, "rb").read() == text and B32 not in out and os.stat(back).st_mode & 0o777 == 0o600, f"{err} {out}"))
        for name, answers in (("11 characters", ["elevenchars"] * 2), ("65 characters", ["x" * 65] * 2), ("not ASCII", ["senha com acentua\u00e7\u00e3o"] * 2),
                              ("control character", ["a tab\there, twenty"] * 2), ("typed differently", [good, good + "."])):
            err, out = cli(["encrypt", src, os.path.join(d, "no")], *answers)
            results.append((f"password refused: {name}", err is not None and not os.path.exists(os.path.join(d, "no")), str(err)))
        inside = os.path.join(HERE, "..", "OTPAUTH_KEYS")
        refused = [cli(a, good, good)[0] for a in (["encrypt", inside, os.path.join(d, "no")], ["encrypt", src, inside + ".ENC"],
                                                     ["verify", inside], ["decrypt", dst, os.path.join(HERE, "no")])]
        results.append(("files in the repository refused", all(r is not None and "repository" in r for r in refused)
                        and not os.path.exists(inside + ".ENC") and not os.path.exists(os.path.join(HERE, "no")), str(refused)))
        # add: one more line, typed at a prompt; same password and iterations, new salt, nothing else on disk
        before, line = open(dst, "rb").read(), URI.format(n="Two", s=B32)
        err, out = cli(["add", dst], good, "  " + line + "\n")
        after = open(dst, "rb").read()
        results.append(("add", err is None and enc.decrypt_bytes(after, good.encode()) == text + line.encode() + b"\n"
                        and after[8:12] == before[8:12] and after[12:28] != before[12:28] and "2 otpauth://totp/ line(s), 1 other" in out
                        and B32 not in out and sorted(os.listdir(d)) == ["OTPAUTH_KEYS", "OTPAUTH_KEYS.ENC", "back"], f"{err} {out}"))
        refused = [cli(["add", dst], *answers)[0] for answers in (
            ["another password!!", line], [good, line], [good, "otpauth://hotp/x?secret=" + B32], [good, "otpauth://totp/x?issuer=T"],
            [good, "otpauth://totp/x?secret=not base32!"], [good, URI.format(n="a\tb", s=B32)], [good, URI.format(n="x" * 2040, s=B32)])]
        results.append(("add: wrong password, repeated or unusable line refused", all(refused) and open(dst, "rb").read() == after, str(refused)))
        open(src, "wb").write(bytes(enc.MAX_TEXT + 1))
        results.append(("key file too large: refused", cli(["encrypt", src, os.path.join(d, "no")], good, good)[0] is not None, ""))
    limit = re.search(r"#define ENC_MAX_ITERATIONS (\d+)", open(os.path.join(HERE, "..", "totp.h")).read())
    results.append(("same iteration limit as totp.h", limit is not None and int(limit.group(1)) == enc.MAX_ITERATIONS, ""))

    lines = [f"{'ok ' if right else 'XX '} {name:<34} {'' if right else detail[:80]}" for name, right, detail in results]
    return lines, sum(not right for _, right, _ in results)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--expect", choices=("v0.0.1", "fixed"), default="fixed")
    ap.add_argument("--host", help="prebuilt binary (to run against older code)")
    a = ap.parse_args()
    if a.host:
        HOST = os.path.abspath(a.host)
    else:
        subprocess.run(["make", "-C", HERE], check=True, capture_output=True)
    total = 0
    for title, f in (("Key size matrix (RFC 6238, 4 times each)", matrix), ("Malformed lines", malformed), ("URI parameters", parameters), ("UTC footer", clock), ("Self-test and time zone", checks), ("Issuer in the label", labels),
                     ("Encrypted key file", encrypted), ("Mac tool (tools/otpauth_enc.py)", tool)):
        ls, fl = f(a.expect)
        print(f"\n{title}  [expect: {a.expect}]")
        print("\n".join(ls))
        total += fl
    print(f"\n{'ALL AS EXPECTED' if not total else str(total) + ' MISMATCH(ES) with what was expected'} (mode {a.expect})")
    sys.exit(1 if total else 0)
