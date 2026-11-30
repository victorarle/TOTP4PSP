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
    return "ok", p.stdout.decode(errors="replace")  # a byte that is not UTF-8 is a wrong output, not a crash of the test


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
        ("MD5", line(["algorithm=MD5", "digits=6", "period=30"]), "P ------\n", "fail"),
        ("9 digits", line(["algorithm=SHA1", "digits=9", "period=30"]), "P ------\n", "fail"),
        ("digits=262", line(["algorithm=SHA1", "digits=262", "period=30"]), "P ------\n", "fail"),
        # Names go to the font code, which reads UTF-8: a sequence that is cut off or not well formed is a "?"
        ("UTF-8 cut at the end", URI.format(n="conta%C3", s=B32).encode() + b"\n", "conta? 287082\n", "fail"),
        ("UTF-8 not well formed", URI.format(n="a%FFb%80c%E2%82", s=B32).encode() + b"\n", "a?b?c?? 287082\n", "fail"),
        ("UTF-8 of 3 bytes kept", URI.format(n="%E2%82%AC", s=B32).encode() + b"\n", "\u20ac 287082\n", "fail"),
        # A name or an issuer over TOTP_NAME_MAX (128) bytes: the line is skipped
        ("name of 128 bytes", URI.format(n="x" * 128, s=B32).encode() + b"\n", "x" * 128 + " 287082\n", "fail"),
        ("name of 129 bytes", URI.format(n="x" * 129, s=B32).encode() + b"\n", "", "fail"),
        ("name of 129 after decoding", URI.format(n="%78" * 129, s=B32).encode() + b"\n", "", "fail"),
        ("issuer of 129 bytes", line(["algorithm=SHA1", "digits=6", "period=30", "issuer=" + "y" * 129]), "", "fail"),
        # A number with something after it is not that number (it was read as 8 before v0.5.1)
        ("digits=8x", line(["algorithm=SHA1", "digits=8x", "period=30"]), "P ------\n", "fail"),
        ("period=30x", line(["algorithm=SHA1", "digits=6", "period=30x"]), "P ------\n", "fail"),
        ("digits empty", line(["algorithm=SHA1", "digits=", "period=30"]), "P ------\n", "fail"),
        ("period=0", line(["algorithm=SHA1", "digits=6", "period=0"]), "P ------\n", "fail"),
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
        (59, "UTC 1970-01-01 00:00:59"),
        (60, "UTC 1970-01-01 00:01:00"),
        (1111111109, "UTC 2005-03-18 01:58:29"),
        (2000000000, "UTC 2033-05-18 03:33:20"),
        (4102444800, "UTC 2100-01-01 00:00:00"),  # past 2038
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
        (["--selftest"], "self-test ok, 16 codes"),  # the count is the point: a loop cut short prints less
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


def demo(expect):
    """The demo keys: the C code against test/demo.py, which does not use it. v0.0.1 has no demo mode."""
    import demo as py
    instants = [59, 1111111109, 1234567890, 2000000000, 4102444800, 1764450000, 1764450029, 1764450030]
    lines, failures = [], 0
    want = "ok" if expect == "fixed" else "fail"
    for t in instants:
        p = subprocess.run([HOST, "--demo", str(t)], capture_output=True, env=ENV)
        out = p.stdout.decode().splitlines() if p.returncode == 0 else ["crash"]
        actual = "ok" if out == py.demo_codes(t) else "fail"
        match = actual == want
        failures += not match
        lines.append(f"{'ok ' if match else 'XX '} demo keys at t={t:<11} actual={actual:<5} expected={want:<5} {'' if actual == 'ok' else repr(out)[:60]}")
    return lines, failures


def consistency(expect):
    """The version is the same in main.c, in the Makefile (the title of the EBOOT) and in the EBOOT.PBP the
    README says is in the repository, which is the file whose SHA-256 it gives. Does not depend on the build."""
    root = os.path.join(HERE, "..")
    read = lambda f: open(os.path.join(root, f), "rb").read()
    main = re.search(rb'#define VERSION "([0-9.]+)"', read("main.c"))
    title = re.search(rb"PSP_EBOOT_TITLE = TOTP 4 PSP v([0-9.]+)", read("Makefile"))
    status = re.search(rb"The `EBOOT.PBP` in this repository is v([0-9.]+) \(SHA-256 `([0-9a-f]{64})`\)", read("README.md"))
    eboot = read("EBOOT.PBP")
    results = [
        ("VERSION in main.c = title in the Makefile", bool(main and title and main.group(1) == title.group(1)), f"{main and main.group(1)} / {title and title.group(1)}"),
        ("README gives the SHA-256 of EBOOT.PBP", bool(status and status.group(2).decode() == hashlib.sha256(eboot).hexdigest()), ""),
        ("README version = the title inside EBOOT.PBP", bool(status and b"TOTP 4 PSP v" + status.group(1) in eboot), f"README says v{status and status.group(1).decode()}"),
    ]
    lines = [f"{'ok ' if ok else 'XX '} {name:<44} {'' if ok else detail[:70]}" for name, ok, detail in results]
    return lines, sum(not ok for _, ok, _ in results)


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

        # A key file with SHA1, SHA256 and unusable lines, read the same from text and from its encrypted form
        text = b"".join([URI.format(n="One", s=B32).encode() + b"\n", b"not a key\n\n", URI.format(n="Two%20%C3%A9", s=B32).encode() + b"\r\n",
                         URI.format(n="Old", s=B32).replace("SHA1", "SHA256").encode() + b"\n", URI.format(n="Last", s=B32).encode()])
        plain = run(text)[1]
        file = enc.encrypt_bytes(text, PASSWORD.encode(), 3, bytes(range(16)))
        out = run_enc(file)
        results.append(("round trip", out == plain and out.startswith("One 287082\nTwo \u00e9 287082\nOld 247374\n"), repr(out)))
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
        # A line that the tool takes is a line that the PSP reads, and the other way for these: the forms in
        # which the two used to disagree (no "?", a second "?", a second secret=, one character)
        takes = lambda s: not cli(["add", dst], good, s)[0]
        wrong, taken = [], 0
        for s, ok in ((f"otpauth://totp/x?secret={B32}", True), (f"otpauth://totp/x&secret={B32}", False), (f"otpauth://totp/a?b?secret={B32}", False),
                      (f"otpauth://totp/x?secret={B32}&secret=!!!", False), (f"otpauth://totp/x?secret=A", False),
                      (f"otpauth://totp/x?secret=!!&secret={B32}", True), (f"otpauth://totp/{'n' * 129}?secret={B32}", False),
                      (f"otpauth://totp/x?issuer={'i' * 129}&secret={B32}", False), (f"otpauth://totp/{'n' * 128}?secret={B32}", True)):
            if takes(s) != ok:
                wrong.append(s[:40])
            elif ok:  # taken: the C code must read exactly one more key (One and Two were there)
                taken += 1
                if len(run(enc.decrypt_bytes(open(dst, "rb").read(), good.encode()))[1].splitlines()) != 2 + taken:
                    wrong.append("C reads another number of keys after " + s[:30])
        results.append(("add takes what the PSP reads, and no more", not wrong, str(wrong)))
        # The temporary is its own file: one left behind under the old fixed name is neither used nor changed
        leftover = dst + ".tmp"
        open(leftover, "wb").write(b"old")
        os.chmod(leftover, 0o644)
        cli(["decrypt", dst, back, "--force"], good)
        results.append(("temporary: a leftover .tmp is not used", open(leftover, "rb").read() == b"old" and os.stat(leftover).st_mode & 0o777 == 0o644
                        and os.stat(back).st_mode & 0o777 == 0o600 and not [n for n in os.listdir(d) if n.startswith(".otpauth-")], ""))
        os.remove(leftover)
        # The repository named in other letters (a volume that ignores case) is still the repository
        swapped = os.path.join(HERE, "..").replace("totp4psp", "TOTP4PSP", 1)
        if os.path.samefile(os.path.join(HERE, ".."), swapped) if os.path.exists(swapped) else False:
            results.append(("repository in other letters refused", "repository" in str(cli(["decrypt", dst, os.path.join(swapped, "no")], good)[0]), ""))
        open(src, "wb").write(bytes(enc.MAX_TEXT + 1))
        results.append(("key file too large: refused", cli(["encrypt", src, os.path.join(d, "no")], good, good)[0] is not None, ""))
    limit = re.search(r"#define ENC_MAX_ITERATIONS (\d+)", open(os.path.join(HERE, "..", "totp.h")).read())
    results.append(("same iteration limit as totp.h", limit is not None and int(limit.group(1)) == enc.MAX_ITERATIONS, ""))

    lines = [f"{'ok ' if right else 'XX '} {name:<34} {'' if right else detail[:80]}" for name, right, detail in results]
    return lines, sum(not right for _, right, _ in results)


def ref(key, t, alg="sha1", digits=6, period=30):
    """RFC 6238 in Python for any algorithm, number of digits and time step."""
    h = hmac.new(key, struct.pack(">Q", t // period), alg).digest()
    o = h[-1] & 0x0F
    return str((struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 10**digits).zfill(digits)


def host(args):
    """Output of the host binary for these arguments, or 'crash: ...'."""
    p = subprocess.run([HOST] + list(args), capture_output=True, env=ENV)
    if p.returncode != 0:
        return "crash: " + next((l for l in p.stderr.decode(errors="replace").splitlines() if "Sanitizer" in l or "runtime error" in l), f"rc={p.returncode}")[:70]
    return p.stdout.decode().strip()


def summary(results, expect):
    """Shared by the two groups below, which v0.0.1 has nothing of: result = (name, True if right, detail when wrong)."""
    lines, failures = [], 0
    for name, right, detail in results:
        actual = "ok" if right else "fail"
        want = "ok" if expect == "fixed" else "fail"
        match = actual == want
        failures += not match
        lines.append(f"{'ok ' if match else 'XX '} {name:<44} actual={actual:<5} expected={want:<5} {'' if right else detail[:70]}")
    return lines, failures


def sha2(expect):
    """sha2.c against its standards' examples and, at sizes around every block and padding edge, against hashlib."""
    abc = {  # FIPS 180-4 example "abc"
        256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        512: "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    }
    jefe = {  # RFC 4231 test case 2
        256: "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
        512: "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
    }
    data = lambda n, k=7: bytes((i * k + 3) % 256 for i in range(n))
    sizes = sorted({0, 1, 1000} | {e + d for e in (56, 64, 112, 120, 128, 192, 240, 248, 256) for d in (-1, 0, 1)})
    keys = (0, 1, 20, 32, 63, 64, 65, 127, 128, 129, 131, 200)   # around a block of each hash; longer keys are hashed
    results = []
    with ThreadPoolExecutor(8) as pool:
        for bits in (256, 512):
            alg = f"sha{bits}"
            out = host(["--sha", str(bits), b"a".hex(), b"bc".hex()])
            results.append((f"SHA-{bits}: FIPS 180-4 \"abc\"", out == abc[bits], out))
            # The message in two parts, cut at a third, at its start and at its end
            cases = [(data(n)[:cut], data(n)[cut:]) for n in sizes for cut in {n // 3, 0, n}]
            outs = list(pool.map(lambda c: host(["--sha", str(bits), c[0].hex(), c[1].hex()]), cases))
            wrong = [f"{len(a)}+{len(b)}" for (a, b), o in zip(cases, outs) if o != hashlib.new(alg, a + b).hexdigest()]
            results.append((f"SHA-{bits}: {len(cases)} messages against hashlib", not wrong, "sizes " + ", ".join(wrong[:6])))

            out = host(["--hmac", str(bits), b"Jefe".hex(), b"what do ya want for nothing?".hex()])
            results.append((f"HMAC-SHA-{bits}: RFC 4231 case 2", out == jefe[bits], out))
            cases = [(data(k, 11), data(m)) for k in keys for m in (0, 8, 50, 152)]
            outs = list(pool.map(lambda c: host(["--hmac", str(bits), c[0].hex(), c[1].hex()]), cases))
            wrong = [f"key {len(k)}, message {len(m)}" for (k, m), o in zip(cases, outs) if o != hmac.new(k, m, alg).hexdigest()]
            results.append((f"HMAC-SHA-{bits}: {len(cases)} keys and messages against hmac", not wrong, "; ".join(wrong[:3])))
    return summary(results, expect)


def algorithms(expect):
    """SHA1, SHA256 and SHA512 with 6 to 8 digits and the key's own period; everything else stays as dashes."""
    b32 = lambda k: base64.b32encode(k).decode().rstrip("=")
    seeds = {"SHA1": RFC, "SHA256": (RFC * 2)[:32], "SHA512": (RFC * 4)[:64]}   # RFC 6238 appendix B
    def line(name, key, *params):
        return "otpauth://totp/" + name + "?" + "&".join(list(params) + ["secret=" + b32(key)]) + "\n"
    results = []

    # RFC 6238 appendix B, the whole table
    table = {
        59: ("94287082", "46119246", "90693936"), 1111111109: ("07081804", "68084774", "25091201"),
        1111111111: ("14050471", "67062674", "99943326"), 1234567890: ("89005924", "91819424", "93441116"),
        2000000000: ("69279037", "90698825", "38618901"), 20000000000: ("65353130", "77737706", "47863826"),
    }
    file = "".join(line(a, seeds[a], "algorithm=" + a, "digits=8", "period=30") for a in seeds).encode()
    wrong = []
    for t, codes in table.items():
        st, out = run(file, t)
        if st != "ok" or out != "".join(f"{a} {c}\n" for a, c in zip(seeds, codes)):
            wrong.append(f"t={t}: {st} {out!r}")
    results.append((f"RFC 6238 appendix B: {3 * len(table)} codes", not wrong, "; ".join(wrong)))

    # Every combination, with the appendix B seeds, a key shorter than any hash and one longer than any block.
    # 47 is a period nobody uses; 1 and 255 are the ends of what is accepted.
    combos = [(a, d, p, k) for a in seeds for d in (6, 7, 8) for p in (30, 60, 47, 1, 255) for k in (seeds[a], RFC[:10], (RFC * 7)[:130])]
    file = "".join(line(f"{a}-{d}-{p}-{len(k)}", k, f"algorithm={a}", f"digits={d}", f"period={p}") for a, d, p, k in combos).encode()
    times = (0, 29, 30, 46, 47, 59, 60, 254, 255, 1111111109, 1234567890, 2000000000, 2**32 - 1, 2**32, 20000000000)
    wrong = {}
    for t in times:
        st, out = run(file, t)
        got = out.splitlines() if st == "ok" else [st] * len(combos)
        for (a, d, p, k), l in zip(combos, got + [""] * (len(combos) - len(got))):
            if l != f"{a}-{d}-{p}-{len(k)} {ref(k, t, a.lower(), d, p)}":
                wrong.setdefault((a, d, p), f"t={t} {l!r}")
    for a in seeds:
        bad = {k: v for k, v in wrong.items() if k[0] == a}
        results.append((f"{a}: 6, 7, 8 digits x periods 30, 60, 47, 1, 255", not bad, "; ".join(f"{d} digits, {p} s: {v}" for (_, d, p), v in list(bad.items())[:2])))
    for d in (6, 7, 8):
        results.append((f"{d} digits, every algorithm and period", not any(k[1] == d for k in wrong), ""))
    for p in (30, 60, 47, 1, 255):
        results.append((f"period {p}, every algorithm and length", not any(k[2] == p for k in wrong), ""))

    # Each of these alone; the reference above was told the same thing in other words
    zeros = next(t for t in range(0, 10**7, 30) if ref(RFC, t, "sha1", 7).startswith("00"))
    singles = [
        ("7 digits with leading zeros", line("P", RFC, "digits=7"), zeros, ref(RFC, zeros, "sha1", 7)),
        ("no algorithm, 8 digits: SHA1", line("P", RFC, "digits=8"), 59, "94287082"),
        ("lowercase sha256", line("P", seeds["SHA256"], "algorithm=sha256", "digits=8"), 59, "46119246"),
        ("mixed case Sha512, no period: 30 s", line("P", seeds["SHA512"], "algorithm=Sha512", "digits=8"), 59, "90693936"),
        ("SHA256, no digits: 6", line("P", seeds["SHA256"], "algorithm=SHA256"), 59, "119246"),
        ("period 60: second 59 is still step 0", line("P", RFC, "period=60"), 59, ref(RFC, 0)),
        ("period 60: second 60 is step 1", line("P", RFC, "period=60"), 60, ref(RFC, 30)),
        ("SHA1, 6 digits, 30 s as before", line("P", RFC, "algorithm=SHA1", "digits=6", "period=30"), 59, "287082"),
    ]
    for name, text, t, code in singles:
        st, out = run(text.encode(), t)
        results.append((name, st == "ok" and out == f"P {code}\n", f"{st} {out!r}, right is {code}"))

    # The same parameters out of an encrypted key file, which goes through the same line reader
    text = line("Enc", seeds["SHA256"], "algorithm=SHA256", "digits=8", "period=60").encode()
    out = run_enc(enc.encrypt_bytes(text, PASSWORD.encode(), 2), t=1234567890)
    right = "Enc " + ref(seeds["SHA256"], 1234567890, "sha256", 8, 60) + "\n"
    results.append(("encrypted key file: SHA256, 8 digits, 60 s", out == right, f"{out!r}, right is {right!r}"))

    # Not supported: dashes, never a code that looks right
    for param in ("digits=9", "digits=5", "digits=0", "digits=262", "digits=-8", "digits=", "period=0", "period=256", "period=300", "period=-30", "period=",
                  "algorithm=MD5", "algorithm=SHA384", "algorithm=SHA-256", "algorithm=SHA2565", "algorithm=SHA", "algorithm=", "algorithm=HMAC-SHA1"):
        st, out = run(line("P", RFC, param).encode(), 59)
        results.append((f"dashes: {param}", st == "ok" and out == "P ------\n", f"{st} {out!r}"))
    return summary(results, expect)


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
                     ("Encrypted key file", encrypted), ("Mac tool (tools/otpauth_enc.py)", tool),
                     ("SHA-256, SHA-512 and HMAC (sha2.c)", sha2), ("Algorithms, digits and periods", algorithms),
                     ("Demo keys (against test/demo.py)", demo), ("Version, EBOOT and README agree", consistency)):
        ls, fl = f(a.expect)
        print(f"\n{title}  [expect: {a.expect}]")
        print("\n".join(ls))
        total += fl
    print(f"\n{'ALL AS EXPECTED' if not total else str(total) + ' MISMATCH(ES) with what was expected'} (mode {a.expect})")
    sys.exit(1 if total else 0)
