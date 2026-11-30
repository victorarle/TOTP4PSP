#!/usr/bin/env python3
"""Plant one mutation at a time in sha2.c / totp.c, and see that the host tests notice.

    python3 test/mutate.py            # all of them, about 10 minutes
    python3 test/mutate.py hmac       # the ones whose name has "hmac" in it

The mutations are made in a copy of the sources in a temporary directory, never in the working tree:
nothing is left behind if this is stopped. Each one is a small change of the kind a slip makes (an
off-by-one, a wrong constant, a check taken out); a mutation that no test group notices is a hole in
the tests, and the exit status says so. Each old text must occur exactly once in its file, so that a
reformatted line stops the script instead of silently mutating nothing.

Of the groups, the self-test (what runs on a PSP at start) always runs; of the rest, the first that
notices is enough, which is why "caught by" lists no more than two.
"""
import os, shutil, subprocess, sys, tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

M = [  # name, file, old text, new text
    ("paddedByte: no 0x80", "sha2.c", "if (p == len) return 0x80;", "if (p == len) return 0x00;"),
    ("paddedByte: length in bytes", "sha2.c", "(uint64_t)len * 8 >>", "(uint64_t)len * 1 >>"),
    ("paddedByte: b from its start", "sha2.c", "return b[p - alen];", "return b[p - alen ? p - alen - 1 : 0];"),
    ("sha256: one block short at 56", "sha2.c", "(alen + blen + 8) / 64 + 1", "(alen + blen + 7) / 64 + 1"),
    ("sha256: sigma0 rotation", "sha2.c", "ROR32(w[i - 15], 7)", "ROR32(w[i - 15], 8)"),
    ("sha256: last constant", "sha2.c", "0xc67178f2,", "0xc67178f3,"),
    ("sha256: e = t1", "sha2.c", "            s[4] += t1;\n            s[0] = t1 + t2;\n        }\n        for (i = 0; i < 8; i++) h[i] += s[i];\n        wipe(w, sizeof(w));\n        wipe(s, sizeof(s));\n    }\n    for (i = 0; i < 32",
     "            s[4] = t1;\n            s[0] = t1 + t2;\n        }\n        for (i = 0; i < 8; i++) h[i] += s[i];\n        wipe(w, sizeof(w));\n        wipe(s, sizeof(s));\n    }\n    for (i = 0; i < 32"),
    ("sha512: one block short at 112", "sha2.c", "(alen + blen + 16) / 128 + 1", "(alen + blen + 15) / 128 + 1"),
    ("sha512: Sigma0 rotation", "sha2.c", "ROR64(s[0], 28)", "ROR64(s[0], 29)"),
    ("sha512: last constant", "sha2.c", "0x6c44198c4a475817ULL,", "0x6c44198c4a475816ULL,"),
    ("sha512: output byte order", "sha2.c", "56 - 8 * (i % 8)", "8 * (i % 8)"),
    ("hmac: key of one block hashed", "sha2.c", "if (keyLen > block)", "if (keyLen >= block)"),
    ("hmac: outer pad", "sha2.c", "k[i] ^ 0x5c", "k[i] ^ 0x5d"),
    ("hmac: inner hash of the message only", "sha2.c", "hash(pad, block, msg, msgLen, inner);", "hash(pad, 0, msg, msgLen, inner);"),
    ("hmac_sha256: block of 128", "sha2.c", "hmac(sha256, 64, 32,", "hmac(sha256, 128, 32,"),
    ("hmac_sha512: block of 64", "sha2.c", "hmac(sha512, 128, 64,", "hmac(sha512, 64, 64,"),
    ("hashSize: SHA256 taken as SHA1", "totp.c", 'if (strcasecmp(a, "SHA256") == 0) return 32;', 'if (strcasecmp(a, "SHA256") == 0) return 20;'),
    ("hashSize: SHA512 taken as SHA256", "totp.c", 'if (strcasecmp(a, "SHA512") == 0) return 64;', 'if (strcasecmp(a, "SHA512") == 0) return 32;'),
    ("hashSize: case-sensitive", "totp.c", 'if (strcasecmp(a, "SHA256") == 0)', 'if (strcmp(a, "SHA256") == 0)'),
    ("hashSize: unknown taken as SHA1", "totp.c", "    return 0;\n}\n\n// Last `digits`", "    return 20;\n}\n\n// Last `digits`"),
    ("mod_hotp: 7 digits as 6", "totp.c", "while (digits-- > 6) m *= 10;", "while (digits-- > 7) m *= 10;"),
    ("calcToken: offset from byte 19", "totp.c", "output[outLen-1] & 0xf", "output[19] & 0xf"),
    ("calcToken: sign bit kept", "totp.c", "(output[offset] & 0x7f) << 24", "(output[offset] & 0xff) << 24"),
    ("calcToken: counter of 32 bits", "totp.c", "text[i] = (counter & 0xff);", "text[i] = i < 4 ? 0 : (counter & 0xff);"),
    ("calcToken: SHA1 message of 7 bytes", "totp.c", "hmacRun(&h, text, 8, NULL, 0, output);", "hmacRun(&h, text, 7, NULL, 0, output);"),
    ("calcToken: SHA1 key one byte short", "totp.c", "hmacKey(&h, secret, key->secret_len);", "hmacKey(&h, secret, key->secret_len - 1);"),
    ("totp_supported: 9 digits", "totp.c", "key->digits <= TOTP_MAX_DIGITS", "key->digits <= TOTP_MAX_DIGITS + 1"),
    ("totp_supported: 5 digits", "totp.c", "key->digits >= DEFAULT_DIGITS", "key->digits >= DEFAULT_DIGITS - 1"),
    ("totp_supported: period 0", "totp.c", "        && key->period != 0;", "        ;"),
    ("totp_at: always 30 s", "totp.c", "(uint64_t)now / key->period)", "(uint64_t)now / 30)"),
    ("totp_at: time of 32 bits", "totp.c", "(uint64_t)now / key->period)", "(uint32_t)now / key->period)"),
    ("totp_at: no leading zeros", "totp.c", '"%0*lu"', '"%*lu"'),
    ("totp_at: always 6 digits", "totp.c", '"%0*lu", key->digits,', '"%0*lu", 6,'),
    ("totp_selftest: SHA512 skipped", "totp.c", "i < sizeof(set) / sizeof(set[0]); i++", "i < sizeof(set) / sizeof(set[0]) - 1; i++"),
    ("totp_selftest: count not checked", "totp.c", "return checked == TOTP_SELFTEST_CODES ? (int)checked : 0;", "return 1;"),
    ("parseByte: 8x is 8", "totp.c", "(end == value || *end != '\\0' || v < 1", "(end == value || v < 1"),
    ("totp_demo: SHA256 key of 20 bytes", "totp.c", '"SHA256", 32, 8, 30}', '"SHA256", 20, 8, 30}'),
    ("cleanUtf8: lead of 3 bytes taken for 2", "totp.c", "(*p >= 0xE0 && *p <= 0xEF) ? 2 : -1", "(*p >= 0xE0 && *p <= 0xEF) ? 1 : -1"),
    ("cleanUtf8: a cut-off sequence kept", "totp.c", "if (need < 0 || i <= need)", "if (need < 0)"),
    ("name limit: one more byte", "totp.c", "strlen(key->name) > TOTP_NAME_MAX ||", "strlen(key->name) > TOTP_NAME_MAX + 1 ||"),
    ("issuer not limited", "totp.c", "(key->issuer != NULL && strlen(key->issuer) > TOTP_NAME_MAX)", "0"),
    ("totp_clock: seconds left again", "totp.c", 'snprintf(out, size, "UTC %s", stamp);', 'snprintf(out, size, "UTC %s  1 s", stamp);'),
]


def main():
    sys.path.insert(0, ROOT)
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    work = tempfile.mkdtemp(prefix="totp4psp-mutate-")
    try:
        for f in ("totp.c", "totp.h", "sha2.c", "sha2.h"):
            shutil.copy(os.path.join(ROOT, f), work)
        for d, skip in (("base32", ()), ("tools", ("__pycache__",)), ("test", ("host", "host.dSYM", "__pycache__")),
                        (os.path.join("hmac-sha1", "src"), ())):
            shutil.copytree(os.path.join(ROOT, d), os.path.join(work, d), ignore=shutil.ignore_patterns(*skip))
        sys.path.insert(0, os.path.join(work, "test"))
        import run  # the copy's, and so is the host binary it builds and runs

        groups = (("algorithms", run.algorithms), ("sha2", run.sha2), ("params", run.parameters), ("matrix", run.matrix),
                  ("demo", run.demo), ("clock", run.clock))

        def check():
            if subprocess.run(["make", "-C", os.path.join(work, "test")], capture_output=True).returncode != 0:
                return None
            caught = ["selftest"] if run.checks("fixed")[1] else []
            for name, f in groups:
                try:
                    if f("fixed")[1]:
                        return caught + [name]
                except Exception:  # a test that cannot even read the output has noticed too
                    return caught + [name + " (error)"]
            return caught

        base = check()
        print("unchanged:", "does not build" if base is None else base or "all groups pass")
        assert base == [], "the tests must pass before anything is mutated"
        missed = invalid = ran = 0
        for name, file, old, new in M:
            if only not in name:
                continue
            path = os.path.join(work, file)
            original = open(path).read()
            assert original.count(old) == 1, f"{name}: the text to mutate is not in {file} exactly once"
            open(path, "w").write(original.replace(old, new))
            os.utime(path, None)
            try:
                caught = check()
            finally:
                open(path, "w").write(original)
                os.utime(path, None)
            ran += 1
            if caught is None:
                invalid += 1
                print(f"INVALID  {name:<42} does not build", flush=True)
                continue
            missed += not caught
            print(f"{'caught' if caught else 'MISSED'}  {name:<42} {', '.join(caught)}", flush=True)
        assert check() == [], "the copy was not restored"
        print(f"{ran} mutations, {missed} missed, {invalid} invalid")
        return 1 if missed or invalid or not ran else 0
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
