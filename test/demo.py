#!/usr/bin/env python3
"""The codes the demo keys of TOTP4PSP show (hold L and R while it starts), worked out here with
Python's hashlib and hmac, not with the program's C code: to compare with the screen of a PSP.

    python3 test/demo.py            # now
    python3 test/demo.py 1234567890 # an instant, in Unix seconds

The keys use the public seed of RFC 6238 appendix B and nothing else.
"""
import hashlib, hmac, sys, time

SEED = b"1234567890" * 7  # SHA-1 takes the first 20 bytes, SHA-256 the first 32, SHA-512 all 64
# name, algorithm, seed length, digits, period: the order and the names of totp_demo() in totp.c
DEMO = [
    ("RFC test SHA1 6 digits", "sha1", 20, 6, 30),
    ("RFC test SHA1 8 digits", "sha1", 20, 8, 30),
    ("RFC test SHA256 8 digits", "sha256", 32, 8, 30),
    ("RFC test SHA512 8 digits", "sha512", 64, 8, 30),
    ("RFC test SHA1 60 s", "sha1", 20, 6, 60),
    ("RFC test SHA256 7 digits", "sha256", 32, 7, 30),
    ("RFC test SHA512 10 s", "sha512", 64, 6, 10),
]


def code(algorithm, seed_len, digits, period, at):
    mac = hmac.new(SEED[:seed_len], (at // period).to_bytes(8, "big"), getattr(hashlib, algorithm)).digest()
    offset = mac[-1] & 0xF
    return str((int.from_bytes(mac[offset:offset + 4], "big") & 0x7FFFFFFF) % 10 ** digits).zfill(digits)


def demo_codes(at):
    return [f"{name} {code(alg, n, d, p, at)}" for name, alg, n, d, p in DEMO]


if __name__ == "__main__":
    at = int(sys.argv[1]) if len(sys.argv) > 1 else int(time.time())
    print(f"UTC {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(at))}")
    for (name, _, _, digits, period), line in zip(DEMO, demo_codes(at)):
        print(f"{line[len(name) + 1:]:>{digits}}  {name}  (valid for {period - at % period} s)")
