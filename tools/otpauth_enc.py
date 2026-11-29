#!/usr/bin/env python3
"""Encrypt an OTPAUTH_KEYS file with a password, for TOTP4PSP to open: OTPAUTH_KEYS.ENC.

    python3 tools/otpauth_enc.py encrypt OTPAUTH_KEYS OTPAUTH_KEYS.ENC [--iterations N]
    python3 tools/otpauth_enc.py verify  OTPAUTH_KEYS.ENC
    python3 tools/otpauth_enc.py decrypt OTPAUTH_KEYS.ENC OTPAUTH_KEYS

Standard library only. The password is asked for on the terminal, never taken from the
command line, and no key is ever printed: decrypt writes a file only you can read. Files
inside this repository are refused, so that real keys cannot end up in it.

The format (docs/arquivo-cifrado.md):

     0  "TOTPENC" and the version byte 1       28      the text of the key file, encrypted
     8  PBKDF2 iterations, 32 bits big-endian  28 + n  HMAC-SHA1 of everything before it
    12  salt, 16 random bytes
"""
import argparse, getpass, hashlib, hmac, os, secrets, sys

MAGIC = b"TOTPENC\x01"
HEADER, TAG, SALT = 28, 20, 16
MAX_TEXT = 65536
MAX_ITERATIONS = 200000  # the same as ENC_MAX_ITERATIONS in totp.h: the PSP refuses more
ITERATIONS = 12000       # about 1.9 s on a PSP-3000 (10000 took 1.58 s there); the wait at every start
MIN_PASSWORD, MAX_PASSWORD = 12, 64  # the PSP keyboard is opened for 64 characters
REPO = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))


def mac(key, data):
    return hmac.new(key, data, hashlib.sha1).digest()


def keys(password, salt, iterations):
    """Cipher key and MAC key. One PBKDF2 block, then a label each: asking PBKDF2 for
    40 bytes would cost twice here and once for whoever only wants the MAC key."""
    mk = hashlib.pbkdf2_hmac("sha1", password, salt, iterations, 20)
    return mac(mk, b"TOTP4PSP enc"), mac(mk, b"TOTP4PSP mac")


def crypt(key, data):
    """XOR with the key stream HMAC(key, 0) | HMAC(key, 1) | ...; the same both ways."""
    stream = b"".join(mac(key, n.to_bytes(4, "big")) for n in range((len(data) + 19) // 20))
    return bytes(a ^ b for a, b in zip(data, stream))


def encrypt_bytes(text, password, iterations=ITERATIONS, salt=None):
    """A new salt for every file: with it the key is never used twice. `salt` is for tests."""
    salt = secrets.token_bytes(SALT) if salt is None else salt
    k_enc, k_mac = keys(password, salt, iterations)
    body = MAGIC + iterations.to_bytes(4, "big") + salt + crypt(k_enc, text)
    return body + mac(k_mac, body)


def decrypt_bytes(file, password):
    """The text, or ValueError: not an encrypted key file, or wrong password / changed file."""
    iterations = int.from_bytes(file[8:12], "big")
    if not (HEADER + TAG <= len(file) <= HEADER + MAX_TEXT + TAG) or file[:8] != MAGIC \
            or not 1 <= iterations <= MAX_ITERATIONS:
        raise ValueError("not a valid encrypted key file")
    k_enc, k_mac = keys(password, file[12:HEADER], iterations)
    if not hmac.compare_digest(mac(k_mac, file[:-TAG]), file[-TAG:]):
        raise ValueError("wrong password or damaged file")
    return crypt(k_enc, file[HEADER:-TAG])


def outside_repo(path):
    try:
        inside = os.path.commonpath([REPO, os.path.realpath(path)]) == REPO
    except ValueError:  # Windows: another drive, so not in here
        inside = False
    if inside:
        sys.exit(f"{path}: inside the TOTP4PSP repository; keep real key files out of it")
    return path


def ask_password(ask, new):
    password = ask("Password: ")
    if any(not 32 <= ord(c) <= 126 for c in password):
        sys.exit("the password may only have ASCII letters, digits, symbols and spaces: the PSP keyboard gives no more")
    if new:
        if not MIN_PASSWORD <= len(password) <= MAX_PASSWORD:
            sys.exit(f"the password must have {MIN_PASSWORD} to {MAX_PASSWORD} characters")
        if ask("Again: ") != password:
            sys.exit("the two passwords differ")
    return password.encode("ascii")


def summary(text, file, path):
    lines = [l for l in text.splitlines() if l.strip()]
    keys_ = sum(l.startswith(b"otpauth://totp/") for l in lines)
    print(f"{keys_} otpauth://totp/ line(s), {len(lines) - keys_} other; {len(file)} bytes, "
          f"{int.from_bytes(file[8:12], 'big')} iterations")
    print(f"SHA-256 {hashlib.sha256(file).hexdigest()}  {path}")


def write(path, data, force):
    """Whole or not at all, readable by the owner only; an existing file needs --force."""
    if os.path.exists(path) and not force:
        sys.exit(f"{path}: exists (--force to replace it)")
    tmp = path + ".tmp"
    with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as f:
        f.write(data)
    os.replace(tmp, path)


def main(argv=None, ask=getpass.getpass):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("encrypt", help="key file -> encrypted key file")
    p.add_argument("keyfile"), p.add_argument("encrypted")
    p.add_argument("--iterations", type=int, default=ITERATIONS)
    p.add_argument("--force", action="store_true", help="replace the output file")
    p = sub.add_parser("verify", help="check the password, print the size and the SHA-256")
    p.add_argument("encrypted")
    p = sub.add_parser("decrypt", help="encrypted key file -> key file")
    p.add_argument("encrypted"), p.add_argument("keyfile")
    p.add_argument("--force", action="store_true", help="replace the output file")
    a = ap.parse_args(argv)

    try:
        if a.command == "encrypt":
            if not 1 <= a.iterations <= MAX_ITERATIONS:
                sys.exit(f"--iterations must be 1 to {MAX_ITERATIONS}")
            text = open(outside_repo(a.keyfile), "rb").read()
            if len(text) > MAX_TEXT:
                sys.exit(f"{a.keyfile}: larger than {MAX_TEXT} bytes")
            outside_repo(a.encrypted)
            file = encrypt_bytes(text, ask_password(ask, new=True), a.iterations)
            write(a.encrypted, file, a.force)
            summary(text, file, a.encrypted)
        else:
            file = open(outside_repo(a.encrypted), "rb").read()
            if a.command == "decrypt":
                outside_repo(a.keyfile)
            text = decrypt_bytes(file, ask_password(ask, new=False))
            if a.command == "decrypt":
                write(a.keyfile, text, a.force)
                print(f"wrote {len(text)} bytes to {a.keyfile}")
            else:
                summary(text, file, a.encrypted)
    except (OSError, ValueError) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
