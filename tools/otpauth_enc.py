#!/usr/bin/env python3
"""Encrypt an OTPAUTH_KEYS file with a password, for TOTP4PSP to open: OTPAUTH_KEYS.ENC.

    python3 tools/otpauth_enc.py encrypt OTPAUTH_KEYS OTPAUTH_KEYS.ENC [--iterations N]
    python3 tools/otpauth_enc.py verify  OTPAUTH_KEYS.ENC
    python3 tools/otpauth_enc.py decrypt OTPAUTH_KEYS.ENC OTPAUTH_KEYS
    python3 tools/otpauth_enc.py add     OTPAUTH_KEYS.ENC

add puts one more otpauth://totp/ line in an encrypted key file. It is typed or pasted at a
prompt that does not show it, and the keys are never written to disk unencrypted.

Standard library only. The password is asked for on the terminal, never taken from the
command line, and no key is ever printed: decrypt writes a file only you can read. Files
inside this repository are refused, so that real keys cannot end up in it.

The format (docs/encrypted-key-file.md):

     0  "TOTPENC" and the version byte 1       28      the text of the key file, encrypted
     8  PBKDF2 iterations, 32 bits big-endian  28 + n  HMAC-SHA1 of everything before it
    12  salt, 16 random bytes
"""
import argparse, getpass, hashlib, hmac, os, re, secrets, sys, tempfile

MAGIC = b"TOTPENC\x01"
HEADER, TAG, SALT = 28, 20, 16
MAX_TEXT = 65536
MAX_ITERATIONS = 200000  # the same as ENC_MAX_ITERATIONS in totp.h: the PSP refuses more
ITERATIONS = 43000       # about 1.9 s on a PSP-3000 with v0.4.1 (12000 took 0.53 s there); the wait at every start
NAME_MAX = 128           # the same as TOTP_NAME_MAX in totp.h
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
    # Every folder above the path is compared with the repository by identity, not by name: on a
    # volume that ignores case (macOS), "~/code/TOTP4PSP" is the same folder as "~/code/totp4psp"
    inside, p = False, os.path.realpath(path)
    while True:
        try:
            inside = inside or os.path.samefile(p, REPO)
        except OSError:  # not there yet (a file to be made), or Windows: another drive
            pass
        parent = os.path.dirname(p)
        if parent == p:
            break
        p = parent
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


def with_line(text, line):
    """`text` with the key line added at the end, or ValueError if the PSP could not use it."""
    # Read as the PSP reads it: the query starts at the first "?", it is split at "&", and the LAST
    # secret= counts; it must be Base32 of at least one byte (two characters) and the names not too long
    head, _, query = line.partition(b"?")
    params = [p.partition(b"=") for p in query.split(b"&")]
    secrets_ = [v for k, _, v in params if k == b"secret"]
    if not head.startswith(b"otpauth://totp/") or not query or not secrets_ \
            or not re.fullmatch(rb"[A-Za-z2-7]{2,}=*", secrets_[-1]):
        raise ValueError("not an otpauth://totp/ line with a Base32 secret= of at least 2 characters in it")
    if len(head) - len(b"otpauth://totp/") > NAME_MAX or any(len(v) > NAME_MAX for k, _, v in params if k == b"issuer"):
        raise ValueError(f"the name or the issuer is longer than {NAME_MAX} bytes: the PSP skips such a line")
    if any(c < 32 or c == 127 for c in line) or len(line) > 2046:  # the PSP reads lines into 2048 bytes
        raise ValueError("the line has a control character in it, or is longer than 2046 bytes")
    if line in text.splitlines():
        raise ValueError("that line is already in the file")
    text += b"" if not text or text.endswith(b"\n") else b"\n"
    if len(text) + len(line) + 1 > MAX_TEXT:
        raise ValueError(f"the key file would be larger than {MAX_TEXT} bytes")
    return text + line + b"\n"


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
    # A temporary of its own, with a name nobody can have planted, made for the owner only (mkstemp):
    # a leftover or a link under a fixed name would be written to, with whatever mode it had.
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)), prefix=".otpauth-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())  # a stick pulled out without ejecting must not keep half a file
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.remove(tmp)
        raise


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
    p = sub.add_parser("add", help="add a key line, asked for at a prompt, to an encrypted key file")
    p.add_argument("encrypted")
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
            password = ask_password(ask, new=False)
            text = decrypt_bytes(file, password)
            if a.command == "decrypt":
                write(a.keyfile, text, a.force)
                print(f"wrote {len(text)} bytes to {a.keyfile}")
            elif a.command == "add":
                # Same password and iteration count, new salt; the file is replaced whole or not at all
                text = with_line(text, ask("otpauth://totp/ line (not shown): ").strip().encode())
                file = encrypt_bytes(text, password, int.from_bytes(file[8:12], "big"))
                write(a.encrypted, file, force=True)
                summary(text, file, a.encrypted)
            else:
                summary(text, file, a.encrypted)
    except (OSError, ValueError) as e:
        sys.exit(str(e))


if __name__ == "__main__":
    main()
