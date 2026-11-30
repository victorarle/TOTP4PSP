# Changelog

Every version of this fork, newest first, down to the original v0.0.1 by Arthur Leung. Each release commits its `EBOOT.PBP`; the SHA-256 given is that file at the tag (`git show <tag>:EBOOT.PBP | shasum -a 256`). Releases v0.1.0 to v0.5.1 were built with the PSPDEV toolchain listed under [Building from source](README.md#building-from-source).

"Tested on a PSP" means a PSP-3000 with custom firmware, with real accounts checked against a phone authenticator. Unless a section says otherwise, the binary at the tag is the one that was tested.

## v0.5.1 (2026-11-29)

`EBOOT.PBP` SHA-256 `fd3609cf4783282016c1f65801c233b395741a399fe1329c93bc4fde162aeb94`

- **Demo mode.** Holding L and R while the program starts lists seven made-up keys on the public RFC 6238 seed, one of each kind (SHA1 with 6 and 8 digits, SHA256 with 7 and 8, SHA512 with 6 and 8; periods of 10, 30 and 60 s), and reads no key file. `python3 test/demo.py` prints the codes they must give, computed with Python's `hashlib` and `hmac` only.
- **Cleaner memory.** Locking (Triangle, sleep) and leaving with HOME now also wipe the working memory of the code computation: the HMAC-SHA1 of the codes uses the program's own zeroing HMAC instead of the submodule's `hmac_sha1.c`, `sha2.c` zeroes its state, the last line buffer is zeroed, the account names, issuers and labels are zeroed before they are freed, and 4 KB of stack below the caller are cleared. Decrypted text no longer goes through a `stdio` buffer that is freed without being zeroed.
- **Stricter key file.** A number must be the whole value: `digits=8x` and `period=30x` now give `------` instead of 8 and 30. A line whose name or issuer is over 128 bytes is skipped and counted; a byte that is not well-formed UTF-8 shows as `?`.
- **Short periods.** The ring and the next code turn amber in the last 5 seconds, or in the last third of the period if that is shorter. Moving to a key with another period uses that key's period at once.
- **Tool.** `tools/otpauth_enc.py` writes its temporary file with `mkstemp` and `fsync`, refuses paths inside the repository by file identity, and `add` reads a line the way the PSP does.
- **README.** The "Quick" way to remove the plain key file now warns that macOS Finder moves a deleted file into `.Trashes` on the memory stick itself.
- **Tests.** `test/mutate.py` plants 42 small mistakes in `sha2.c` and `totp.c` and reports any that no test catches. The host tests check that the version in `main.c`, the `Makefile`, the `EBOOT.PBP` and the README agree. GitHub also builds the program for the PSP; a warning fails the check, a different hash only warns (the Linux toolchain does not produce the macOS bytes).
- These changes come from an independent security review of v0.5.0; what it found and what is left is in section 12 of [docs/encrypted-key-file.md](docs/encrypted-key-file.md).

Tested on a PSP (2026-11-29): the demo mode lists its seven keys; Triangle locks the keys and the password opens them again; leaving with HOME and starting again works.

## v0.5.0 (2026-11-29)

`EBOOT.PBP` SHA-256 `877bdd52edbf4a5e63d24c48f774c91102d3e1032df3c62f2caa11ab1115393b`

- **More kinds of keys.** `algorithm=SHA256` and `SHA512`, `digits=7` and `8`, and periods from 1 to 255 s. Each key counts down by its own period. Codes of 7 and 8 digits show as `1234 567` and `1234 5678`. SHA-256, SHA-512 and their HMAC are in `sha2.c`, written for this program. Anything else still shows `------`.
- The self-test at start also covers SHA256 and SHA512 (the full RFC 6238 appendix B table).
- Host tests: `sha2.c` against FIPS 180-4, RFC 4231 and Python's `hashlib`/`hmac`; every algorithm with 6, 7 and 8 digits and several periods, also from an encrypted key file.

Tested on a PSP (2026-11-29): the self-test passes and the accounts, all SHA1 with 6 digits and 30 s, still match. The new kinds of key were checked on the host and in PPSSPP only; v0.5.1's demo mode later showed them on a PSP.

## v0.4.1 (2026-11-29)

`EBOOT.PBP` SHA-256 `030475045358f7e3907f809b57089c9099ec9799be34ad7b57f78b74fb3e2393`

- **Lock again.** With an encrypted key file, Triangle locks the keys, and so does the PSP going to sleep (power callback, or a clock jump of more than 3 s between frames). The keys are wiped and the password is asked for again.
- **Plain file warning.** While `OTPAUTH_KEYS` is still next to `OTPAUTH_KEYS.ENC`, the footer says "plain key file present" in amber.
- **Faster password check.** SHA-1 is compiled with `-O2` and the CPU runs at 333 MHz during the key derivation: 3.6 times faster than v0.4.0. The default of the tool went from 12000 to 43000 iterations, the same wait. The wrong-password screen shows the clock with the time taken.
- **`otpauth_enc.py add`** adds one account to an encrypted key file without writing a plain copy to disk.
- The host tests run on GitHub on every push.

Tested on a PSP (2026-11-29): Triangle and sleep lock the keys again, the warning shows, the codes match, and a wrong password showed `12000 iterations, 0.53 s at 334 MHz` (v0.4.0: 1.9 s).

## v0.4.0 (2026-11-29)

`EBOOT.PBP` SHA-256 `db16d04b431c8f534cd3450f0ef6f0eac5e1b8f276b91b840a0ac41706fcca5b`

- **Encrypted key file.** `OTPAUTH_KEYS.ENC`, made on a computer with `tools/otpauth_enc.py` (Python standard library only), is opened with a password typed on the PSP's on-screen keyboard. PBKDF2-HMAC-SHA1, an HMAC-SHA1 key stream in counter mode, and an HMAC-SHA1 over the whole file checked before anything is decrypted. When the file exists, the program reads it and nothing else. Design: [docs/encrypted-key-file.md](docs/encrypted-key-file.md).
- Host tests: PBKDF2 against RFC 6070, files made by the tool read back by the C code, wrong passwords, every truncation and every flipped bit.
- `ENC=1 sh test/preview.sh` shows the locked and unlocking screens in PPSSPP.

Tested on a PSP (2026-11-29), in a build that differs from the tagged one only in the version number: the keyboard opens, a wrong password is refused, the right one brings up the same codes; 10000 iterations took 1.58 s.

## v0.3.2 (2026-11-29)

`EBOOT.PBP` SHA-256 `c6e18bf9de31cd196c42c46934a445e38df3d1b45224a59c317947a60a7c5d35`

- The countdown ring moves every frame, its end fades out, and it fills up again smoothly when a new code starts.

Tested on a PSP (2026-11-29): the ring.

## v0.3.1 (2026-11-29)

`EBOOT.PBP` SHA-256 `95f882be4039531b3ce55d43afc5e9985736fde201861a86b813db13078a87fc`

- The selected key shows as `Issuer: name` when it has an `issuer=` that its name does not already start with.
- The header shows the battery charge in percent, amber when low.

Tested on a PSP (2026-11-29): issuer and battery.

## v0.3.0 (2026-11-29)

`EBOOT.PBP` SHA-256 `67cc1b2919be07a2eb04f5a14c61ac0ee3113c980a16e1be7dd8737971c2aade`

- **Self-test.** At start the program computes the RFC 6238 test vectors; if any is wrong it shows no codes and says "SELF-TEST FAILED".
- **Time zone.** The header shows the time zone and Daylight Saving settings the PSP subtracts from its local time to get UTC, for example `UTC-03:00  DST off`.
- **Next code.** In the last 5 seconds, the next code shows in small amber digits next to the ring.

Tested on a PSP (2026-11-29), in a build that differs from the tagged one only in the version number: time zone and next code.

## v0.2.1 (2026-11-26)

`EBOOT.PBP` SHA-256 `2f2b2e74c786bc5b1464e045b468a91bff8b6f6ab06ab2c67984090571d2a70d`

- `%XX` escapes in account names are decoded (`Issuer%3Ame%40example.com` shows as `Issuer:me@example.com`), and UTF-8 names show their accents.
- A date before 2025, as after the PSP's clock was reset, shows in amber with "clock not set?".

Tested on a PSP (2026-11-26).

## v0.2.0 (2026-11-26)

`EBOOT.PBP` SHA-256 `8dd155dca9c0acfb9c165bb7745dc86908f1c5eb1aa464b1148da56a4e4d4f95`

- **New screen.** The selected key sits in a band with its code in large digits and a ring counting down the seconds left; its neighbours are listed above and below. Up/Down or the analog stick slide to the next key; holding repeats. Codes are computed only when the time step or the selection changes.
- The digits are drawn from a texture (`digits.h`, Source Sans Pro Bold, made by `tools/gen_digits.swift`) instead of a scaled PSP font.
- `sh test/preview.sh` builds a preview and runs it in PPSSPP.
- **XMB icon.** `ICON0.PNG` was added after v0.1.0. It first shipped in an untagged `EBOOT.PBP` (commit `6b63ccd`, SHA-256 `3b5925816e7d44515564eaabcd32543331d4bcda2b4902549988ea2f70222ba0`, the v0.1.0 program with the icon, checked on a PSP on 2026-11-26); v0.2.0 is the first tag with it.

Tested on a PSP (2026-11-26), in a build that differs from the tagged one only in the version number: the accounts match; the screen, the D-pad, the analog stick and the slide work.

## v0.1.0 (2026-11-26)

`EBOOT.PBP` SHA-256 `1da1c460277ebfcaaf1b2a97a0e798260ab157be55d0421f50101a4e2048121d` (no XMB icon)

Bug fixes to v0.0.1:

- **Wrong codes for long secrets.** The HMAC key length was taken from `strlen()+1` instead of the decoded length, so secrets of 64 bytes or more, and secrets over 20 bytes with a zero byte, gave wrong codes; secrets under 20 bytes read uninitialised memory. The decoded length is used now. Checked for 10 to 65 bytes, with and without a zero byte.
- **Power-off on a bad key file.** A missing key file, or a blank, short or malformed line, powered the PSP off at "Reading OTPauth keys...". Unusable lines are now skipped and counted on screen; a missing file shows where it is expected.
- **Parameters.** A missing `digits=` gave `000000`; `digits` above 6 overflowed a buffer; `algorithm` and `period` were read but ignored. Missing parameters now default to SHA1, 6 digits and 30 s, and anything else shows `------`.
- **Base32.** `=` padding is cut off; invalid Base32 skips the line instead of reading past its buffer.
- **Parameter names** were matched by an 8-bit hash, so unrelated names could be taken for `secret` or `digits`. They are compared exactly.
- **Time.** `time_t` is initialised before `sceKernelLibcTime`. A footer shows the UTC date and time in use, the seconds left and the version; the list shows 11 rows instead of 12.
- **Build.** Fixed submodule URL and include path, so `git clone --recurse-submodules` and `make` work; builds warning-free with GCC 15 (one `#include <string.h>` added to `intrafont031g/libraries/graphics.c`).
- Parsing and code computation moved into `totp.c`, with host tests (`python3 test/run.py`).

Tested on a PSP (2026-11-26): five accounts, among them one with a 64-byte secret, match a phone authenticator, and a real login used a code read from the PSP. The same 64-byte account gives a wrong code on v0.0.1. The footer's UTC time matches the computer's.

## v0.0.1

`EBOOT.PBP` SHA-256 `64f4f2a7851ef5dcc2749293630749758a717f93ea4d76470df49cb1ce45fb90`

The original release by Arthur Leung ([arcyleung/TOTP4PSP](https://github.com/arcyleung/TOTP4PSP)): TOTP with SHA1, 6 digits and 30 s, read from `ms0:/PSP/COMMON/OTPAUTH_KEYS`, up to 12 codes on screen.
