# Password-encrypted key file (design, 2026-11-29)

Design approved by Victor on 2026-11-29 and implemented on the same branch, then on top of `main` = `154c304` (v0.3.2). Checked on the Mac and in PPSSPP. On the PSP (PSP-3000, 2026-11-29), Victor tested the build on top of v0.3.1 and then the one on top of v0.3.2: the keyboard opens, the password unlocks and the list appears. The derivation of 10,000 iterations took 1.58 s. Released as v0.4.0 on 2026-11-29. Where the implementation changed a detail of the design, the text below has already been updated.

Summary: a new file, `ms0:/PSP/COMMON/OTPAUTH_KEYS.ENC`, made on the Mac from today's `OTPAUTH_KEYS`, encrypted with a password that is typed on the PSP's on-screen keyboard every time the app opens. If the `.ENC` exists, the app reads only that file; if it does not, it reads the plain text as today. The format of `OTPAUTH_KEYS` does not change and the app still writes nothing to the memory stick.

## 1. Threat model

**Protects:**
- The memory stick or the PSP in someone else's hands (loss, theft, lending, repair): without the password, the file reveals neither account names nor secrets.
- The file copied and attacked on a computer: the cost of each password guess is multiplied by the number of iterations, and the recommended password (section 4) puts the search out of reach.
- A modified file (on purpose or by a memory stick fault): detected before decrypting. The app never shows a code computed from modified data.

**Does not protect:**
- While the plain-text `OTPAUTH_KEYS` is still on the memory stick (until the migration in section 9 is finished), nothing is protected.
- Remnants of the plain text in free space on the FAT memory stick and in old backups (section 9).
- A weak password, or one made up in your head. Encryption does not make up for a short password.
- Someone watching the screen: the system keyboard shows what is typed (the dialog structure has no password mode).
- The PSP on with the app open: once unlocked, the secrets are in memory and the codes on screen.
- A tampered program: whoever can write to the memory stick can replace `EBOOT.PBP` (or install a plugin) with one that keeps the typed password.
- Putting back an old `.ENC`: an older valid file, encrypted with the same password, is accepted (the only effect is seeing the old list).
- The size: the encrypted file is the size of the plain text plus 48 bytes, which gives an idea of the number of accounts.
- The Mac where the file is made and the phone authenticator, which remains the main source.

Forgetting the password locks nothing away for good: the `.ENC` is made again from the main authenticator.

## 2. Format of `OTPAUTH_KEYS.ENC`

Binary file. Total size = 48 + *n* bytes, where *n* is the size of the plain text (0 ≤ *n* ≤ 65,536).

| Offset | Size | Field | Content |
|---|---|---|---|
| 0 | 7 | signature | ASCII `TOTPENC` |
| 7 | 1 | version | `0x01` |
| 8 | 4 | iterations | unsigned 32-bit integer, most significant byte first |
| 12 | 16 | salt | 16 random bytes, new at every encryption |
| 28 | *n* | ciphertext | the content of an `OTPAUTH_KEYS`, encrypted |
| 28 + *n* | 20 | MAC | full HMAC-SHA1 (160 bits) of bytes 0 to 28 + *n* − 1 |

The version defines every algorithm; there are no choice fields. Another signature or another version is "invalid file".

**Keys from the password:**

```
MK    = PBKDF2-HMAC-SHA1(password, salt, iterations, 20 bytes)      (a single block)
K_enc = HMAC-SHA1(MK, "TOTP4PSP enc")
K_mac = HMAC-SHA1(MK, "TOTP4PSP mac")
```

The password goes in as ASCII bytes, exactly as typed (no trimming of spaces, no normalisation).

**Encryption** (stream in counter mode), with *j* = 0, 1, 2, …:

```
block_j    = HMAC-SHA1(K_enc, j in 4 bytes, most significant first)     (20 bytes)
ciphertext = plain text XOR (block_0 ‖ block_1 ‖ …)
```

**Authentication** (encrypt then authenticate):

```
MAC = HMAC-SHA1(K_mac, signature ‖ version ‖ iterations ‖ salt ‖ ciphertext)
```

Everything that comes before the MAC is authenticated: signature, version, iterations, salt and ciphertext. Since the header has a fixed size and the MAC is always the last 20 bytes, the file size is authenticated too.

**Reading order in the app:**
1. Structure (no password): size ≥ 48 and ≤ 48 + 65,536, signature, version, iterations between 1 and the ceiling. If that fails: "invalid file", and the keyboard does not even open.
2. Derive `MK`, `K_enc`, `K_mac`; compute the MAC and compare it with the file's in constant time.
3. Only with the right MAC: decrypt and hand the lines to the same reader as `OTPAUTH_KEYS`.
4. Wipe the password, `MK`, the keys and the stream from memory.

There is no separate nonce field: see section 3.

## 3. Choice of cryptography

**Recommendation: keep the construction on HMAC-SHA1** (PBKDF2 + counter-mode stream + MAC), reusing `hmac-sha1/`, **with three changes** from the draft in the feature proposals.

### Review of the construction

| Point | Status |
|---|---|
| Key separation | Encryption and MAC use different keys, derived from `MK` with distinct labels. No key serves two purposes. |
| PBKDF2 with output larger than the hash | **Change 1.** Taking 40 bytes out of PBKDF2-HMAC-SHA1 costs the PSP two blocks, but the attacker only needs the block that gives the MAC key: they would pay half. So PBKDF2 produces a single block (20 bytes) and both keys come out of it by HMAC. Defender and attacker pay the same. |
| Nonce reuse | **Change 2.** In a stream cipher, repeating key + nonce gives away the XOR of two texts, and here the texts are predictable (`otpauth://totp/…`). Since the key already depends on the salt and the salt is drawn at every encryption, the key never repeats and the counter always starts at zero on a new key. A separate nonce would come from the same random draw and add nothing, so the field was dropped. There is now a single rule: **a new salt at every encryption**; the tool draws it with `secrets` and has no option to fix the salt. |
| MAC comparison | In constant time (accumulates the XOR of the 20 bytes and tests at the end), on the PSP and on the Mac (`hmac.compare_digest`). Full MAC, not truncated. |
| Truncated file | Under 48 bytes: "invalid file". Any other cut: the MAC does not match. Extra bytes at the end: same. |
| Tampered file | Signature or version: "invalid file". Iterations, salt, ciphertext or MAC: the MAC does not match, and nothing is decrypted. |
| Iterations tampered to a huge number | Would hang the PSP computing. The app refuses values above a ceiling before deriving: 200,000 for now (`ENC_MAX_ITERATIONS`), to be set to about 10 times the value chosen in section 5. Lowering the iterations does not help the attacker: it changes the key and the MAC fails. |
| Wrong password vs damaged file | **Cannot be told apart.** The MAC key comes from the password; a wrong MAC can be either. The screen says so (section 6) and the Mac tool prints the SHA-256 of the `.ENC`, to check the memory stick's copy with `shasum`. |
| SHA-1 | The known SHA-1 collisions do not affect HMAC or PBKDF2. Security is bounded by the password, not by the 160 bits. |
| Known plaintext | The start of the text is predictable. In an HMAC-generated stream that only reveals the stream bytes at those positions, not the key nor the rest. |
| Counter limit | File of at most 65,536 bytes (3,277 blocks): the 32-bit counter never wraps to zero. |
| Cost on the PSP | **Change 3.** PBKDF2 keeps the SHA-1 state after the key blocks (inner and outer) and starts from them at each iteration: 2 compressions per iteration, instead of the 4 of calling the whole `hmac_sha1()`. That is the form the attacker uses; without it the PSP would pay double for the same result. It uses only `SHA1_Init`/`SHA1_Update`/`SHA1_Final`, which are already in `hmac-sha1/`. |

The remaining risk is that of any hand-assembled construction: an implementation error. The defence is that every piece is standard (PBKDF2 from RFC 8018, HMAC from RFC 2104, encrypt then authenticate) and the whole format is checked by two independent implementations: the app's C and the tool's Python (`hashlib`/`hmac`, which use OpenSSL). The tests in section 8 cross-check the two.

### Rejected alternative: Monocypher

Monocypher (a single `.c` file under a free license, with a published audit) would give ChaCha20-Poly1305 and Argon2i.

- **For:** ready-made authenticated encryption, no manual composition; Argon2i needs memory, which makes GPU attacks more expensive, something PBKDF2-HMAC-SHA1 does not do.
- **Against:** a few thousand lines of third-party code in an app that today has none besides SHA-1; Python's standard library has neither ChaCha20-Poly1305 nor Argon2, so the Mac tool would depend on installed packages (`cryptography`, `argon2-cffi`) or become a C program compiled alongside; the cross-check against an independent implementation that already ships with the Mac is lost; and the gain from Argon2i on the PSP is uncertain: a 222 to 333 MHz processor, a binary at `-O0`, 64-bit arithmetic on 32 bits, a few megabytes available, time not measured.
- **What decides it:** in both cases the PSP is orders of magnitude slower than the attacker's hardware, and the work that fits in 2 s on the PSP is small for them. What holds off the attack is the length of the password. Argon2i's advantage is worth a few bits; one more letter in the password gives 4.7.

If Victor wants a short password (8 to 10 characters), neither option protects the copied file.

## 4. Entering the password

### The system on-screen keyboard

Checked in `pspdev/psp/sdk/include/psputility_osk.h` and `psputility.h` (PSPDEV `v20261101`) and in the official PSPSDK sample (`src/samples/utility/osk/main.c`, read from the public repository; the local installation does not include the `utility` samples). The stubs `sceUtilityOskInitStart`, `sceUtilityOskShutdownStart`, `sceUtilityOskUpdate` and `sceUtilityOskGetStatus` are in `libpsputility.a`, which the `Makefile` already links.

**Living with the `sceGu` loop.** The dialog does not take over the screen: the app still owns the loop and calls the keyboard every frame. The order of the official sample, which is that of the loop in `main.c`:

```
guStart()  →  app drawing  →  sceGuFinish()  →  sceGuSync(0, 0)
→  sceUtilityOskGetStatus():
       VISIBLE → sceUtilityOskUpdate(1)          (the keyboard draws itself over the app's frame)
       QUIT    → sceUtilityOskShutdownStart()
       NONE    → the dialog has finished: read the result
→  sceDisplayWaitVblankStart()  →  flipScreen()
```

While the keyboard is open, the app draws only the background and the header and does not read the buttons. The text comes back in `SceUtilityOskData.outtext` and `result` says whether it was cancelled (`PSP_UTILITY_OSK_RESULT_CANCELLED`).

Three points in the headers that need care:
- **States.** `psputility_osk.h` defines a `SceUtilityOskState` with six values, but the comment on `sceUtilityOskGetStatus()` says to use `pspUtilityDialogState` (five values, different numbering), and that is the one the sample uses. The app uses `PSP_UTILITY_DIALOG_*`.
- **The `unk_24` field.** The header says "Pass 0"; the official sample passes 1. The app follows the sample and this goes into the device test.
- **Common fields.** `base.size`, language and X/O swap read from the system (`PSP_SYSTEMPARAM_ID_INT_LANGUAGE`, `PSP_SYSTEMPARAM_ID_INT_BUTTON_SWAP`) and thread priorities as in the sample (17, 19, 18, 16).

**Encoding.** `desc`, `intext` and `outtext` are `unsigned short *`: one 16-bit unit per character, zero-terminated. The header does not name the encoding; the sample treats each unit as a character code and only prints those from 32 to 127. So as not to depend on anything else, **the password is printable ASCII only** (codes 32 to 126): the app converts each unit into a byte and, if anything outside that range comes back, treats it as a wrong password without deriving; the Mac tool refuses to encrypt with a password outside that range. This also removes the problem of accented letters with more than one encoding. The keyboard opens with Latin letters, digits and symbols only (`PSP_UTILITY_OSK_INPUTTYPE_LATIN_*`, constant `OSK_INPUT` in `main.c`; the official sample passes 0, which allows everything, and that is the fallback value if the mask causes trouble on the device), with a limit of 64 characters. After the keyboard closes, the app restores the `sceGu` drawing state it uses, because the keyboard draws with the same graphics engine.

**Memory for the dialog: a risk to check on the device.** `main.c` declares `PSP_HEAP_THRESHOLD_SIZE_KB(0)`. According to the PSPSDK's `src/libcglue/glue.c`, this makes the app's heap take up the whole largest free block of memory (`sceKernelMaxFreeMemSize()` minus the threshold, which here is zero; the default would be 512 KB). The system keyboard needs memory to load its modules; I did not find how much in the headers. Implemented: a 4 MB reserve (`PSP_HEAP_THRESHOLD_SIZE_KB(4096)`), a starting value to confirm on the PSP. The app uses little memory (two fonts, the list of accounts); if the keyboard does not open, the screen shows the error code returned, so it can be adjusted.

**PPSSPP.** The installed PPSSPP 1.19.2 binary contains `PSPOskDialog` and the four functions, so the dialog exists in the emulator. But the emulator does not load real modules (it does not reveal the memory problem), and the automated preview (`test/preview.sh`) uses scripted buttons that do not reach the emulator's keyboard. In the preview, the password is fixed at build time by `-DUI_PREVIEW`; the real keyboard can only be tested on the PSP.

### Minimum password length

The calculation is against the copied file. One password guess costs `iterations` HMAC-SHA1. A top-end graphics card does on the order of 2 × 10¹⁰ HMAC-SHA1 per second (hashcat on WPA2, which is PBKDF2-HMAC-SHA1 with 8,192 HMACs per guess, gives about 2.3 to 2.7 million guesses per second on an RTX 4090, in measurements published by users). With 10 cards and 10,000 iterations: 2 × 10⁷ passwords per second.

| Password (drawn at random, not chosen) | Bits | Time to exhaust |
|---|---|---|
| 8 digits | 26.6 | 5 seconds |
| 8 lowercase letters | 37.6 | 3 hours |
| 10 lowercase letters | 47.0 | 82 days |
| 4 words from a list of 7,776 | 51.7 | 6 years |
| 12 lowercase letters | 56.4 | 150 years |
| 12 lowercase letters and digits | 62.0 | 7,500 years |
| 5 words from a list of 7,776 | 64.6 | 45 thousand years |
| 14 lowercase letters | 65.8 | 100 thousand years |

The average time is half. The table scales linearly: half the iterations or twice the cards cuts the times in half.

**Recommendation: 14 random lowercase letters** (or 5 random words), generated in the password manager and kept there. Lowercase only because that is the fastest to type on the PSP keyboard, without switching modes. **Floor: 12 characters**, and the Mac tool refuses to encrypt with fewer. The floor applies to a random password; a 12-letter phrase made up in your head has far fewer than 56 bits and falls to a dictionary.

The app imposes no length: it accepts any password that matches the file.

## 5. Number of iterations

The number is in the file header, not in the program: changing the value means encrypting again on the Mac, without rebuilding.

**What is not known:** how many iterations per second the PSP does. The binary is `-O0`, and SHA-1 at `-O0` is slow. My estimate, without measurement, is somewhere between 5 thousand and 30 thousand per second.

**Starting value: 10,000**, only for the first test.

**Measured on 2026-11-29: 10,000 iterations in 1.58 s**, about 6,300 per second, within the estimate. For 2 s that gives 12,658; **final value: 12,000** (1.9 s; 43,000 since v0.4.1, section 11), which became the tool's default. The ceiling of 200,000 stays as it is: that is 32 s in the worst case, with a tampered file. With 12,000 instead of 10,000, the times in the table in section 4 grow by 20% (12 lowercase: 180 years; 14: 120 thousand years). The difference from 10,000 is a quarter of a bit: the `.ENC` from the first test can stay until the next time the file is encrypted.

**Measurement plan (Victor runs it on the device):**
1. The wrong-password screen shows the cost of the last attempt: `10000 iterations, 2.31 s` (time measured with `sceKernelLibcGettimeofday` around the derivation). It stays in the app for good; it is not a special build.
2. On the Mac, Victor encrypts `OTPAUTH_KEYS` with 10,000 iterations and puts the `.ENC` on the memory stick.
3. On the PSP, he opens the app and types a one-letter wrong password (the cost is the same as for a right one). He notes the time. Repeats twice.
4. Calculation: `iterations = 10,000 × desired time ÷ measured time`, rounded down to the thousand.
5. Encrypt again with the final value (`--iterations N --force`); the app's ceiling becomes 10 times that value, if the current 200,000 does not fit.

**Desired time: 2 s** (proposal; Victor's decision). Doubling the wait gives 1 bit; one more letter in the password gives 4.7. Waiting long is not worth it.

During the derivation the app shows "Unlocking..." and does not respond: HOME only exits when it finishes.

**If the measurement gives less than ~3,000 per second**, reopen the decision: compile only `sha1.o` with `-O2` (the RFC self-test at start covers the code computation) or raise the clock to 333 MHz during the derivation. Neither goes in now: they touch what is tested in exchange for 1 to 2 bits.

## 6. Behaviour in the app

**Reading order.**
1. Does `ms0:/PSP/COMMON/OTPAUTH_KEYS.ENC` exist? The app uses only that file. The plain text is ignored, even if it exists and even if the `.ENC` is invalid, the password is wrong or the keyboard is cancelled. There is no automatic fallback to the plain text. (Known exception, from the security review of v0.5.0: if the `.ENC` exists but **does not open** on the memory stick, for example because it is a folder or there is a read error, `enc_load` returns nothing and the app treats it as missing and reads the plain text. This exposes nothing that the plain text does not already expose; the screen will say "No keys found" if there is none.)
2. It does not exist: read `OTPAUTH_KEYS` exactly as today, with no keyboard and nothing new on screen.

**Flow with `.ENC`.**

| Situation | Screen (texts in English, like the rest of the app) |
|---|---|
| `.ENC` with an invalid structure | `Not a valid encrypted key file:` and the file path. The keyboard does not open. |
| On opening | System keyboard, with the description `TOTP4PSP password`. |
| Keyboard confirmed | `Unlocking...` during the derivation. |
| MAC matches | The usual list. The footer gets `ENC` next to the version, to show where the accounts came from. |
| MAC does not match | Locked screen: `Locked`, in amber `Wrong password or damaged file`, the cost line (`10000 iterations, 2.31 s`) and `Press X or O to try again` (both buttons work, because the confirm button changes with the device's region). |
| Keyboard cancelled or empty | Locked screen: `Locked` and `Press X or O to enter the password`. |
| The keyboard does not start | Locked screen with `Keyboard failed: 0x…` and the code returned. |

**New attempts:** no limit and nothing is erased. The app does not write to the memory stick, and an attacker uses the copied file on a computer, where no counter applies. Each attempt costs the derivation time.

**The password** is asked for every time the app opens and is not stored anywhere. HOME leaves the app from any screen (during the derivation, only once it ends).

**What does not change:**
- No writing to the memory stick. The `.ENC` is opened read-only.
- The `OTPAUTH_KEYS` format: intact. The text inside the `.ENC` is an `OTPAUTH_KEYS` byte for byte and goes through the same line reader.
- Without `.ENC`, the plain-text path is today's.
- Code computation, RFC self-test, time zone in the header, next code, count of skipped lines.
- v0.0.1 and versions 0.1.0 to 0.3.0 on the memory stick: they open a fixed file name and do not see the `.ENC`.

**Where the code goes.** In `totp.c` (also builds on the Mac): PBKDF2, key derivation, stream, MAC, constant-time comparison, structure check and reading lines from a buffer. So as not to touch the reader that works, `readOTPFile` becomes a shell over a function that takes a `FILE *`, and the decrypted text goes in through `fmemopen` (it is in `stdio.h` and in `libc.a` of the installed PSPDEV, and on macOS). In `main.c`: reading the file into memory, the keyboard dialog, converting the text, the screens and the messages.

## 7. Mac tool

`tools/otpauth_enc.py`, next to `tools/gen_digits.swift`. Python 3, standard library only (`hashlib`, `hmac`, `secrets`, `getpass`, `argparse`, `os`).

```
python3 tools/otpauth_enc.py encrypt INPUT OUTPUT [--iterations N]
python3 tools/otpauth_enc.py verify  FILE.ENC
python3 tools/otpauth_enc.py decrypt FILE.ENC OUTPUT
```

- **The password** only goes in through `getpass` (no echo; twice for `encrypt`). Never as an argument or an environment variable, which end up in the shell history and the process list.
- **Terminal output never contains a secret:** `encrypt` and `verify` print only the number of lines, the iterations, the size and the SHA-256 of the `.ENC`. `decrypt` writes to a file with mode 600 and prints no content. There is no decrypting to standard output.
- **Outside the repository, by construction:** the tool refuses `INPUT`, `OUTPUT` or `FILE.ENC` inside the project directory. Normal use is directly on the mounted memory stick:

  ```
  python3 /path/to/totp4psp/tools/otpauth_enc.py encrypt /Volumes/CARD/PSP/COMMON/OTPAUTH_KEYS /Volumes/CARD/PSP/COMMON/OTPAUTH_KEYS.ENC
  ```

  (`CARD` is the memory stick's volume name.) The real secret goes through neither the project directory nor the terminal, and Victor is the one who runs it.
- **Refusals in `encrypt`:** a password under 12 or over 64 characters, a password outside printable ASCII, input larger than 65,536 bytes, an output that already exists (unless `--force`).
- **Writing:** to a temporary file in the same folder, then renamed, so as not to leave a half-written `.ENC`.
- **To add an account later:** `decrypt` to a temporary folder on the Mac's internal disk (encrypted by FileVault), edit, `encrypt` back onto the memory stick, delete the temporary file. The script that currently adds accounts to the file lives outside this repository and gets that step separately.

The tests import the module's functions (with a fixed salt, only there); the command line has no way to fix the salt.

## 8. Test plan

### On the Mac, in `python3 test/run.py` (new group "Encrypted file", with ASan/UBSan)

Public RFC 6238 seed only. `test/host.c` gets two modes: derive (`--pbkdf2`, inputs in hexadecimal) and open a `.ENC` (`--enc`).

- **PBKDF2, RFC 6070 vectors:** 1, 2 and 4,096 iterations with 20 bytes; the one with a zero byte in the middle of password and salt; the 25-byte one (checks the first 20, since the app only produces one block). The 16,777,216-iteration one is left out for time. A few more random cases against `hashlib.pbkdf2_hmac`, including a password over 64 bytes.
- **Round trip:** the tool encrypts a sample file (the RFC seed with several names, an unsupported account, invalid lines, CRLF); the C app opens it and prints the same names and codes as the plain-text path. The tool decrypts and gives back the original bytes.
- **Known answer:** a `.ENC` with fixed password, salt and iterations has a fixed SHA-256 in the test. Catches an accidental format change made the same way on both sides.
- **Wrong password:** result "wrong MAC", no name or code printed.
- **Truncated file:** every size from 0 to the full size minus 1. Below 48: "invalid file"; above: "wrong MAC". Never "ok", never a memory overrun.
- **One bit flipped in each byte of the file**, field by field: signature and version give "invalid file"; iterations gives "wrong MAC" or "invalid file" (above the ceiling), without deriving a huge number; salt, ciphertext and MAC give "wrong MAC".
- **Extra bytes at the end, empty file, zero-length plain text, file over the limit.**
- **Tool:** refuses a short password, a password outside ASCII and a path inside the repository; `decrypt` prints nothing to standard output; two encryptions of the same file with the same password give different files (new salt).
- **Without `.ENC`:** the existing groups keep passing unchanged, which is the proof that the plain-text path has not changed.
- The `--expect v0.0.1` mode expects failure in the whole new group, as it already does with the self-test and the time zone.

### Preview in PPSSPP (`sh test/preview.sh`)

`ENC=1 sh test/preview.sh`. Screens: locked with a wrong password, "Unlocking...", unlocked list with `ENC` in the footer. The password is fixed by the preview build.

### On the PSP only

- The keyboard opens, accepts and cancels; it coexists with the `sceGu` loop and with intraFont (the list after the keyboard must come out the same as today).
- The reserved memory is enough for the keyboard (`PSP_HEAP_THRESHOLD_SIZE_KB`).
- The text returned matches what was typed: lowercase, uppercase, digits, symbols, space.
- The derivation time (section 5).
- X/O confirmation according to the device's region; HOME with the keyboard open and during the derivation.
- The codes from the `.ENC` match those of the plain-text version and the phone authenticator.
- Reading the `.ENC` from a real memory stick.

The step-by-step script for that test comes with the candidate EBOOT.

## 9. Migration on the memory stick

Everything on the memory stick is done by Victor. Dates and versions are his decision.

**Phase A: now, with v0.0.1 still on the memory stick.** The plain text stays where it is; in this phase the encryption protects nothing yet, it is for testing.
1. Install the candidate EBOOT in a new folder (for example `PSP/GAME/CAT_UTIL/TOTP4PSP_V5`). No other folder changes.
2. Generate the password in the password manager (section 4) and keep it there.
3. On the Mac, with the memory stick mounted: `encrypt` the memory stick's `OTPAUTH_KEYS` to `OTPAUTH_KEYS.ENC` in the same folder, with 10,000 iterations. Note the SHA-256 printed.
4. On the PSP: measure the time with a wrong password (section 5). Back on the Mac, encrypt again with the final value (`--force`).
5. Use the new version for a few days. Check the codes against the plain-text version and the phone authenticator.

v0.0.1 and the other versions do not notice the new file.

**Phase B: around 2026-12-10, when v0.0.1 goes.**

6. Remove the v0.0.1 folder. Versions 0.1.0 to 0.3.0 also read only plain text; without it they show "No keys found", without powering off. They can stay or go.
7. Confirm that the new version opens the `.ENC` and that the phone authenticator has every account.

**Phase C: really get rid of the plain text.** Deleting a file on FAT only frees the directory entry and the blocks; the data stays there until it is overwritten, and old versions of the file (from each time it was rewritten) may be in other free blocks.

Full way (recommended; it also rebuilds the memory stick's file system):

8. Copy the whole memory stick to the Mac and check the copy.
9. In the Mac copy, delete the plain-text `OTPAUTH_KEYS` (the `.ENC` stays).
10. Overwrite the whole memory stick with zeros (`diskutil zeroDisk` on the memory stick's device, checking twice which disk it is).
11. Format the memory stick on the PSP itself.
12. Copy everything back. Open the app and check.

Quick way (without formatting):

8. Overwrite the content of `OTPAUTH_KEYS` in place with arbitrary bytes of the same size, and only then delete it.
9. Fill the free space with files of zeros until the memory stick is full (at most 4 GB each, the FAT32 limit) and delete them. This covers the free blocks where old versions were.

In either case:

13. **Backups:** every old copy of the memory stick on the Mac (and whatever Time Machine kept of it) has the plain text. Delete or redo them.
14. **Honest limit:** flash memory remaps blocks on its own; a replaced block may keep old data out of reach of any overwrite. Recovering that requires removing the chip. If the memory stick has already been in other hands with the plain text on it, what fixes it is changing the secrets at the services.

After phase C, the memory stick has only the `.ENC`. To go back at any time before it, just delete the `.ENC`: the app goes back to the plain text.

## 10. Files and estimate

| File | Change | Lines |
|---|---|---|
| `totp.c` | PBKDF2 with saved states, keys, stream, MAC, comparison, structure check, memory wiping, `readOTPFile` over `FILE *` | +185 |
| `totp.h` | Prototypes and format constants | +25 |
| `main.c` | Reading the `.ENC`, keyboard in the loop, text conversion, locked/unlocking/error screens, `ENC` in the footer, heap threshold, fixed password in the preview, `sceGu` state restored after the keyboard | +240 |
| `tools/otpauth_enc.py` | New: `encrypt`, `verify`, `decrypt` | 142 |
| `test/host.c` | `--pbkdf2` and `--enc` modes | +34 |
| `test/run.py` | "Encrypted key file" and "Mac tool" groups | +154 |
| `test/preview.sh` | Make the preview's `.ENC` (`ENC=1`) | +15 |
| `README.md` | Usage section (in English, like the rest) | +19 |
| `Makefile` | Nothing: `-lpsputility` is already linked | 0 |

Total implemented: about 810 lines in 8 files (the design estimated 550 and the proposals, 350). The difference is in the comments, the screens, the restored `sceGu` state and the tampering and tool tests.

The branch was put on top of v0.3.1's `main` before the implementation and, later, on top of v0.3.2's (one conflict in `main.c`, in the ring variables).

## Decisions for Victor

1. Cryptography: HMAC-SHA1 with the three changes in section 3 (a single PBKDF2 block and keys by label; no separate nonce; PBKDF2 with saved states), instead of Monocypher.
2. Password: ASCII only; a 12-character floor in the tool; recommendation of 14 random lowercase letters.
3. Unlock wait: 2 s.
4. With `.ENC` present, the plain text is ignored, with no automatic fallback; unlimited attempts.
5. Reserve 4 MB of memory for the keyboard (`PSP_HEAP_THRESHOLD_SIZE_KB`), to be confirmed on the device.
6. Tool in `tools/otpauth_enc.py`, refusing paths inside the repository.
7. Memory stick cleaning path (full or quick) in phase C.

## 11. v0.4.1 (2026-11-29)

Changes after the release of v0.4.0, tested by Victor on the PSP-3000 on 2026-11-29.

- **Lock again.** With the accounts unlocked, Triangle locks them, and so does the PSP's sleep. The accounts are wiped from memory (`totp_free` zeroes the secrets and, since v0.5.1, the names before freeing them; what is left is in section 12) and the password is asked for again. Sleep is detected in two independent ways: the system power callback (`scePowerRegisterCallback`, suspend and resume events) and a jump of more than 3 s in the clock between two frames. The encrypted file stays in memory as it was read, and each unlock decrypts a copy, so the memory stick is not read again. This closes the "PSP asleep with the app open" case from section 1; the PSP on, with the app open and unlocked, is still out.
- **Plain-text warning.** While `OTPAUTH_KEYS` exists next to the `.ENC`, the footer shows "plain key file present" in amber: the protection only exists after phase C of section 9.
- **Faster derivation.** Only SHA-1 (`sha1.o`, `hmac_sha1.o`) is now compiled with `-O2 -fno-strict-aliasing`; the rest stays at `-O0`. The derivation runs at the top clock (`scePowerSetClockFrequency(333, 333, 166)`) and the previous clock comes back afterwards. The RFC 6238 self-test at start covers the optimised SHA-1. **Measured: 12,000 iterations in 0.53 s at 334 MHz**, about 22,600 per second, 3.6 times v0.4.0 (6,300 per second). For 1.9 s that gives 43,019; **new tool default: 43,000**. The wrong-password screen shows the clock along with the time. v0.4.0 opens a 43,000-iteration file in about 7 s; the 200,000 ceiling takes about 9 s on v0.4.1.
- **`otpauth_enc.py add`.** Adds an `otpauth://totp/` line to a `.ENC` without writing plain text to disk: decrypts in memory, asks for the line without echo, refuses a duplicate line or one the PSP would not read, and writes with a new salt, the same password and the same number of iterations. For adding, it replaces the `decrypt`, edit, `encrypt` path of section 7.

## 12. v0.5.1: memory wiped after locking (2026-11-29)

v0.4.1 wiped the list of accounts when locking (`totp_free`), but computing each code left remnants of the secret on the stack. v0.5.1 closes what the program can reach:

- The HMAC-SHA1 of the TOTP code now uses this file's `hmacKey`/`hmacRun` (the same as PBKDF2's), which zero the key blocks they make. The submodule's `hmac_sha1.c`, which did not zero the `buf` holding the secret, left the build; of the submodule only `sha1.c` remains, whose `SHA1_Final` zeroes its own context.
- `sha2.c`: the HMAC zeroes `k`, `pad` and `inner`; SHA-256 and SHA-512 zero the word table `w`, the working variables and the state `h`.
- `readOTPStream` zeroes the `buffer[2048]` of the last line read, which holds the secret in Base32.
- `calcToken` zeroes the HMAC output.

What stays out of the program's reach: copies that the PSP's libraries keep (system keyboard, `stdio`), and leftover stack from system functions. Leftover stack cannot be proven on the Mac; reading the code is what counts, and the independent security review looks at it.

The code computation changed too: `calcToken` and `mod_hotp` are no longer public (only `totp_at`, which checks `totp_supported`, is in `totp.h`), and `parseByte` only accepts a whole number (`digits=8x` no longer counts as 8).

### What the independent security review found (2026-11-29) and what v0.5.1 did

A review by someone who had not written the code read v0.5.0 (11 confirmed findings and 4 suspicions). The cryptographic construction passed: PBKDF2, keys by label, counter-mode stream, MAC before decrypting, constant-time comparison and the lock state machine (no path shows accounts from the `.ENC` without the password). What the review knocked down were overstated claims, and v0.5.1 fixes those the code can reach:

- **Decrypted text in freed heap** (finding 2): newlib's `fmemopen` copies the text into a 1 KB heap buffer that `fclose` frees without zeroing. `readOTPText` now turns the buffer off (`setvbuf(_IONBF)`). From the ELF and the library code; not measured on a PSP.
- **Names, label and codes** (finding 4): `totp_free` zeroes the name, issuer and algorithm, and the app zeroes `label`, `nextCode` and `codes` when locking.
- **Stack** (S1 and S3): `totp_wipe_stack()` zeroes 4 KB below the caller after the derivation, when locking and when leaving with HOME; that is deeper than any computation chain (the largest, SHA-512, uses about 1.7 KB). The app also calls `totp_free` when leaving.
- **Partial password** (finding 7): `oskText` zeroes the buffer when the password has a character no password has.
- **Planted file** (findings 3 and 5): a name or issuer over 128 bytes (`TOTP_NAME_MAX`) makes the line be skipped and counted, because the drawing writes 96 bytes per character into a fixed 1 MB list; a byte that is not well-formed UTF-8 becomes `?`, because intraFont reads past the end on a cut-off sequence. Both are in the part the host tests do not compile; the rules are in `totp.c` and are tested.
- **Tool** (findings 8, 9 and 10): temporary file with a random name created for the owner only (`mkstemp`) and `fsync` before `os.replace`; folders refused by identity (`samefile`) at every level, not by name; `add` reads the line the way the PSP does (first `?`, last `secret=`, at least 2 characters, names up to 128 bytes).
- **README** (finding 1): the "Quick" path said to delete and fill the memory stick, but Finder moves the deleted file to `.Trashes` on the memory stick itself; the text now says to delete it for good and points out that the footer warning only sees the name `OTPAUTH_KEYS`.

**Left for later** (a decision not to put it in a version not yet tested on the device, or low cost and a risk of denial of service only):
- Finding 6: treat a `.ENC` that exists and does not open as invalid, not as missing (`sceIoGetstat` in `main.c`).
- Finding 11: check the `malloc`/`calloc` calls of the line reader and limit the number of plain-text accounts.
- S2: sleeping with the keyboard open leaves on screen what has already been typed; this needs to be seen on the PSP before touching the keyboard flow.
- S4: the system keyboard keeps its own copy of the password; no fix is possible in the app, only this sentence.
- Measure on the PSP (memory dump) what really remains in the heap and on the stack after locking.
