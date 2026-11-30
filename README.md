# Time-based One-Time Password for PlayStation Portable (TOTP4PSP) 
<p align="center"><img src="totp4psp.jpg" width="65%" /></p>

This homebrew program implements TOTP (RFC 6238) and lets you use your PSP as a hardware token generator to many 2FA authentication systems. Other 2FA methods are weaker (SMS-based 2FA is susceptible to SIM swapping attacks for instance) and so the safest option is still to have an offline generator.

The user must provide their own OTPAUTH_KEYS file with each line as a seperate TOTP authenticator URI, which can be exported from Google Authenticator for example with a tool such as [otpauth](https://github.com/dim13/otpauth). The exact format is explained [here](https://github.com/google/google-authenticator/wiki/Key-Uri-Format) and is discussed further under [Installation](#installation); an example OTPAUTH_KEYS file is also provided for reference.

Here is a YouTube link to my PSPHDC24' talk: https://www.youtube.com/live/0rxTPSFSC-k?t=2512s

> **This is a fork** of [arcyleung/TOTP4PSP](https://github.com/arcyleung/TOTP4PSP) (v0.0.1) with bug fixes (v0.1.0), a new screen (v0.2.0), decoded account names (v0.2.1), a self-test, the time zone on screen and the next code (v0.3.0), the issuer and the battery charge on screen (v0.3.1), a smoother countdown ring (v0.3.2), a key file encrypted with a password (v0.4.0) that locks again (v0.4.1), SHA256, SHA512, 7 and 8 digits and other periods (v0.5.0), and a demo mode with a cleaner memory (v0.5.1); see the table below. The program, the talk and the original text of this README are Arthur Leung's; the section below and the notes marked *(v0.1.0)*, *(v0.2.0)*, *(v0.2.1)*, *(v0.3.0)*, *(v0.3.1)*, *(v0.3.2)*, *(v0.4.0)*, *(v0.4.1)*, *(v0.5.0)* or *(v0.5.1)* describe what the fork changes. See [Credits and licenses](#credits-and-licenses) for everyone whose work is in here. The original repository also has an open [pull request](https://github.com/arcyleung/TOTP4PSP/pull/1) from its author with an overlapping fix for the key-length bug; this fork was developed and tested separately.

## What the fork changes
| v0.0.1 | This fork |
|---|---|
| Wrong codes for secrets of 64 bytes or more, and for secrets of more than 20 bytes that contain a zero byte. The HMAC key length was taken from `strlen()+1` instead of the decoded length. Secrets under 20 bytes read uninitialised memory | *(v0.1.0)* The decoded length is used. Checked for 10 to 65 bytes, with and without a zero byte. *(v0.3.0)* At start the program computes the RFC 6238 test vectors; if any comes out wrong, it shows no codes and says "SELF-TEST FAILED" |
| The PSP powers off at "Reading OTPauth keys..." when the key file is missing or has a blank, short or malformed line | *(v0.1.0)* Unusable lines are skipped and counted on screen; a missing file shows where it is expected |
| A missing `digits=` shows `000000` for every code; `digits` above 6 overflows a buffer; `algorithm` and `period` are read but ignored, so a SHA256 or 60 s account shows a valid-looking wrong code | *(v0.1.0)* Missing parameters default to SHA1, 6 digits, 30 s. Anything else shows `------`. *(v0.5.0)* SHA256 and SHA512, 7 and 8 digits and other periods are implemented, each key by its own period. *(v0.5.1)* A number with something after it (`digits=8x`) is no longer read as that number; holding L and R while the program starts lists one made-up key of each kind, to see them on a PSP without a real account. See [OTP Parameters](#otp-parameters) and [Demo mode](#demo-mode-v051) |
| A secret with `=` padding, or with invalid Base32, is used anyway and reads past its buffer | *(v0.1.0)* Padding is cut off; invalid Base32 skips the line |
| No way to tell which time the codes are computed from | *(v0.1.0)* A footer shows the UTC date and time in use and the seconds left for the current code. *(v0.3.0)* The header shows the time zone and Daylight Saving settings the PSP takes off its local time to get UTC |
| Parameter names matched by an 8-bit hash, so unrelated names could be taken for `secret` or `digits` | *(v0.1.0)* Names are compared exactly |
| Does not build from a fresh clone (broken submodule URL, missing include path) nor with GCC 14 or newer | *(v0.1.0)* Builds with `git clone --recurse-submodules` and `make` on the current PSPDEV toolchain. *(v0.4.1)* The host tests run on GitHub on every push |
| A plain list of small codes; Up/Down scroll it | *(v0.2.0)* The selected key in a band, with large digits and a countdown ring; the D-pad or the analog stick slide to the next key. *(v0.3.0)* In the last 5 seconds, the next code shows next to the ring. *(v0.3.1)* The header shows the battery charge. *(v0.3.2)* The ring moves every frame and fills up again smoothly when a new code starts |
| Account names show URI escapes as written (`Issuer%3Ame%40example.com`) | *(v0.2.1)* Escapes are decoded, and accented names show their accents. *(v0.3.1)* The selected key shows its `issuer` in front of the name |
| A PSP whose clock was reset gives wrong codes with no sign of it | *(v0.2.1)* A date before 2025 shows in amber with "clock not set?" |
| The key file is plain text: whoever gets hold of the memory stick can read every secret in it | *(v0.4.0)* The key file can be encrypted with a password, which the PSP asks for when the program starts. *(v0.4.1)* Triangle locks the keys again, and so does the PSP going to sleep; the screen warns while the plain file is still on the memory stick; checking the password is 3.6 times faster, so the same wait now covers 43000 rounds instead of 12000; the computer tool adds an account without writing a plain copy to disk. *(v0.5.1)* The working memory of the code computation is cleared too, names included. See [Encrypted key file](#encrypted-key-file-v040) |

**Status:** v0.1.0 was tested on a PSP with custom firmware on 2026-11-26: five accounts, among them one with a 64-byte secret, match a phone authenticator, and a real login used a code read from the PSP. The same 64-byte account shows a wrong code on the original v0.0.1; the footer's UTC time matches the computer's. v0.2.0 was tested on the same PSP on 2026-11-26: the accounts match, and the new screen, the D-pad, the analog stick and the slide work; v0.2.1 was checked there too before release, and v0.3.0, v0.3.1 and v0.3.2 on 2026-11-29 (time zone, next code, issuer, battery, the ring). The encrypted key file of v0.4.0 was checked there on 2026-11-29 too, in a build that differs from the released one only in the version number: the keyboard opens, a wrong password is refused, the right one brings up the same codes. v0.4.1 was checked there on 2026-11-29 as well: Triangle and sleep lock the keys again, the plain file warning shows, the codes match, and a wrong password showed `12000 iterations, 0.53 s at 334 MHz`, where v0.4.0 took 1.9 s. v0.5.0 was checked there on 2026-11-29 too: the self-test, which now also covers SHA256 and SHA512, passes, and the accounts, all of them SHA1 with 6 digits and 30 s, still match. Keys with SHA256, SHA512, 7 or 8 digits or another period were checked on the host and in PPSSPP, and since v0.5.1 they show on a PSP in the demo mode; the author's own keys are all SHA1 with 6 digits and 30 s. v0.5.1 was checked there on 2026-11-29 as well: the demo mode (L and R held while the program starts) lists its seven made-up keys, Triangle locks the keys again and the password opens them, and leaving with HOME and starting again works. The `EBOOT.PBP` in this repository is v0.5.1 (SHA-256 `fd3609cf4783282016c1f65801c233b395741a399fe1329c93bc4fde162aeb94`), the build checked on the PSP. For SHA1 keys with 6 digits and 30 s the code computation is the same as in v0.1.0; the key file is read the same way too, except that v0.2.1 decodes `%XX` escapes in account names and v0.4.0 reads the encrypted copy when there is one. Earlier binaries are in the history at tags `v0.5.0` (`877bdd52edbf4a5e63d24c48f774c91102d3e1032df3c62f2caa11ab1115393b`), `v0.4.1` (`030475045358f7e3907f809b57089c9099ec9799be34ad7b57f78b74fb3e2393`), `v0.4.0` (`db16d04b431c8f534cd3450f0ef6f0eac5e1b8f276b91b840a0ac41706fcca5b`), `v0.3.2` (`c6e18bf9de31cd196c42c46934a445e38df3d1b45224a59c317947a60a7c5d35`), `v0.3.1` (`95f882be4039531b3ce55d43afc5e9985736fde201861a86b813db13078a87fc`), `v0.3.0` (`67cc1b2919be07a2eb04f5a14c61ac0ee3113c980a16e1be7dd8737971c2aade`), `v0.2.1` (`2f2b2e74c786bc5b1464e045b468a91bff8b6f6ab06ab2c67984090571d2a70d`), `v0.2.0` (`8dd155dca9c0acfb9c165bb7745dc86908f1c5eb1aa464b1148da56a4e4d4f95`), `v0.1.0` (`1da1c460277ebfcaaf1b2a97a0e798260ab157be55d0421f50101a4e2048121d`, no icon) and `v0.0.1`.

## Prerequisites

- A PSP 1000/2000/3000 with any CFW
- A memory stick and sufficient free space for EBOOT.PBP and your keyfile
- For emulators like PPSSPP: The original PSP .pgf font files should be present under "C:\Program Files\PPSSPP\assets\flash0\font\", which you must copy from a physical PSP's flash0:/font/ directory, or obtain them elsewhere ;). (This is because intraFont 0.31 cannot load the "open source" .pgf alternative fonts shipped with PPSSPP)

## Installation
*(v0.4.0)* These steps leave your secrets in a plain text file on the memory stick. Do them first, check that your codes are right, and then protect that file with a password: [Encrypted key file](#encrypted-key-file-v040).
1. Copy the EBOOT.PBP into a new game folder on the memory stick ie. `ms0:/PSP/GAME/TOTP4PSP/EBOOT.PBP`
2. Copy the OTPAUTH_KEYS file into `ms0:/PSP/COMMON/OTPAUTH_KEYS`

An example OTPAUTH_KEYS is provided for reference, please note the following format: 
- one line per OTP provider
- `secret=` field is the base32 encoded representation of the secret, and not the plaintext secret itself!
    - Ex. Using the RFC doc's [test vector example](https://www.rfc-editor.org/rfc/rfc6238#appendix-B):   
    Plaintext Secret: `12345678901234567890` -> Base32 Secret: `GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ`
- `issuer=` field is optional, everything else is required
    - *(v0.1.0)* only `secret=` is required; `algorithm`, `digits` and `period` default to SHA1, 6 and 30
- *(v0.1.0)* lines that are not a usable `otpauth://totp/` entry are skipped, and the screen says how many *(v0.2.1: `%XX` escapes in the account name, as in `Issuer%3Ame%40example.com`, are decoded, and UTF-8 names show their accents; v0.5.1: a byte that is not well formed UTF-8 shows as `?`, and a line whose name or issuer is over 128 bytes is skipped)*

OTPAUTH_KEYS
```
otpauth://totp/<name1>?algorithm=SHA1&digits=6&period=30&secret=<base32_secret1>
otpauth://totp/<name2>?algorithm=SHA1&digits=6&issuer=<issuer2>&period=30&secret=<base32_secret2>
...
``` 
3. Ensure the system time of the PSP is correctly set in "Settings" > "Date & Time Settings", either set manually or via internet, and also paying attention to whether Daylight Saving Time is enabled. 
4. Launch the app from the XMB as you would with any homebrew. The screen displays up to 12 OTP codes at once but you can scroll with Up/Down on the Dpad.

*(v0.2.0)* The selected key sits in a band with its code in large digits and a ring counting down the seconds left (amber for the last 5). Up/Down or the analog stick move the selection; hold to go faster. *(v0.3.0)* While the ring is amber, the next code shows in small amber digits left of it, so it can be typed as soon as the current one expires. *(v0.3.1)* The selected key shows as `Issuer: name` when it has an `issuer=` that its name does not already start with, and the header shows the battery charge in percent, amber when low.

<p align="center"><img src="docs/screen.png" width="100%" alt="Four TOTP4PSP v0.4.0 screens. Top: the first key selected, with its code in large digits and the countdown ring; the last key with 1 second left, its ring turned amber and the next code beside it. Bottom: the locked screen after a wrong password for the encrypted key file, and the Unlocking screen" /></p>

*v0.4.0 in PPSSPP (`ENC=1 sh test/preview.sh`), made-up accounts. Top: the list. Bottom: the encrypted key file, locked after a wrong password, and unlocking; the PSP's on-screen keyboard that asks for the password is not in the preview. On a PSP the text uses the PSP's own fonts.*

*(v0.1.0)* The screen showed 11 codes at once; the last row was a footer such as `UTC 2026-11-26 04:08:54  6 s  v0.1.0` (the UTC time in use, the seconds left for the current code, the version). In either version, compare the UTC time with a clock you trust (`date -u` on a computer). If it is off by whole hours, the time zone or Daylight Saving setting of the PSP is wrong, and every code will be wrong with it. *(v0.3.0)* The header shows both settings, for example `UTC-03:00  DST off`, so a wrong one shows without another clock. *(v0.2.1)* A date before 2025, as after the PSP's clock was reset, shows in amber with "clock not set?".

The program only reads `OTPAUTH_KEYS`, so different versions can be installed side by side in different game folders (for example `ms0:/PSP/GAME/TOTP4PSP_V2/`). The XMB title shows the version, for example "TOTP 4 PSP v0.2.0". *(v0.4.0)* When there is an `OTPAUTH_KEYS.ENC`, v0.4.0 and later read that file and nothing else, while older versions keep reading the plain `OTPAUTH_KEYS`: once the plain file is removed, v0.0.1 powers the PSP off at start and the other older versions show no keys.

## Encrypted key file (v0.4.0)

After the [installation](#installation), your secrets are in `OTPAUTH_KEYS`, a plain text file. Anyone who gets the memory stick, or the PSP, can open that file on a computer and read all of them.

From v0.4.0 on you can replace it with an encrypted copy, `OTPAUTH_KEYS.ENC`, that is useless without a password. You make the copy once, on a computer. After that the PSP asks for the password every time you start the program, with its usual on-screen keyboard.

It takes about ten minutes. Nothing here changes your accounts or your codes.

### What you need

- The program already working on your PSP with the plain `OTPAUTH_KEYS`, as in [Installation](#installation). Check that the codes are right before you go on.
- A computer with Python 3. macOS and Linux usually have it: open a terminal and type `python3 --version`. On Windows, install it from [python.org](https://www.python.org/downloads/).
- This repository on that computer: on its GitHub page, **Code > Download ZIP**, and unzip it. The only file used is `tools/otpauth_enc.py`. It needs nothing else installed.
- A way to reach the memory stick from the computer: the PSP on a USB cable (**Settings > USB Connection**), or a card reader.

### Step 1: choose the password

The password is the whole protection, so it has to be long and random:

- **14 random lowercase letters**, for example `kqzthwbnmxrpav` (do not use this one), or 5 random words.
- Let a password manager make it up and keep it. A password you invent yourself is much easier to guess than it looks.
- Only plain letters, digits, spaces and common symbols; no accented letters. Between 12 and 64 characters.

Lowercase letters are the quickest to type on the PSP. You will type this password every time you open the program.

If you forget it, nothing is lost for good: your phone authenticator still has the accounts, and you can make the key file again.

### Step 2: encrypt the key file

Connect the memory stick and open a terminal in the folder you unzipped. Run the line for your system, with the name or the letter of **your** memory stick in place of `PSP` or `E:`:

macOS
```
python3 tools/otpauth_enc.py encrypt /Volumes/PSP/PSP/COMMON/OTPAUTH_KEYS /Volumes/PSP/PSP/COMMON/OTPAUTH_KEYS.ENC
```
Linux
```
python3 tools/otpauth_enc.py encrypt /media/$USER/PSP/PSP/COMMON/OTPAUTH_KEYS /media/$USER/PSP/PSP/COMMON/OTPAUTH_KEYS.ENC
```
Windows
```
python tools\otpauth_enc.py encrypt E:\PSP\COMMON\OTPAUTH_KEYS E:\PSP\COMMON\OTPAUTH_KEYS.ENC
```

It asks for the password twice (`Password:` and `Again:`). Nothing shows while you type; that is normal. Then it prints two lines like these:

```
5 otpauth://totp/ line(s), 0 other; 629 bytes, 43000 iterations
SHA-256 11b44e96...c514  /Volumes/PSP/PSP/COMMON/OTPAUTH_KEYS.ENC
```

The first number should be how many accounts you have. The new file is now on the memory stick, next to the old one. Eject the memory stick.

### Step 3: try it on the PSP

Start the program. Because `OTPAUTH_KEYS.ENC` exists, it now reads only that file:

1. The PSP's on-screen keyboard opens, asking for "TOTP4PSP password". Type it and confirm.
2. "Unlocking..." shows for about two seconds.
3. Your accounts come up as before, with `ENC` next to the version at the bottom of the screen.

Compare a code or two with your phone. If they match, the encrypted file works.

*(v0.4.1)* Triangle locks the keys again, and so does putting the PSP to sleep: the keys, and the working memory of the code computation (*(v0.5.1)*), are wiped and the password is asked for the next time. *(v0.5.1)* That covers the secrets and the names of the accounts, the passwords' and keys' working memory on the stack, and the line buffers; leaving the program with HOME does the same. What the PSP's own libraries keep, the on-screen keyboard's among it, is out of this program's reach, and the wiping has been read in the code and not measured on a PSP. Until step 4 is done, the bottom of the screen says "plain key file present" in amber.

### Step 4: remove the plain file

Until you do this, the secrets are still readable on the memory stick and the password protects nothing.

Do it only after step 3 worked **and** you have checked that your phone authenticator has every account.

Deleting a file from a memory stick does not erase it: the bytes stay there until something is written over them, and recovery programs can bring them back. Pick one:

- **Thorough.** Copy everything on the memory stick to the computer. Delete `OTPAUTH_KEYS` from that copy (keep `OTPAUTH_KEYS.ENC`). Erase the whole memory stick on the computer with a full format, not a quick one. Format it again on the PSP (**Settings > System Settings > Format Memory Stick**). Copy everything back.
- **Quick.** Delete `OTPAUTH_KEYS` from the memory stick **for good**: on a Mac, Finder moves a file deleted on a FAT stick into a Trash folder on the stick itself (`.Trashes`), where it stays whole; empty the Trash, or delete from a terminal with `rm`. Only then copy large files onto the stick (videos, anything) until it is full, and delete those.

Then look for other copies: an old backup of the memory stick, a second copy on the stick itself (a file called `OTPAUTH_KEYS.old`, `.antes` or the like, which no warning sees), and the `OTPAUTH_KEYS` you first made on the computer. They hold the same secrets.

Do not take the amber "plain key file present" at the bottom of the screen for the all clear: the program only looks for a file called `OTPAUTH_KEYS` in `PSP/COMMON`. A copy under any other name, or in a Trash folder, does not light it.

To go back at any time, delete `OTPAUTH_KEYS.ENC`: the program reads `OTPAUTH_KEYS` again, as before.

### Adding an account later

*(v0.4.1)* One line does it, with no text file left on the computer. It asks for the password and then for the new line (the format is under [Installation](#installation)); neither shows while you type or paste. On macOS, for example:
```
python3 tools/otpauth_enc.py add /Volumes/PSP/PSP/COMMON/OTPAUTH_KEYS.ENC
```
The password and the iteration count stay as they were. The longer way still works, and is the way to remove or change an account:

1. Connect the memory stick and turn the encrypted file back into text, in a folder on your computer **outside** the one you unzipped (the tool refuses to write keys inside it). On macOS, for example:
   ```
   python3 tools/otpauth_enc.py decrypt /Volumes/PSP/PSP/COMMON/OTPAUTH_KEYS.ENC ~/OTPAUTH_KEYS
   ```
2. Open that file in a text editor and add the new line (the format is under [Installation](#installation)).
3. Encrypt it back onto the memory stick. `--force` replaces the old encrypted file:
   ```
   python3 tools/otpauth_enc.py encrypt ~/OTPAUTH_KEYS /Volumes/PSP/PSP/COMMON/OTPAUTH_KEYS.ENC --force
   ```
4. Delete the text file from your computer.

### If something goes wrong

| What you see | What it means | What to do |
|---|---|---|
| On the PSP: "Locked" and "Wrong password or damaged file" | The password does not match the file. A file damaged in copying looks the same | Press X or O and type it again, slowly. If it keeps failing, connect the memory stick and run the same line as in step 2 with `verify` in place of `encrypt` and only the `.ENC` file after it: it tells you whether the password is right |
| On the PSP: "Locked" and "Press X or O to enter the password" | You closed the keyboard without typing. *(v0.4.1)* Or the keys were locked again, by Triangle or by the PSP going to sleep | Press X or O |
| On the PSP: "Not a valid encrypted key file" | `OTPAUTH_KEYS.ENC` is not a file made by this tool, or it is cut short | Make it again (step 2, with `--force` at the end) |
| On the PSP: the list comes up with no keyboard and no `ENC` at the bottom | There is no `OTPAUTH_KEYS.ENC` in `PSP/COMMON`; the plain file is in use | Check the name and the folder of the file from step 2 |
| On the computer: "the password must have 12 to 64 characters" | Too short or too long | Choose another (step 1) |
| On the computer: "exists (--force to replace it)" | There already is an encrypted file there | Add `--force` at the end of the line if you mean to replace it |
| On the computer: "inside the TOTP4PSP repository" | One of the files is in the folder you unzipped | Use a file on the memory stick or elsewhere on the computer |

### What it protects, and what it does not

It protects the secrets when someone else has the memory stick or the PSP, including when they copy the file and try passwords on a fast computer: with 14 random lowercase letters that takes far longer than a lifetime. With 8, a few hours.

It does not protect:

- a PSP left on with the program open: the codes are on the screen (*(v0.4.1)* Triangle locks them, and so does putting the PSP to sleep);
- the password from someone watching: the keyboard shows what you type;
- against a tampered program: someone who can write to your memory stick can replace `EBOOT.PBP` with one that records the password;
- anything, while the plain `OTPAUTH_KEYS` or a backup of it still exists.

The program still never writes to the memory stick, and without `OTPAUTH_KEYS.ENC` it behaves exactly as before.

### For the curious: the wait, and how it works

The two seconds of "Unlocking..." are deliberate. Turning the password into a key is made slow (43000 rounds by default, 1.9 s on a PSP-3000) so that someone trying billions of passwords pays that cost on every try. After a wrong password the PSP shows the count and the time it took, for example `12000 iterations, 0.53 s at 334 MHz`. To trade a longer wait for more protection, add `--iterations N` to the `encrypt` line; the program accepts up to 200000. Doubling the wait helps much less than one more letter in the password.

*(v0.4.1)* That step runs 3.6 times faster than in v0.4.0: SHA-1 is compiled with optimisation, and the CPU runs at its top clock while it lasts. On a PSP-3000, 12000 rounds took 0.53 s where v0.4.0 took 1.9 s, so the default went from 12000 to 43000 rounds: the same wait for you, 3.6 times the cost of every guess for an attacker. A file made with the old default still opens, in half a second; to get the new count, make it again (step 2 with `--force` at the end). v0.4.0 opens a 43000 round file too, in about 7 s.

The key comes from PBKDF2-HMAC-SHA1; the text is encrypted with an HMAC-SHA1 key stream in counter mode; an HMAC-SHA1 over the whole file is checked before anything is decrypted, so a wrong password or a changed file never shows wrong codes. The tool uses only Python's standard library, and the host tests check the C code against it. The file format, byte by byte, and the reasoning are in [docs/encrypted-key-file.md](docs/encrypted-key-file.md) (in Portuguese). Checked on the host, in PPSSPP and, on 2026-11-29, on a PSP-3000.

## OTP Parameters

The following fields and parameters are currently supported:
```
algorithm=[SHA1|SHA256|SHA512]   <- SHA1 if left out
digits=[6|7|8]                   <- 6 if left out
period=[1 to 255, in seconds]    <- 30 if left out
issuer=<any string>     <- (v0.3.1) shown in front of the name of the selected key
secret=<base32 secret>
```

*(v0.1.0)* Secrets of any length work; `=` padding is accepted.

*(v0.5.0)* SHA256 and SHA512, 7 and 8 digits and periods other than 30 s are implemented. Each key goes by its own period: the ring and the seconds are those of the selected key. A code of 7 or 8 digits is shown as `1234 567` or `1234 5678`; with 8 digits, the next code appears in the last seconds without the word "next", which has no room. Anything else (another algorithm, 9 digits, a period of 0 or above 255 s) is still listed with `------` in place of the code, never with a code that looks right. SHA-256, SHA-512 and their HMAC are in `sha2.c`, written for this program, and the self-test at start checks them too.

*(v0.5.1)* A number must be the whole value: `digits=8x` and `period=30x` give `------`, where earlier versions read them as 8 and 30. The ring and the next code turn amber in the last 5 seconds, or in the last third of the period if that is less (3 seconds for 10, 1 for 5), so a key with a short period is not always amber.

## Demo mode (v0.5.1)

To see a kind of key on a PSP without a real account for it: hold **L and R** while the program starts. It then lists seven made-up keys on the public RFC 6238 seed, one of each kind (SHA1 with 6 and 8 digits, SHA256 with 7 and 8, SHA512 with 6 and 8, periods of 10, 30 and 60 s) and reads no key file at all; the bottom of the screen says `DEMO` in amber. On a computer, `python3 test/demo.py` prints what the codes must be, worked out with Python's `hashlib` and `hmac` and none of this program's code. The host tests compare the two. Start the program without L and R to get your own keys again.

## Building from Source

Prerequisites: a working installation of the [PSPDEV toolchain](https://pspdev.github.io/) (`psp-gcc`, `psp-config`)
1. Clone this repository and its submodule: `git clone --recurse-submodules <repository URL> TOTP4PSP/`
2. `cd ./TOTP4PSP`
3. Verify that `psp-config --pspdev-path` answers in your current shell
4. Run `make` and use the generated `EBOOT.PBP` for the steps in [Installation](#installation)

The project uses the PSPSDK `build.mak`, not CMake. `make` overwrites the `EBOOT.PBP` and `totp_4_psp.elf` that are committed in the repository. The committed `totp_4_psp.elf` was built with `-ffile-prefix-map` so it carries no local paths; it strips to the same program (`DATA.PSP` inside the `EBOOT.PBP`) byte for byte.

Every release of this fork, v0.1.0 to v0.5.1, was built with:

| | |
|---|---|
| PSPDEV release | [`v20261101`](https://github.com/pspdev/pspdev/releases/tag/v20261101), `psp-gcc` 15.2.0 |
| Package | `pspdev-macos-latest-arm64.tar.gz`, 154483118 bytes |
| SHA-256 of the package | `066a20cf743bcf9ff948cc8c2f1204ad705ad018e9f80ccd444e488f44bc22c8` |
| Host | macOS on Apple Silicon |

`libpng` and `zlib` come with that package. The build is warning-free; it needed one added line, `#include <string.h>` in `intrafont031g/libraries/graphics.c`, because GCC 14 and newer reject the implicit `memset` and `strlen` it relied on.

*(v0.2.0)* `digits.h`, the texture of the digits on screen, is committed; building does not need the font. To change it, run `swift tools/gen_digits.swift SourceSansPro-Bold.otf > digits.h` on macOS.

## Tests

`totp.c` holds everything that does not depend on the PSP (parsing a key file line, computing a code, the footer text) and, with `sha2.c` (v0.5.0), also builds with the host compiler:

```
python3 test/run.py
```

This builds `test/host` with AddressSanitizer and UndefinedBehaviorSanitizer and checks:
- the RFC 6238 appendix B vectors (SHA1), and keys of 10, 20, 32, 40, 63, 64 and 65 bytes, each with and without a zero byte, at four instants (`test/vectors.txt`, regenerated by `test/gen_vectors.py`)
- malformed input: missing or empty file, blank and short lines, missing `?`, `secret=` or `algorithm=`, a parameter without `=`, padded and invalid Base32, a 3000 character line, CRLF
- URI parameters: defaults, and `------` for an unknown algorithm, 9 digits or a period of 0; percent-encoded account names (v0.2.1)
- the footer text
- the self-test against the RFC 6238 vectors and the time zone text (v0.3.0)
- *(v0.5.0)* `sha2.c` against FIPS 180-4, RFC 4231 and Python's `hashlib` and `hmac`, at sizes around every block and padding edge; the whole table of RFC 6238 appendix B (SHA1, SHA256, SHA512); every algorithm with 6, 7 and 8 digits and periods of 30, 60, 47, 1 and 255 s against a reference in Python; and the values that must stay `------`
- the label with the issuer (v0.3.1)
- *(v0.5.1)* the demo keys against `test/demo.py`; the self-test reports how many codes it checked, so a loop cut short shows; the version in `main.c`, in the Makefile and in the `EBOOT.PBP` that this README describes, and the SHA-256 it gives for that file
- the encrypted key file (v0.4.0): PBKDF2 against RFC 6070 and Python's `hashlib`, a file made by `tools/otpauth_enc.py` read back by the C code, a wrong password, the file cut at every length and with one bit changed in every byte, and the tool's own refusals; *(v0.4.1)* the keys freed and read again, as when locking, and the tool's `add`

*(v0.4.1)* GitHub runs these tests on every push (`.github/workflows/test.yml`).

*(v0.5.1)* `python3 test/mutate.py` plants, one at a time, 42 small mistakes in `sha2.c` and `totp.c` (a constant off by one, a check taken out) in a copy of the sources and says which of them no test notices; it takes about 10 minutes and GitHub runs it on tags. The workflow also builds the program for the PSP with the PSPDEV release named below and says whether the bytes come out as the `EBOOT.PBP` in the repository. A build that fails or has warnings fails the check. A different hash is only a warning: on its first run (v0.5.1) the Linux toolchain built the program without warnings but not to the same bytes as the macOS one the releases are made with, so the releases stay reproducible on macOS only.

`python3 test/run.py --host <binary> --expect v0.0.1` runs the same cases against a binary built from the unfixed code and expects exactly the v0.0.1 defects, which shows that the test can see them.

All test secrets derive from the public RFC 6238 seed. Never commit a real secret, in a test or in `OTPAUTH_KEYS`.

The host test uses the host C library; the PSP uses newlib. It covers the logic, not the hardware.

### Looking at the screen without a PSP

```
source env.sh && sh test/preview.sh
```

(`DEMO=1 sh test/preview.sh` for the demo keys; `ENC=1 sh test/preview.sh` for the encrypted key file: a wrong password, the locked screen, then the right one; with `SECONDS_TO_RUN=50`, also Triangle locking again and the password unlocking again; the preview has no keyboard) builds the program with `-DUI_PREVIEW`, runs it in [PPSSPP](https://www.ppsspp.org/) (macOS, 1.19.2) for 20 seconds and prints where the saved screens are. The preview build plays a fixed sequence of Up/Down presses and saves the screen once a second, so the pictures also show that the selection moves. It uses a temporary copy of the tree and a PPSSPP home directory of its own, and a key file made of the public RFC 6238 seed.

The regular build does not start in PPSSPP 1.19.2: `flash0:/font` does not open there, and the bundled intraFont cannot read PPSSPP's own fonts. The preview build reads PPSSPP's fonts from the memory stick with the intraFont of the PSPDEV toolchain. Those are not the PSP's fonts, so the preview shows layout and behaviour, not the exact look of the text on a PSP.

## Credits and licenses

TOTP4PSP exists because of the people below. Their code is used as published, with its licenses and headers untouched.

| Who | What | License |
|---|---|---|
| **Arthur Leung** ([arcyleung](https://github.com/arcyleung)) | Original author of TOTP4PSP: the program, the README text and the PSPHDC24 talk. All upstream commits in this repository's history are his and keep his authorship | ISC, see `LICENSE` |
| Dimitri Sokolyuk | Holds the copyright line in `LICENSE` (2020), kept exactly as published upstream. The same ISC text and copyright line are published by his project [otpauth](https://github.com/dim13/otpauth), the export tool the original README recommends; the original repository does not say whether any of its code is used here | ISC |
| BenHur | [intraFont](https://github.com/PSP-Archive/intraFont) 0.31, in `intrafont031g/`. It builds on parts of pgeFont by InsertWittyName and G-spec code by Geecko (2010), as its README and headers say | CC BY-SA 3.0, `intrafont031g/LICENSE`. The Share-Alike terms cover those files and any change to them; none was made to the intraFont files |
| [Akagi201](https://github.com/Akagi201) | [hmac-sha1](https://github.com/Akagi201/hmac-sha1), the git submodule `hmac-sha1/` (copyright line: Bob Liu, 2014) | MIT, `hmac-sha1/LICENSE` |
| Creytiv.com | `hmac_sha1.c`, the HMAC implementation inside that submodule (2010) | per its header |
| Steve Reid and James H. Brown | `sha1.c`, SHA-1, inside that submodule | public domain, per its header |
| Markus Gutschke / Google Inc. | [Base32 implementation](https://github.com/google/google-authenticator-libpam/tree/master/src), `base32/` (2010) | Apache 2.0, per its headers |
| Adobe | The digits of the codes (v0.2.0): 0-9 and "-" of [Source Sans Pro](https://github.com/adobe-fonts/source-sans) Bold 1.050, rasterized into `digits.h` by `tools/gen_digits.swift`. The font file itself is not in this repository | SIL Open Font License 1.1 |
| The [PSPDEV](https://pspdev.github.io/) community | The toolchain and PSPSDK (`build.mak`, `libpng`, `zlib`) the program is built with | their respective licenses |

Files without an author header upstream: `common/callback.*`, `intrafont031g/libraries/graphics.*` and `framebuffer.*`. Their origin is not stated in the original repository; if you recognise it, please open an issue so the credit can be added. The only change this fork made to any of them is the `#include <string.h>` line in `graphics.c`.

**Changes in this fork:** the fixes, the split into `totp.c`/`totp.h`, the host tests, the footer and this documentation (v0.1.0), the new screen, `tools/gen_digits.swift` and the preview build (v0.2.0), and what the later versions added, among it the encrypted key file with `tools/otpauth_enc.py` (v0.4.0), `sha2.c` (v0.5.0) and the demo mode (v0.5.1), by Victor Arlé, released under the same ISC license as the original program. The `LICENSE` file is unchanged; keep its copyright notice with every copy.

**Icon (added after v0.1.0):** `ICON0.PNG`, the 144×80 picture the XMB shows for the program, is original artwork for this fork. It is made of plain shapes drawn by a script, with no font and no third-party artwork; the script was written with Claude, Anthropic's AI assistant, and Victor Arlé chose the design. It is released under the same ISC license as the fork's other changes.

The specifications behind the program: [RFC 6238](https://www.rfc-editor.org/rfc/rfc6238) (TOTP) and the [Key URI Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format).

## Contact
The original author: please reach out at arcyleung@gmail.com for feature requests or consider supporting his work over at [ko-fi](https://ko-fi.com/arcyleung).

For anything specific to this fork, open an issue here.
