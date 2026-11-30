#ifndef TOTP_H
#define TOTP_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

// Time step when the URI gives none, in seconds
#define TOTP_PERIOD 30
// Longest code, and the buffer that holds one
#define TOTP_MAX_DIGITS 8
#define TOTP_CODE_SIZE (TOTP_MAX_DIGITS + 1)

// Simple linked list of TOTP key field info, appended as they are parsed from the file
struct OTPKey
{
    char *name;
    char *issuer;
    char *algorithm;
    uint8_t digits;
    uint8_t period;
    char *secret;      // decoded key bytes (may contain 0x00)
    int secret_len;    // number of decoded bytes

    struct OTPKey *next;
};

extern int num_otp_keys;
extern int num_skipped_lines;  // lines of the key file that were not usable

struct OTPKey *readOTPFile(char *filePath);
// The same from the text of a key file in memory
struct OTPKey *readOTPText(char *text, size_t len);
// Wipes the secrets and the names and frees the list; both counts above go back to 0
void totp_free(struct OTPKey *head);
// Longest account name, and longest issuer, in bytes once decoded: a line with a longer one is skipped.
// (An account's name is drawn once per visible row, and the drawing list is a fixed size.)
#define TOTP_NAME_MAX 128
// Zeroes 4 KB of the stack below the caller: what a key derivation or an HMAC left there
void totp_wipe_stack(void);

// ---- Encrypted key file, OTPAUTH_KEYS.ENC (see docs/encrypted-key-file.md) ----
#define ENC_HEADER 28              // signature, version, iterations, salt
#define ENC_TAG 20                 // HMAC-SHA1 at the end
#define ENC_MAX_TEXT 65536         // largest key file text it may hold
#define ENC_MAX_FILE (ENC_HEADER + ENC_MAX_TEXT + ENC_TAG)
// A changed header must not keep the PSP busy for hours: about 10 times the count in use
#define ENC_MAX_ITERATIONS 200000
enum { ENC_OK = 0, ENC_BAD_FILE, ENC_BAD_MAC };

// Zero memory that held a password or a key
void totp_wipe(void *p, size_t n);
void pbkdf2_hmac_sha1(const uint8_t *password, size_t passwordLen, const uint8_t *salt, size_t saltLen,
                      uint32_t iterations, uint8_t out[20]);
// The file in memory (free() it) and its size; NULL if it cannot be opened
uint8_t *enc_load(const char *path, size_t *len);
// ENC_OK if it looks like an encrypted key file, ENC_BAD_FILE if not; needs no password
int enc_check(const uint8_t *file, size_t len);
// Iteration count in the header of a file that passed enc_check()
uint32_t enc_iterations(const uint8_t *file);
// ENC_OK: the password is right and the text is now at file + ENC_HEADER, len - ENC_HEADER - ENC_TAG
// bytes of it. ENC_BAD_MAC: wrong password or changed file, nothing decrypted.
int enc_open(uint8_t *file, size_t len, const char *password, size_t passwordLen);
// 1 for SHA1, SHA256 or SHA512 with 6 to 8 digits and a period of 1 to 255 s
int totp_supported(const struct OTPKey *key);
// The key's code at the time `now`, as many digits as the key asks for, in its own time step
// (now / period); "------" if the key is not supported. Takes the time and not the counter,
// unlike the totp_code() it replaces: the period is the key's.
void totp_at(const struct OTPKey *key, time_t now, char out[TOTP_CODE_SIZE]);
// Name to show for the selected key: "Issuer: name", or the name alone if it already says the issuer
void totp_label(const struct OTPKey *key, char *out, size_t size);
// The RFC 6238 test vectors this build computes: SHA1 at 6 and 8 digits, SHA256, SHA512, four instants each
#define TOTP_SELFTEST_CODES 16
// TOTP_SELFTEST_CODES if every one of them is computed right, 0 if not
int totp_selftest(void);
// Seven made-up keys on the public RFC 6238 seed, one of each kind (see test/demo.py), as the list
// main.c shows in demo mode; free with totp_free()
struct OTPKey *totp_demo(void);
// "UTC-03:00  DST off" for the header (size >= 24)
void totp_zone(int minutes, int dst, char *out, size_t size);
// "UTC YYYY-MM-DD HH:MM:SS" for the footer (size >= 24)
void totp_clock(time_t now, char *out, size_t size);

#endif
