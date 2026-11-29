#ifndef TOTP_H
#define TOTP_H

#include <stddef.h>
#include <stdint.h>
#include <time.h>

// The only time step implemented, in seconds
#define TOTP_PERIOD 30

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
uint32_t mod_hotp(uint32_t bin_code);
int calcToken(struct OTPKey *key, uint32_t counter);
int totp_supported(const struct OTPKey *key);
// 6-digit code for the time step `counter`, or "------" if the key is not SHA1/6/30
void totp_code(struct OTPKey *key, uint32_t counter, char out[7]);
// Name to show for the selected key: "Issuer: name", or the name alone if it already says the issuer
void totp_label(const struct OTPKey *key, char *out, size_t size);
// 1 if this build computes the RFC 6238 SHA1 test vectors right, 0 if not
int totp_selftest(void);
// "UTC-03:00  DST off" for the header (size >= 24)
void totp_zone(int minutes, int dst, char *out, size_t size);
// "UTC YYYY-MM-DD HH:MM:SS  N s" for the footer (size >= 32)
void totp_clock(time_t now, char *out, size_t size);

#endif
