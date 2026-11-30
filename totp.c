// Platform-independent part of TOTP4PSP: otpauth:// parsing and code calculation.
// Lives apart from main.c so it also builds on the host for testing (see test/).
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <ctype.h>
#include <strings.h>
#include <time.h>

#include "totp.h"
#include "hmac-sha1/src/sha/sha.h"
#include "sha2.h"
#include "base32/base32.h"

int num_otp_keys = 0;
int num_skipped_lines = 0;

// Defaults when the URI leaves a parameter out
#define DEFAULT_DIGITS 6
#define DEFAULT_PERIOD TOTP_PERIOD

// Number from a URI parameter; 0 (never valid here) when it is not 1..255
static uint8_t
parseByte(const char *value)
{
    char *end;
    long v = strtol(value, &end, 10);
    // All of it must be the number: "8x" is not 8
    return (end == value || *end != '\0' || v < 1 || v > 255) ? 0 : (uint8_t)v;
}

// Decode %XX escapes in place, as in the label and the values of an exported URI
// ("Issuer%3Ame%40example.com"). An invalid escape is kept as written, and so is %00,
// which would end the string early.
static void
percentDecode(char *s)
{
    char *out = s;
    for (; *s; s++)
    {
        unsigned int byte;
        if (s[0] == '%' && isxdigit((unsigned char)s[1]) && isxdigit((unsigned char)s[2])
            && sscanf(s + 1, "%2x", &byte) == 1 && byte != 0)
        {
            *out++ = (char)byte;
            s += 2;
        }
        else
            *out++ = *s;
    }
    *out = '\0';
}

#define PREFIX "otpauth://totp/"
#define PREFIX_LEN 15

// Wipes and frees one key: its secret, and the names too, which are the user's own business
static void
freeKey(struct OTPKey *key)
{
    totp_wipe(key->secret, key->secret_len);
    free(key->secret);
    if (key->name != NULL) totp_wipe(key->name, strlen(key->name));
    free(key->name);
    if (key->issuer != NULL) totp_wipe(key->issuer, strlen(key->issuer));
    free(key->issuer);
    if (key->algorithm != NULL) totp_wipe(key->algorithm, strlen(key->algorithm));
    free(key->algorithm);
    free(key);
}

// Every byte that is not part of a well-formed UTF-8 sequence of 1 to 3 bytes (what the font code
// decodes) becomes '?'. A sequence cut off at the end of a name would make it read past the string.
static void
cleanUtf8(char *s)
{
    unsigned char *p = (unsigned char *)s;
    while (*p != '\0')
    {
        int need = *p < 0x80 ? 0 : (*p >= 0xC2 && *p <= 0xDF) ? 1 : (*p >= 0xE0 && *p <= 0xEF) ? 2 : -1;
        int i = 1;
        while (i <= need && (p[i] & 0xC0) == 0x80)
            i++;
        if (need < 0 || i <= need)
            *p++ = '?';
        else
            p += need + 1;
    }
}

// Parse one line of the key file into a new OTPKey. Returns NULL when the line
// is not a usable otpauth://totp/ entry (the caller skips it). Edits `line`.
static struct OTPKey *
parseOTPLine(char *line)
{
    size_t len = strlen(line);
    while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
        line[--len] = '\0';

    if (strncmp(line, PREFIX, PREFIX_LEN) != 0)
        return NULL;
    char *query = strchr(line, '?');
    if (query == NULL)
        return NULL;
    *query++ = '\0';

    char *alg = NULL;
    uint8_t dig = DEFAULT_DIGITS;
    char *iss = NULL;
    uint8_t per = DEFAULT_PERIOD;
    char *sec = NULL;

    // Parse "name=value" pairs separated by '&'; a pair without '=' is ignored
    char *segment = query;
    while (segment != NULL)
    {
        char *next = strchr(segment, '&');
        if (next != NULL)
            *next++ = '\0';
        char *value = strchr(segment, '=');
        if (value != NULL)
        {
            *value++ = '\0';
            if (strcmp(segment, "algorithm") == 0)
                alg = value;
            else if (strcmp(segment, "digits") == 0)
                dig = parseByte(value);
            else if (strcmp(segment, "issuer") == 0)
                iss = value;
            else if (strcmp(segment, "period") == 0)
                per = parseByte(value);
            else if (strcmp(segment, "secret") == 0)
                sec = value;
        }
        segment = next;
    }

    if (sec == NULL)
        return NULL;

    // Base32 padding is not part of the key: cut at the first '='
    char *pad = strchr(sec, '=');
    if (pad != NULL)
        *pad = '\0';

    // Secret is Base32 string, so must first decode back to normal string
    // Base32 uses 5 bits per character, but also must be multiple of 40 bits length
    uint32_t decodedSize = ((strlen(sec) + 1) * 8 + 4) / 5;
    char *secret = malloc(decodedSize);
    int secretLen = base32_decode(sec, secret, decodedSize);
    if (secretLen <= 0)
    {
        free(secret);
        return NULL;
    }

    struct OTPKey *key = calloc(1, sizeof(struct OTPKey));
    key->secret = secret;
    key->secret_len = secretLen;
    key->name = strdup(line + PREFIX_LEN);
    percentDecode(key->name);
    cleanUtf8(key->name);
    if (alg != NULL)
        key->algorithm = strdup(alg);
    key->digits = dig;
    key->period = per;
    if (iss != NULL)
    {
        key->issuer = strdup(iss);
        percentDecode(key->issuer);
        cleanUtf8(key->issuer);
    }
    // A name that long would not be a name: it is how a file made to overflow the drawing list looks
    if (strlen(key->name) > TOTP_NAME_MAX || (key->issuer != NULL && strlen(key->issuer) > TOTP_NAME_MAX))
    {
        freeKey(key);
        return NULL;
    }
    return key;
}

// The keys of an open key file, in order; closes it. NULL (no keys) when it could not be opened.
static struct OTPKey *
readOTPStream(FILE *filePointer)
{
    struct OTPKey *head = NULL;
    struct OTPKey **cur = &head;

    char buffer[2048];
    if (filePointer == NULL)
        return NULL;

    while (fgets(buffer, sizeof(buffer), filePointer))
    {
        size_t len = strlen(buffer);
        // Line longer than the buffer: drop all of it, not just the first chunk
        if (len == sizeof(buffer) - 1 && buffer[len - 1] != '\n')
        {
            int c;
            while ((c = fgetc(filePointer)) != EOF && c != '\n')
                ;
            num_skipped_lines += 1;
            continue;
        }

        struct OTPKey *key = parseOTPLine(buffer);
        if (key == NULL)
        {
            // blank lines are not worth reporting
            if (buffer[strspn(buffer, " \t\r\n")] != '\0')
                num_skipped_lines += 1;
            continue;
        }
        *cur = key;
        cur = &key->next;
        num_otp_keys += 1;
    }

    totp_wipe(buffer, sizeof(buffer));
    fclose(filePointer);
    return head;
}

struct OTPKey *
readOTPFile(char *filePath)
{
    return readOTPStream(fopen(filePath, "r"));
}

// The same lines from memory: what an encrypted key file holds once opened
struct OTPKey *
readOTPText(char *text, size_t len)
{
    if (len == 0)
        return NULL;
    FILE *f = fmemopen(text, len, "r");
    // No buffer of the stream's own: it would copy the whole text, decrypted, into a block of the
    // heap that is freed with the keys and not wiped
    if (f != NULL)
        setvbuf(f, NULL, _IONBF, 0);
    return readOTPStream(f);
}

// Locking again: the keys are wiped before they are freed, and the next read counts from 0.
// (What the system's libraries keep of them is out of reach.)
void
totp_free(struct OTPKey *head)
{
    while (head != NULL)
    {
        struct OTPKey *next = head->next;
        freeKey(head);
        head = next;
    }
    num_otp_keys = 0;
    num_skipped_lines = 0;
}

// ---- Encrypted key file (OTPAUTH_KEYS.ENC). The format is in docs/encrypted-key-file.md ----
//
//   0  "TOTPENC" and the version byte 1       28      the text of a key file, encrypted
//   8  PBKDF2 iterations, 32 bits big-endian  28 + n  HMAC-SHA1 of everything before it
//  12  salt, 16 bytes
//
//   MK = PBKDF2-HMAC-SHA1(password, salt, iterations, 20 bytes)
//   K_enc = HMAC-SHA1(MK, "TOTP4PSP enc"), K_mac = HMAC-SHA1(MK, "TOTP4PSP mac")
//   key stream = HMAC-SHA1(K_enc, 0) | HMAC-SHA1(K_enc, 1) | ...   (counter: 32 bits big-endian)

static const uint8_t ENC_MAGIC[8] = {'T', 'O', 'T', 'P', 'E', 'N', 'C', 1};
#define ENC_SALT_AT 12
#define ENC_SALT 16

// Zero memory that held a password or a key, in a way the compiler may not drop
void
totp_wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--)
        *v++ = 0;
}

// The stack under the caller, zeroed. Not inlined, so that its 4 KB lie where the frames of the key
// derivation and of the HMAC were (the deepest chain of them, SHA-512's, takes about 1.7 KB).
void __attribute__((noinline))
totp_wipe_stack(void)
{
    volatile uint8_t pad[4096];
    size_t i;
    for (i = 0; i < sizeof(pad); i++)
        pad[i] = 0;
}

// HMAC-SHA1 with the two key blocks already hashed: PBKDF2 runs the same key thousands of
// times, and starting from these states costs 2 SHA-1 blocks a call where hmac_sha1() costs 4
typedef struct
{
    SHA1_CTX in, out;
} HmacKey;

static void
hmacKey(HmacKey *h, const uint8_t *key, size_t len)
{
    uint8_t k[64] = {0}, pad[64];
    int i;
    if (len > sizeof(k))
    {
        SHA1_CTX c;
        SHA1_Init(&c);
        SHA1_Update(&c, key, len);
        SHA1_Final(k, &c);
    }
    else
        memcpy(k, key, len);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    SHA1_Init(&h->in);
    SHA1_Update(&h->in, pad, 64);
    for (i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    SHA1_Init(&h->out);
    SHA1_Update(&h->out, pad, 64);
    totp_wipe(k, sizeof(k));
    totp_wipe(pad, sizeof(pad));
}

// HMAC of `a` followed by `b` (b may be empty). `out` may be `a`.
static void
hmacRun(const HmacKey *h, const void *a, size_t alen, const void *b, size_t blen, uint8_t out[20])
{
    SHA1_CTX c = h->in;
    SHA1_Update(&c, a, alen);
    if (blen > 0) SHA1_Update(&c, b, blen);
    SHA1_Final(out, &c);
    c = h->out;
    SHA1_Update(&c, out, 20);
    SHA1_Final(out, &c);
}

// RFC 8018 PBKDF2 with HMAC-SHA1, first block only (20 bytes): a longer output would cost
// this side twice and an attacker, who needs one block, once
void
pbkdf2_hmac_sha1(const uint8_t *password, size_t passwordLen, const uint8_t *salt, size_t saltLen,
                 uint32_t iterations, uint8_t out[20])
{
    static const uint8_t blockOne[4] = {0, 0, 0, 1};
    HmacKey h;
    uint8_t u[20];
    uint32_t i;
    int j;
    hmacKey(&h, password, passwordLen);
    hmacRun(&h, salt, saltLen, blockOne, sizeof(blockOne), u);
    memcpy(out, u, 20);
    for (i = 1; i < iterations; i++)
    {
        hmacRun(&h, u, 20, NULL, 0, u);
        for (j = 0; j < 20; j++) out[j] ^= u[j];
    }
    totp_wipe(&h, sizeof(h));
    totp_wipe(u, sizeof(u));
}

uint32_t
enc_iterations(const uint8_t *file)
{
    return (uint32_t)file[8] << 24 | (uint32_t)file[9] << 16 | (uint32_t)file[10] << 8 | file[11];
}

// What can be told without the password: size, signature, version, a sane iteration count
int
enc_check(const uint8_t *file, size_t len)
{
    if (len < ENC_HEADER + ENC_TAG || len > ENC_MAX_FILE || memcmp(file, ENC_MAGIC, sizeof(ENC_MAGIC)) != 0)
        return ENC_BAD_FILE;
    uint32_t iterations = enc_iterations(file);
    return (iterations < 1 || iterations > ENC_MAX_ITERATIONS) ? ENC_BAD_FILE : ENC_OK;
}

// The whole file in memory (free() it), or NULL if it cannot be opened. One byte past
// ENC_MAX_FILE is read at most, so that a file that is too large fails enc_check().
uint8_t *
enc_load(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    uint8_t *file = malloc(ENC_MAX_FILE + 1);
    if (file != NULL)
        *len = fread(file, 1, ENC_MAX_FILE + 1, f);
    fclose(f);
    return file;
}

// Checks the password against the file and, only if the MAC is right, decrypts in place:
// the text is then the len - ENC_HEADER - ENC_TAG bytes at file + ENC_HEADER.
// ENC_BAD_MAC is a wrong password or a changed file; the two cannot be told apart.
int
enc_open(uint8_t *file, size_t len, const char *password, size_t passwordLen)
{
    if (enc_check(file, len) != ENC_OK)
        return ENC_BAD_FILE;

    HmacKey h;
    uint8_t mk[20], kEnc[20], kMac[20], tag[20], block[20] = {0};
    size_t macAt = len - ENC_TAG, i;
    pbkdf2_hmac_sha1((const uint8_t *)password, passwordLen, file + ENC_SALT_AT, ENC_SALT, enc_iterations(file), mk);
    hmacKey(&h, mk, sizeof(mk));
    hmacRun(&h, "TOTP4PSP enc", 12, NULL, 0, kEnc);
    hmacRun(&h, "TOTP4PSP mac", 12, NULL, 0, kMac);

    // Constant time: no early exit at the first byte that differs
    hmacKey(&h, kMac, sizeof(kMac));
    hmacRun(&h, file, macAt, NULL, 0, tag);
    uint8_t diff = 0;
    for (i = 0; i < ENC_TAG; i++) diff |= tag[i] ^ file[macAt + i];

    if (diff == 0)
    {
        hmacKey(&h, kEnc, sizeof(kEnc));
        for (i = 0; i < macAt - ENC_HEADER; i++)
        {
            if (i % 20 == 0)
            {
                uint32_t n = i / 20;
                uint8_t counter[4] = {n >> 24, n >> 16, n >> 8, n};
                hmacRun(&h, counter, sizeof(counter), NULL, 0, block);
            }
            file[ENC_HEADER + i] ^= block[i % 20];
        }
    }

    totp_wipe(&h, sizeof(h));
    totp_wipe(mk, sizeof(mk));
    totp_wipe(kEnc, sizeof(kEnc));
    totp_wipe(kMac, sizeof(kMac));
    totp_wipe(tag, sizeof(tag));
    totp_wipe(block, sizeof(block));
    return diff == 0 ? ENC_OK : ENC_BAD_MAC;
}

// Bytes of HMAC output for the key's algorithm: SHA1 (also when the URI names none), SHA256
// or SHA512, the three of RFC 6238. 0 for anything else.
static size_t
hashSize(const struct OTPKey *key)
{
    const char *a = key->algorithm;
    if (a == NULL || strcasecmp(a, "SHA1") == 0) return 20;
    if (strcasecmp(a, "SHA256") == 0) return 32;
    if (strcasecmp(a, "SHA512") == 0) return 64;
    return 0;
}

// Last `digits` decimal digits, 6 to 8 (see totp_supported)
static uint32_t
mod_hotp(uint32_t bin_code, int digits)
{
    uint32_t m = 1000000;
    while (digits-- > 6) m *= 10;
    return bin_code % m;
}

// RFC 4226 5.3: HMAC of the counter with the key's algorithm, cut to 31 bits.
// Only for a key that totp_supported() accepts, which is why it is not part of totp.h.
static int
calcToken(const struct OTPKey *key, uint64_t counter)
{
    uint8_t text[8];
    for (int i = 7; i >= 0; i--)
    {
        text[i] = (counter & 0xff);
        counter >>= 8;
    }

    // HMAC key is the decoded bytes, exactly secret_len of them (a 0x00 byte
    // inside the key is data, not a terminator).
    const uint8_t *secret = (const uint8_t *)key->secret;
    uint8_t output[64];
    size_t outLen = hashSize(key);

    if (outLen == 32)
        hmac_sha256(secret, key->secret_len, text, 8, output);
    else if (outLen == 64)
        hmac_sha512(secret, key->secret_len, text, 8, output);
    else
    {
        // The HMAC of the encrypted file code above: it wipes the key blocks it makes
        HmacKey h;
        outLen = 20;
        hmacKey(&h, secret, key->secret_len);
        hmacRun(&h, text, 8, NULL, 0, output);
        totp_wipe(&h, sizeof(h));
    }

    int offset = output[outLen-1] & 0xf;

    int bin_code = (output[offset] & 0x7f) << 24
        | (output[offset+1] & 0xff) << 16
        | (output[offset+2] & 0xff) <<  8
        | (output[offset+3] & 0xff);

    totp_wipe(output, sizeof(output));
    return bin_code;
}

// SHA1, SHA256 or SHA512, 6 to 8 digits, any period that parsed (1 to 255 s). Anything else
// must not show a code that would look valid but be wrong.
int
totp_supported(const struct OTPKey *key)
{
    return hashSize(key) != 0
        && key->digits >= DEFAULT_DIGITS && key->digits <= TOTP_MAX_DIGITS
        && key->period != 0;
}

void
totp_at(const struct OTPKey *key, time_t now, char out[TOTP_CODE_SIZE])
{
    if (totp_supported(key))
        snprintf(out, TOTP_CODE_SIZE, "%0*lu", key->digits,
                 (unsigned long)mod_hotp(calcToken(key, (uint64_t)now / key->period), key->digits));
    else
        strcpy(out, "------");
}

// The public seed of RFC 6238 appendix B: "1234567890" over and over, 64 bytes; SHA-1 takes the
// first 20, SHA-256 the first 32. Given as bytes, so that Base32 decoding is left to the host tests
// (in Base32 the secret scanner would flag it).
static const char RFC_SEED[] = "1234567890123456789012345678901234567890123456789012345678901234";

// RFC 6238 appendix B: the seeds and four instants with their codes, through the same code function
// as the real keys. SHA1 cut to 6 digits, which is what most keys are, then the three algorithms
// with 8. Returns how many codes it checked, TOTP_SELFTEST_CODES, or 0 if any was wrong: a loop
// that stops early cannot pass for the whole.
int
totp_selftest(void)
{
    static const uint32_t times[4] = {59, 1111111109, 1234567890, 2000000000};
    static const struct
    {
        const char *algorithm;
        int seedLen;   // the seed is the digits 1234567890 over and over, this many
        int digits;
        const char *code[4];
    } set[] = {
        {"SHA1", 20, 6, {"287082", "081804", "005924", "279037"}},
        {"SHA1", 20, 8, {"94287082", "07081804", "89005924", "69279037"}},
        {"SHA256", 32, 8, {"46119246", "68084774", "91819424", "90698825"}},
        {"SHA512", 64, 8, {"90693936", "25091201", "93441116", "38618901"}},
    };
    size_t i, j, checked = 0;
    for (i = 0; i < sizeof(set) / sizeof(set[0]); i++)
    {
        struct OTPKey key = {0};
        key.algorithm = (char *)set[i].algorithm;
        key.secret = (char *)RFC_SEED;
        key.secret_len = set[i].seedLen;
        key.digits = set[i].digits;
        key.period = DEFAULT_PERIOD;
        for (j = 0; j < 4; j++)
        {
            char out[TOTP_CODE_SIZE];
            totp_at(&key, times[j], out);
            if (strcmp(out, set[i].code[j]) != 0)
                return 0;
            checked++;
        }
    }
    return checked == TOTP_SELFTEST_CODES ? (int)checked : 0;
}

// Demo keys: one of each kind this program computes, on the public RFC seed, for seeing every kind on
// a PSP without touching the real keys (hold L and R while the program starts). Not a Base32 URI: built
// directly, like the self-test's keys.
struct OTPKey *
totp_demo(void)
{
    static const struct
    {
        const char *name, *algorithm;
        int seedLen, digits, period;
    } demo[] = {
        {"RFC test SHA1 6 digits", "SHA1", 20, 6, 30},
        {"RFC test SHA1 8 digits", "SHA1", 20, 8, 30},
        {"RFC test SHA256 8 digits", "SHA256", 32, 8, 30},
        {"RFC test SHA512 8 digits", "SHA512", 64, 8, 30},
        {"RFC test SHA1 60 s", "SHA1", 20, 6, 60},
        {"RFC test SHA256 7 digits", "SHA256", 32, 7, 30},
        {"RFC test SHA512 10 s", "SHA512", 64, 6, 10},
    };
    struct OTPKey *head = NULL, **cur = &head;
    size_t i;
    num_otp_keys = 0;
    num_skipped_lines = 0;
    for (i = 0; i < sizeof(demo) / sizeof(demo[0]); i++)
    {
        struct OTPKey *key = calloc(1, sizeof(struct OTPKey));
        key->name = strdup(demo[i].name);
        key->algorithm = strdup(demo[i].algorithm);
        key->secret = malloc(demo[i].seedLen);
        memcpy(key->secret, RFC_SEED, demo[i].seedLen);
        key->secret_len = demo[i].seedLen;
        key->digits = demo[i].digits;
        key->period = demo[i].period;
        *cur = key;
        cur = &key->next;
        num_otp_keys += 1;
    }
    return head;
}

// What the band shows for a key: its name, with the issuer in front ("Issuer: name") unless
// there is none or the name already starts with it, as in the usual "Issuer:account" label
void
totp_label(const struct OTPKey *key, char *out, size_t size)
{
    const char *iss = key->issuer;
    if (iss == NULL || iss[0] == '\0' || strncasecmp(key->name, iss, strlen(iss)) == 0)
        snprintf(out, size, "%s", key->name);
    else
        snprintf(out, size, "%s: %s", iss, key->name);
}

// "UTC-03:00  DST off": the PSP's time zone setting, in minutes from UTC, and its daylight saving
// setting. The PSP takes both off its local time to get UTC, so if either is wrong, so is every code.
void
totp_zone(int minutes, int dst, char *out, size_t size)
{
    int m = minutes < 0 ? -minutes : minutes;
    snprintf(out, size, "UTC%c%02d:%02d  DST %s", minutes < 0 ? '-' : '+', m / 60, m % 60, dst ? "on" : "off");
}

// Footer text: the UTC time the codes are computed from and the seconds the
// current code still lasts. Kept short: the PSP screen is 480 px wide. The PSP derives UTC from its local time, time zone
// and DST setting; if any of them is wrong, this line is where it shows.
void
totp_clock(time_t now, char *out, size_t size)
{
    struct tm utc;
    char stamp[24];
    gmtime_r(&now, &utc);
    strftime(stamp, sizeof(stamp), "%Y-%m-%d %H:%M:%S", &utc);
    snprintf(out, size, "UTC %s", stamp);
}
