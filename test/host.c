// Host test driver: host <OTPAUTH_KEYS file> <unix time>  |  host --clock <unix time>
//                   host --selftest  |  host --zone <minutes> <0|1>
//                   host --labels <OTPAUTH_KEYS file>   (one label per account, as the band shows it)
//                   host --pbkdf2 <password, hex> <salt, hex> <iterations>   (20 bytes, in hex)
//                   host --enc <OTPAUTH_KEYS.ENC file> <password> <unix time>
//                   host --reread <OTPAUTH_KEYS file>   (keys and skipped lines, read twice with totp_free() between)
//                   host --sha 256|512 <a, hex> <b, hex>      (hash of a followed by b, in hex)
//                   host --hmac 256|512 <key, hex> <message, hex>
//                   host --demo <unix time>   (the demo keys, "<name> <code>", as main.c shows them)
// Prints "<name> <code>" for each account, through the same totp_at() as main.c.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../totp.h"
#include "../sha2.h"

// Bytes from hex, in a block of exactly their size, so that the sanitizer catches any access past the end
static uint8_t *unhex(const char *hex, size_t *len)
{
    *len = strlen(hex) / 2;
    uint8_t *bytes = malloc(*len ? *len : 1);
    for (size_t i = 0; i < *len; i++) sscanf(hex + 2 * i, "%2hhx", &bytes[i]);
    return bytes;
}

int main(int argc, char **argv)
{
    if (argc == 5 && (strcmp(argv[1], "--sha") == 0 || strcmp(argv[1], "--hmac") == 0)) {
        size_t alen, blen, size = atoi(argv[2]) / 8;
        uint8_t *a = unhex(argv[3], &alen), *b = unhex(argv[4], &blen), *out = malloc(size);
        if (argv[1][2] == 's')
            (size == 32 ? sha256 : sha512)(a, alen, b, blen, out);
        else
            (size == 32 ? hmac_sha256 : hmac_sha512)(a, alen, b, blen, out);
        for (size_t i = 0; i < size; i++) printf("%02x", out[i]);
        puts("");
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--clock") == 0) {
        char clock[48];
        totp_clock((time_t)strtoll(argv[2], NULL, 10), clock, sizeof(clock));
        puts(clock);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        int n = totp_selftest();
        n ? printf("self-test ok, %d codes\n", n) : puts("self-test failed");
        return 0;
    }
    if (argc == 4 && strcmp(argv[1], "--zone") == 0) {
        char zone[24];
        totp_zone(atoi(argv[2]), atoi(argv[3]), zone, sizeof(zone));
        puts(zone);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--labels") == 0) {
        for (struct OTPKey *k = readOTPFile(argv[2]); k != NULL; k = k->next) {
            char label[16];   // small on purpose: the last case is cut to fit
            totp_label(k, label, sizeof(label));
            puts(label);
        }
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--demo") == 0) {
        time_t now = (time_t)strtoll(argv[2], NULL, 10);
        struct OTPKey *keys = totp_demo();
        for (struct OTPKey *k = keys; k != NULL; k = k->next) {
            char code[TOTP_CODE_SIZE];
            totp_at(k, now, code);
            printf("%s %s\n", k->name, code);
        }
        totp_free(keys);
        return 0;
    }
    if (argc == 3 && strcmp(argv[1], "--reread") == 0) {
        for (int pass = 0; pass < 2; pass++) {
            struct OTPKey *keys = readOTPFile(argv[2]);
            printf("%d keys, %d skipped%s", num_otp_keys, num_skipped_lines, pass ? "\n" : "; ");
            totp_free(keys);
        }
        printf("%d keys, %d skipped\n", num_otp_keys, num_skipped_lines);
        return 0;
    }
    if (argc == 5 && strcmp(argv[1], "--pbkdf2") == 0) {
        uint8_t in[2][256], out[20];
        size_t len[2];
        for (int a = 0; a < 2; a++) {
            len[a] = strlen(argv[2 + a]) / 2;
            for (size_t i = 0; i < len[a]; i++) sscanf(argv[2 + a] + 2 * i, "%2hhx", &in[a][i]);
        }
        pbkdf2_hmac_sha1(in[0], len[0], in[1], len[1], strtoul(argv[4], NULL, 10), out);
        for (int i = 0; i < 20; i++) printf("%02x", out[i]);
        puts("");
        return 0;
    }
    struct OTPKey *keys;
    if (argc == 5 && strcmp(argv[1], "--enc") == 0) {
        // As main.c does: load, check without the password, open, read the lines
        size_t len = 0;
        uint8_t *file = enc_load(argv[2], &len);
        if (file == NULL) { puts("no file"); return 0; }
        // An exact copy, so that the sanitizer catches any access past the end of the file
        uint8_t *exact = malloc(len ? len : 1);
        memcpy(exact, file, len);
        free(file);
        if (enc_check(exact, len) != ENC_OK) { puts("not a valid file"); return 0; }
        int r = enc_open(exact, len, argv[3], strlen(argv[3]));
        if (r != ENC_OK) { puts(r == ENC_BAD_MAC ? "wrong password or damaged file" : "not a valid file"); return 0; }
        keys = readOTPText((char *)exact + ENC_HEADER, len - ENC_HEADER - ENC_TAG);
        argv[2] = argv[4];
    }
    else if (argc == 3)
        keys = readOTPFile(argv[1]);
    else { fprintf(stderr, "usage: %s file time\n", argv[0]); return 2; }
    time_t now = (time_t)strtoll(argv[2], NULL, 10);
    for (struct OTPKey *k = keys; k != NULL; k = k->next) {
        char code[TOTP_CODE_SIZE];
        totp_at(k, now, code);
        printf("%s %s\n", k->name, code);
    }
    return 0;
}
