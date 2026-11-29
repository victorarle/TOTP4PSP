// Host test driver: host <OTPAUTH_KEYS file> <unix time>  |  host --clock <unix time>
//                   host --selftest  |  host --zone <minutes> <0|1>
//                   host --labels <OTPAUTH_KEYS file>   (one label per account, as the band shows it)
// Prints "<name> <code>" for each account, through the same totp_code() as main.c.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../totp.h"

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--clock") == 0) {
        char clock[48];
        totp_clock((time_t)strtoll(argv[2], NULL, 10), clock, sizeof(clock));
        puts(clock);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--selftest") == 0) {
        puts(totp_selftest() ? "self-test ok" : "self-test failed");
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
    if (argc != 3) { fprintf(stderr, "usage: %s file time\n", argv[0]); return 2; }
    uint32_t counter = strtoul(argv[2], NULL, 10) / 30;
    for (struct OTPKey *k = readOTPFile(argv[1]); k != NULL; k = k->next) {
        char code[7];
        totp_code(k, counter, code);
        printf("%s %s\n", k->name, code);
    }
    return 0;
}
