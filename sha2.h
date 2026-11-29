// SHA-256 and SHA-512 (FIPS 180-4) and HMAC with them (RFC 2104): what TOTP needs besides
// the SHA-1 of hmac-sha1/. Written for this program; tested on the host (see test/).
#ifndef SHA2_H
#define SHA2_H

#include <stddef.h>
#include <stdint.h>

// Hash of `a` followed by `b`; either may be empty
void sha256(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32]);
void sha512(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[64]);

void hmac_sha256(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen, uint8_t out[32]);
void hmac_sha512(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen, uint8_t out[64]);

#endif
