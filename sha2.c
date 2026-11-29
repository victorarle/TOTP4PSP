// SHA-256 and SHA-512 (FIPS 180-4) and HMAC with them (RFC 2104). See sha2.h.
//
// Kept small rather than fast: a TOTP code is one HMAC of 8 bytes, a handful of blocks.
// The message is not copied into a buffer; each block is read off it byte by byte, padding
// included (paddedByte), so there is no context to carry and nothing to finalize.
#include <string.h>

#include "sha2.h"

// Zero memory in a way the compiler may not drop: the blocks below hold the key, or words made from it
static void
wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) *v++ = 0;
}

#define ROR32(x, n) ((x) >> (n) | (x) << (32 - (n)))
#define ROR64(x, n) ((x) >> (n) | (x) << (64 - (n)))

// First 32 (SHA-256) and 64 (SHA-512) bits of the fractional parts of the cube roots of the first primes
static const uint32_t K256[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static const uint64_t K512[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL,
};

// Byte `p` of the padded message (FIPS 180-4, 5.1), `padded` bytes in all: a, b, 0x80, zeros, and
// the length in bits in the last 8 bytes. SHA-512 keeps 16 bytes for the length; the first 8 are
// zero for any length that fits in memory.
static uint8_t
paddedByte(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, size_t p, size_t padded)
{
    size_t len = alen + blen;
    if (p < alen) return a[p];
    if (p < len) return b[p - alen];
    if (p == len) return 0x80;
    if (p >= padded - 8) return (uint8_t)((uint64_t)len * 8 >> 8 * (padded - 1 - p));
    return 0;
}

void
sha256(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[32])
{
    uint32_t h[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    size_t padded = ((alen + blen + 8) / 64 + 1) * 64, at;
    int i;
    for (at = 0; at < padded; at += 64)
    {
        uint32_t w[64], s[8];
        for (i = 0; i < 64; i++)
            w[i / 4] = (i % 4 ? w[i / 4] << 8 : 0) | paddedByte(a, alen, b, blen, at + i, padded);
        for (i = 16; i < 64; i++)
            w[i] = w[i - 16] + (ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ w[i - 15] >> 3)
                 + w[i - 7] + (ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ w[i - 2] >> 10);
        // s[0..7] are the working variables a..h of the standard
        memcpy(s, h, sizeof(s));
        for (i = 0; i < 64; i++)
        {
            uint32_t t1 = s[7] + (ROR32(s[4], 6) ^ ROR32(s[4], 11) ^ ROR32(s[4], 25))
                        + ((s[4] & s[5]) ^ (~s[4] & s[6])) + K256[i] + w[i];
            uint32_t t2 = (ROR32(s[0], 2) ^ ROR32(s[0], 13) ^ ROR32(s[0], 22))
                        + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            memmove(s + 1, s, 7 * sizeof(s[0]));
            s[4] += t1;
            s[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += s[i];
        wipe(w, sizeof(w));
        wipe(s, sizeof(s));
    }
    for (i = 0; i < 32; i++) out[i] = (uint8_t)(h[i / 4] >> (24 - 8 * (i % 4)));
    wipe(h, sizeof(h));
}

void
sha512(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen, uint8_t out[64])
{
    uint64_t h[8] = {0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
                     0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL, 0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};
    size_t padded = ((alen + blen + 16) / 128 + 1) * 128, at;
    int i;
    for (at = 0; at < padded; at += 128)
    {
        uint64_t w[80], s[8];
        for (i = 0; i < 128; i++)
            w[i / 8] = (i % 8 ? w[i / 8] << 8 : 0) | paddedByte(a, alen, b, blen, at + i, padded);
        for (i = 16; i < 80; i++)
            w[i] = w[i - 16] + (ROR64(w[i - 15], 1) ^ ROR64(w[i - 15], 8) ^ w[i - 15] >> 7)
                 + w[i - 7] + (ROR64(w[i - 2], 19) ^ ROR64(w[i - 2], 61) ^ w[i - 2] >> 6);
        memcpy(s, h, sizeof(s));
        for (i = 0; i < 80; i++)
        {
            uint64_t t1 = s[7] + (ROR64(s[4], 14) ^ ROR64(s[4], 18) ^ ROR64(s[4], 41))
                        + ((s[4] & s[5]) ^ (~s[4] & s[6])) + K512[i] + w[i];
            uint64_t t2 = (ROR64(s[0], 28) ^ ROR64(s[0], 34) ^ ROR64(s[0], 39))
                        + ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
            memmove(s + 1, s, 7 * sizeof(s[0]));
            s[4] += t1;
            s[0] = t1 + t2;
        }
        for (i = 0; i < 8; i++) h[i] += s[i];
        wipe(w, sizeof(w));
        wipe(s, sizeof(s));
    }
    for (i = 0; i < 64; i++) out[i] = (uint8_t)(h[i / 8] >> (56 - 8 * (i % 8)));
    wipe(h, sizeof(h));
}

typedef void (*Hash)(const uint8_t *, size_t, const uint8_t *, size_t, uint8_t *);

// RFC 2104 for a hash with blocks of `block` bytes and `size` bytes of output
static void
hmac(Hash hash, size_t block, size_t size, const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen,
     uint8_t *out)
{
    uint8_t k[128] = {0}, pad[128], inner[64];
    size_t i;
    // A key longer than a block is replaced by its hash
    if (keyLen > block)
        hash(key, keyLen, NULL, 0, k);
    else
        memcpy(k, key, keyLen);
    for (i = 0; i < block; i++) pad[i] = k[i] ^ 0x36;
    hash(pad, block, msg, msgLen, inner);
    for (i = 0; i < block; i++) pad[i] = k[i] ^ 0x5c;
    hash(pad, block, inner, size, out);
    wipe(k, sizeof(k));
    wipe(pad, sizeof(pad));
    wipe(inner, sizeof(inner));
}

void
hmac_sha256(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen, uint8_t out[32])
{
    hmac(sha256, 64, 32, key, keyLen, msg, msgLen, out);
}

void
hmac_sha512(const uint8_t *key, size_t keyLen, const uint8_t *msg, size_t msgLen, uint8_t out[64])
{
    hmac(sha512, 128, 64, key, keyLen, msg, msgLen, out);
}
