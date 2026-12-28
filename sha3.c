

#include "asslibc.h"

typedef uint64_t tKeccakLane;

#ifndef LITTLE_ENDIAN

static uint64_t load64(const uint8_t *x)
{
    int i;
    uint64_t u=0;

    for(i=7; i>=0; --i) {
        u <<= 8;
        u |= x[i];
    }
    return u;
}


static void store64(uint8_t *x, uint64_t u)
{
    unsigned int i;

    for(i=0; i<8; ++i) {
        x[i] = u;
        u >>= 8;
    }
}


static void xor64(uint8_t *x, uint64_t u)
{
    unsigned int i;

    for(i=0; i<8; ++i) {
        x[i] ^= u;
        u >>= 8;
    }
}
#endif


#define ROL64(a, offset) ((((uint64_t)a) << offset) ^ (((uint64_t)a) >> (64-offset)))
#define i(x, y) ((x)+5*(y))

#ifdef LITTLE_ENDIAN
    #define readLane(x, y)          (((tKeccakLane*)state)[i(x, y)])
    #define writeLane(x, y, lane)   (((tKeccakLane*)state)[i(x, y)]) = (lane)
    #define XORLane(x, y, lane)     (((tKeccakLane*)state)[i(x, y)]) ^= (lane)
#else
    #define readLane(x, y)          load64((uint8_t*)state+sizeof(tKeccakLane)*i(x, y))
    #define writeLane(x, y, lane)   store64((uint8_t*)state+sizeof(tKeccakLane)*i(x, y), lane)
    #define XORLane(x, y, lane)     xor64((uint8_t*)state+sizeof(tKeccakLane)*i(x, y), lane)
#endif


int LFSR86540(uint8_t *LFSR)
{
    int result = ((*LFSR) & 0x01) != 0;
    if (((*LFSR) & 0x80) != 0)

        (*LFSR) = ((*LFSR) << 1) ^ 0x71;
    else
        (*LFSR) <<= 1;
    return result;
}


void KeccakF1600_StatePermute(void *state)
{
    unsigned int round, x, y, j, t;
    uint8_t LFSRstate = 0x01;

    for(round=0; round<24; round++) {
        {
            tKeccakLane C[5], D;


            for(x=0; x<5; x++)
                C[x] = readLane(x, 0) ^ readLane(x, 1) ^ readLane(x, 2) ^ readLane(x, 3) ^ readLane(x, 4);
            for(x=0; x<5; x++) {

                D = C[(x+4)%5] ^ ROL64(C[(x+1)%5], 1);

                for (y=0; y<5; y++)
                    XORLane(x, y, D);
            }
        }

        {
            tKeccakLane current, temp;

            x = 1; y = 0;
            current = readLane(x, y);

            for(t=0; t<24; t++) {

                unsigned int r = ((t+1)*(t+2)/2)%64;

                unsigned int Y = (2*x+3*y)%5; x = y; y = Y;

                temp = readLane(x, y);
                writeLane(x, y, ROL64(current, r));
                current = temp;
            }
        }

        {
            tKeccakLane temp[5];
            for(y=0; y<5; y++) {

                for(x=0; x<5; x++)
                    temp[x] = readLane(x, y);

                for(x=0; x<5; x++)
                    writeLane(x, y, temp[x] ^((~temp[(x+1)%5]) & temp[(x+2)%5]));
            }
        }

        {
            for(j=0; j<7; j++) {
                unsigned int bitPosition = (1<<j)-1;
                if (LFSR86540(&LFSRstate))
                    XORLane(0, 0, (tKeccakLane)1<<bitPosition);
            }
        }
    }
}


static unsigned sha3_rate(unsigned mdlen) {
    return 200 - 2 * mdlen;
}

static void sha3_compress_block(assl_sha3_ctx *c) {
    KeccakF1600_StatePermute(c->st);
}

static void sha3_absorb(assl_sha3_ctx *c, const uint8_t *block, unsigned rate) {
    unsigned i;
    for (i = 0; i < rate; i++) {
        unsigned shift = (i & 7) * 8;
        c->st[i >> 3] ^= (uint64_t)block[i] << shift;
    }
    sha3_compress_block(c);
}

static void sha3_update(assl_sha3_ctx *c, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    unsigned rate = sha3_rate(c->mdlen);
    while (len > 0) {
        if (c->buflen == rate) {
            sha3_absorb(c, c->buf, rate);
            c->buflen = 0;
        }
        {
            size_t n = len;
            if (n > rate - c->buflen) n = rate - c->buflen;
            memcpy(c->buf + c->buflen, p, n);
            c->buflen += n;
            p += n;
            len -= n;
        }
    }
}

static void sha3_final(assl_sha3_ctx *c, uint8_t *out) {
    unsigned rate = sha3_rate(c->mdlen);
    unsigned i;
    if (c->buflen == rate) {
        sha3_absorb(c, c->buf, rate);
        c->buflen = 0;
    }
    memset(c->buf + c->buflen, 0, rate - c->buflen);
    c->buf[c->buflen] ^= 0x06;
    c->buf[rate - 1] ^= 0x80;
    sha3_absorb(c, c->buf, rate);
    for (i = 0; i < c->mdlen; i++) {
        unsigned shift = (i & 7) * 8;
        out[i] = (uint8_t)((c->st[i >> 3] >> shift) & 0xFF);
    }
}


void assl_sha3_224_init(assl_sha3_ctx *c) {
    unsigned i;
    c->mdlen = 28;
    for (i = 0; i < 25; i++) c->st[i] = 0;
    c->buflen = 0;
}
void assl_sha3_256_init(assl_sha3_ctx *c) {
    unsigned i;
    c->mdlen = 32;
    for (i = 0; i < 25; i++) c->st[i] = 0;
    c->buflen = 0;
}
void assl_sha3_384_init(assl_sha3_ctx *c) {
    unsigned i;
    c->mdlen = 48;
    for (i = 0; i < 25; i++) c->st[i] = 0;
    c->buflen = 0;
}
void assl_sha3_512_init(assl_sha3_ctx *c) {
    unsigned i;
    c->mdlen = 64;
    for (i = 0; i < 25; i++) c->st[i] = 0;
    c->buflen = 0;
}

void assl_sha3_224_update(assl_sha3_ctx *c, const void *data, size_t len) { sha3_update(c, data, len); }
void assl_sha3_256_update(assl_sha3_ctx *c, const void *data, size_t len) { sha3_update(c, data, len); }
void assl_sha3_384_update(assl_sha3_ctx *c, const void *data, size_t len) { sha3_update(c, data, len); }
void assl_sha3_512_update(assl_sha3_ctx *c, const void *data, size_t len) { sha3_update(c, data, len); }

void assl_sha3_224_final(assl_sha3_ctx *c, uint8_t out[28]) { sha3_final(c, out); }
void assl_sha3_256_final(assl_sha3_ctx *c, uint8_t out[32]) { sha3_final(c, out); }
void assl_sha3_384_final(assl_sha3_ctx *c, uint8_t out[48]) { sha3_final(c, out); }
void assl_sha3_512_final(assl_sha3_ctx *c, uint8_t out[64]) { sha3_final(c, out); }
