#include "asslibc.h"
#include <string.h>

void assl_rc4_init(assl_rc4_ctx *ctx, const uint8_t *key, size_t keylen)
{
    unsigned int i, j;
    uint8_t t;
    if (!ctx || !key || keylen == 0) return;
    for (i = 0; i < 256; i++) ctx->s[i] = (uint8_t)i;
    j = 0;
    for (i = 0; i < 256; i++) {
        j = (j + ctx->s[i] + key[i % keylen]) & 0xff;
        t = ctx->s[i]; ctx->s[i] = ctx->s[j]; ctx->s[j] = t;
    }
    ctx->i = 0;
    ctx->j = 0;
}

void assl_rc4_crypt(assl_rc4_ctx *ctx, const uint8_t *in, uint8_t *out, size_t len)
{
    unsigned int i = ctx->i, j = ctx->j;
    uint8_t t;
    for (size_t n = 0; n < len; n++) {
        i = (i + 1) & 0xff;
        j = (j + ctx->s[i]) & 0xff;
        t = ctx->s[i]; ctx->s[i] = ctx->s[j]; ctx->s[j] = t;
        out[n] = in[n] ^ ctx->s[(ctx->s[i] + ctx->s[j]) & 0xff];
    }
    ctx->i = (uint8_t)i;
    ctx->j = (uint8_t)j;
}
