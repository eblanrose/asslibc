#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "utest.h"
#include "asslibc.h"

static void check(const char *name, size_t outlen, const void *msg, size_t msglen,
                  const void *key, size_t keylen, const char *expect_hex)
{
    uint8_t out[64];
    uint8_t expect[64];
    memset(out, 0, sizeof out);
    size_t elen = strlen(expect_hex) / 2;
    utest_bool(elen == outlen && elen <= 64, "expect_len");
    utest_bool(utest_hexbytes(expect_hex, expect, 64) == (int)elen, "expect_hex");

    assl_blake2b_ctx ctx;
    int rc = assl_blake2b_init_key(&ctx, outlen, key, keylen);
    utest_bool(rc == 0, name);
    rc = assl_blake2b_update(&ctx, msg, msglen);
    utest_bool(rc == 0, "update");
    rc = assl_blake2b_final(&ctx, out);
    utest_bool(rc == 0, "final");
    utest_eq(out, expect, outlen, name);


    uint8_t out2[64];
    memset(out2, 0, sizeof out2);
    rc = assl_blake2b(out2, outlen, msg, msglen, key, keylen);
    utest_bool(rc == 0, "oneshot_rc");
    utest_eq(out2, expect, outlen, "oneshot");
}

static void test_streaming(void)
{
    const char *msg = "abc";
    const char *expect_hex = "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
    uint8_t expect[64];
    utest_bool(utest_hexbytes(expect_hex, expect, 64) == 64, "expect_hex");
    assl_blake2b_ctx ctx;
    assl_blake2b_init(&ctx, 64);
    assl_blake2b_update(&ctx, "a", 1);
    assl_blake2b_update(&ctx, "b", 1);
    assl_blake2b_update(&ctx, "c", 1);
    uint8_t out[64];
    assl_blake2b_final(&ctx, out);
    utest_eq(out, expect, 64, "blake2b-512 streaming abc");
    (void)msg;
}

static void test_long(void)
{

    static uint8_t buf[1000];
    memset(buf, 'a', sizeof buf);
    assl_blake2b_ctx ctx;
    assl_blake2b_init(&ctx, 64);
    for (int i = 0; i < 1000; i++)
        assl_blake2b_update(&ctx, buf, sizeof buf);
    uint8_t out[64];
    assl_blake2b_final(&ctx, out);
    const char *expect_hex = "98fb3efb7206fd19ebf69b6f312cf7b64e3b94dbe1a17107913975a793f177e1d077609d7fba363cbba00d05f7aa4e4fa8715d6428104c0a75643b0ff3fd3eaf";
    uint8_t expect[64];
    utest_bool(utest_hexbytes(expect_hex, expect, 64) == 64, "expect_hex");
    utest_eq(out, expect, 64, "blake2b-512 1M a");
}

static void test_registry(void)
{
    const char *msg = "abc";
    uint8_t expect512[64], expect256[32], out[64];
    utest_bool(utest_hexbytes("ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923", expect512, 64) == 64, "expect");
    utest_bool(utest_hexbytes("bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319", expect256, 32) == 32, "expect");

    const assl_hash_ops *op = assl_hash_ops_of(ASSL_H_BLAKE2B_512);
    utest_bool(op != NULL && op->out_size == 64 && op->block_size == 128, "blake2b-512 ops");
    assl_hash_one(ASSL_H_BLAKE2B_512, msg, 3, out);
    utest_eq(out, expect512, 64, "blake2b-512 via registry");

    op = assl_hash_ops_of(ASSL_H_BLAKE2B_256);
    utest_bool(op != NULL && op->out_size == 32, "blake2b-256 ops");
    assl_hash_one(ASSL_H_BLAKE2B_256, msg, 3, out);
    utest_eq(out, expect256, 32, "blake2b-256 via registry");


    const uint8_t key[] = "key";
    uint8_t mac[64], mac2[64];
    assl_hmac_ctx h;
    assl_hmac_init(&h, ASSL_H_BLAKE2B_512, key, 3);
    assl_hmac_update(&h, (const uint8_t *)msg, 3);
    assl_hmac_final(&h, mac);

    assl_hmac_init(&h, ASSL_H_BLAKE2B_512, key, 3);
    assl_hmac_update(&h, (const uint8_t *)msg, 3);
    assl_hmac_final(&h, mac2);
    utest_eq(mac, mac2, 64, "hmac-blake2b deterministic");
}

int main(void)
{
    utest_begin("blake2b");

    check("blake2b-512 empty", 64, "", 0, NULL, 0,
          "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
    check("blake2b-512 abc", 64, "abc", 3, NULL, 0,
          "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
    check("blake2b-256 empty", 32, "", 0, NULL, 0,
          "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8");
    check("blake2b-256 abc", 32, "abc", 3, NULL, 0,
          "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319");
    check("blake2b-512 keyed", 64, "abc", 3, "key", 3,
          "5c6a9a4ae911c02fb7e71a991eb9aea371ae993d4842d206e6020d46f5e41358c6d5c277c110ef86c959ed63e6ecaaaceaaff38019a43264ae06acf73b9550b1");

    test_streaming();
    test_long();
    test_registry();

    return utest_end();
}
