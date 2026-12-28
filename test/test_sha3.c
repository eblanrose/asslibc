#define ASSLIBC_IMPLEMENTATION
#include "../asslibc.h"
#include "utest.h"

static void test_sha3(void) {
    utest_begin("sha3");
    {
        const char *v = "abc";
        uint8_t want[32], got[32];
        utest_hexbytes("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", want, 32);
        assl_hash_one(ASSL_H_SHA3_256, v, strlen(v), got);
        utest_eq(got, want, 32, "sha3-256(abc) via ops table");
    }
    {
        const char *v = "";
        uint8_t want[32], got[32];
        utest_hexbytes("a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a", want, 32);
        assl_hash_one(ASSL_H_SHA3_256, v, strlen(v), got);
        utest_eq(got, want, 32, "sha3-256(empty)");
    }
    {
        const char *v = "abc";
        uint8_t want[28], got[28];
        utest_hexbytes("e642824c3f8cf24ad09234ee7d3c766fc9a3a5168d0c94ad73b46fdf", want, 28);
        assl_hash_one(ASSL_H_SHA3_224, v, strlen(v), got);
        utest_eq(got, want, 28, "sha3-224(abc)");
    }
    {
        const char *v = "abc";
        uint8_t want[48], got[48];
        utest_hexbytes("ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25", want, 48);
        assl_hash_one(ASSL_H_SHA3_384, v, strlen(v), got);
        utest_eq(got, want, 48, "sha3-384(abc)");
    }
    {
        const char *v = "abc";
        uint8_t want[64], got[64];
        utest_hexbytes("b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0", want, 64);
        assl_hash_one(ASSL_H_SHA3_512, v, strlen(v), got);
        utest_eq(got, want, 64, "sha3-512(abc)");
    }

    {
        uint8_t want[32], got[32];
        utest_hexbytes("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532", want, 32);
        assl_sha3_ctx c;
        uint8_t chunk[2] = {'a', 'b'};
        assl_sha3_256_init(&c);
        assl_sha3_256_update(&c, chunk, 2);
        assl_sha3_256_update(&c, "c", 1);
        assl_sha3_256_final(&c, got);
        utest_eq(got, want, 32, "sha3-256 streaming split");
    }
    utest_bool(utest_end() == 0, "all sha3 cases");
}

int main(void) {
    test_sha3();
    return utest_finish("SHA3");
}
