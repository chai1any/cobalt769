#include "cobalt769.h"
#include <stdio.h>
#include <string.h>

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr, "line %d: %s\n", __LINE__, #expr); return 1; } } while (0)

int main(void) {
    uint8_t pk[COBALT769_PK_BYTES], derived[sizeof pk], seed[COBALT769_SEED_BYTES];
    uint8_t ct[COBALT769_CT_BYTES], ss[COBALT769_SS_BYTES], got[sizeof ss], rejected[sizeof ss];
    uint8_t msg[COBALT769_MSG_BYTES] = {0};
    cobalt769_expanded_key *key = NULL;
    CHECK(cobalt769_abi_version() == COBALT769_ABI_VERSION && cobalt769_msg_bytes() == sizeof msg);
    CHECK(strcmp(cobalt769_strerror(COBALT769_ERR_PUBLIC_KEY), "invalid public key encoding") == 0);
    CHECK(strcmp(cobalt769_strerror(100), "unknown status") == 0);
    CHECK(cobalt769_pk_bytes() == sizeof pk && cobalt769_seed_bytes() == sizeof seed);
    CHECK(cobalt769_ct_bytes() == sizeof ct && cobalt769_ss_bytes() == sizeof ss);
    CHECK(cobalt769_keygen(pk, seed) == 0);
    CHECK(cobalt769_keygen_from_seed(seed, derived) == 0 && memcmp(pk, derived, sizeof pk) == 0);
    CHECK(cobalt769_expand_checked(seed, sizeof seed - 1, &key) == COBALT769_ERR_LENGTH && key == NULL);
    CHECK(cobalt769_expand_checked(seed, sizeof seed, &key) == 0 && key != NULL);
    CHECK(cobalt769_expand_checked(seed, sizeof seed, &key) == COBALT769_ERR_OCCUPIED);
    CHECK(cobalt769_encaps_checked(pk, sizeof pk, ct, sizeof ct, ss, sizeof ss) == 0);
    CHECK(cobalt769_encaps_checked(pk, sizeof pk - 1, ct, sizeof ct, ss, sizeof ss) == COBALT769_ERR_LENGTH);
    CHECK(cobalt769_decaps_expanded_checked(key, ct, sizeof ct, got, sizeof got - 1) == COBALT769_ERR_LENGTH);
    CHECK(cobalt769_decaps_expanded_checked(key, ct, sizeof ct, got, sizeof got) == 0 && memcmp(got, ss, sizeof ss) == 0);
    CHECK(cobalt769_decaps_from_seed(seed, ct, got) == 0 && memcmp(ss, got, sizeof ss) == 0);
    CHECK(cobalt769_decaps_expanded(key, ct, got) == 0 && memcmp(ss, got, sizeof ss) == 0);
    ct[0] ^= 1;
    CHECK(cobalt769_decaps_expanded(key, ct, rejected) == 0 && memcmp(ss, rejected, sizeof ss) != 0);
    CHECK(cobalt769_decaps_from_seed(seed, ct, got) == 0 && memcmp(got, rejected, sizeof got) == 0);
    CHECK(cobalt769_expanded_key_free(key) == 0);
    key = NULL;
    memset(pk, 0, sizeof pk);
    memset(ct, 17, sizeof ct);
    memset(ss, 25, sizeof ss);
    CHECK(cobalt769_encaps(pk, ct, ss) == COBALT769_ERR_PUBLIC_KEY);
    CHECK(cobalt769_encaps_deterministic(pk, msg, ct, ss) == COBALT769_ERR_PUBLIC_KEY);
    for (size_t i = 0; i < sizeof ct; ++i) CHECK(ct[i] == 17);
    for (size_t i = 0; i < sizeof ss; ++i) CHECK(ss[i] == 25);
    memset(pk, 0xff, sizeof pk);
    CHECK(cobalt769_encaps(pk, ct, ss) == COBALT769_ERR_PUBLIC_KEY);
    CHECK(cobalt769_encaps_deterministic(pk, msg, ct, ss) == COBALT769_ERR_PUBLIC_KEY);
    CHECK(cobalt769_keygen(pk, NULL) == COBALT769_ERR_NULL);
    CHECK(cobalt769_keygen_from_seed(NULL, pk) == COBALT769_ERR_NULL);
    CHECK(cobalt769_encaps(pk, NULL, ss) == COBALT769_ERR_NULL);
    CHECK(cobalt769_encaps_deterministic(pk, NULL, ct, ss) == COBALT769_ERR_NULL);
    CHECK(cobalt769_decaps_from_seed(seed, ct, NULL) == COBALT769_ERR_NULL);
    CHECK(cobalt769_expand(NULL, &key) == COBALT769_ERR_NULL && key == NULL);
    CHECK(cobalt769_decaps_expanded(NULL, ct, ss) == COBALT769_ERR_NULL);
    CHECK(cobalt769_expanded_key_free(NULL) == COBALT769_OK);
    cobalt769_secure_wipe(seed, sizeof seed);
    cobalt769_secure_wipe(ss, sizeof ss);
    cobalt769_secure_wipe(got, sizeof got);
    cobalt769_secure_wipe(rejected, sizeof rejected);
    cobalt769_secure_wipe(NULL, 0);
    for (size_t i = 0; i < sizeof ss; ++i) CHECK(ss[i] == 0);
    puts("PASS: C ABI");
    return 0;
}
