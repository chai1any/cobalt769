/*
 * Real OpenSSL 3.5+ Loadable KEM Provider for Cobalt-769 (OSSL_OP_KEM + OSSL_OP_KEYMGMT).
 *
 * Exposes "COBALT769" through OpenSSL's standard EVP_PKEY_keygen / EVP_PKEY_encapsulate /
 * EVP_PKEY_decapsulate APIs so any OpenSSL 3.5 application can load it via OSSL_PROVIDER_load.
 */

#include <stdlib.h>
#include <string.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include "cobalt769.h"

typedef struct {
    int has_pk;
    int has_sk;
    uint8_t pk[COBALT769_PK_BYTES];
    uint8_t seed[COBALT769_SEED_BYTES];
    cobalt769_expanded_key *expanded;
} COBALT769_KEY;

typedef struct {
    COBALT769_KEY *key;
} COBALT769_KEM_CTX;

static void *cobalt_key_new(void *provctx) {
    (void)provctx;
    return calloc(1, sizeof(COBALT769_KEY));
}

static void cobalt_key_free(void *vkey) {
    COBALT769_KEY *k = (COBALT769_KEY *)vkey;
    if (!k) return;
    if (k->expanded) cobalt769_expanded_key_free(k->expanded);
    cobalt769_secure_wipe(k->seed, sizeof(k->seed));
    free(k);
}

static int cobalt_key_has(const void *vkey, int selection) {
    const COBALT769_KEY *k = (const COBALT769_KEY *)vkey;
    if (!k) return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PRIVATE_KEY) && !k->has_sk) return 0;
    if ((selection & OSSL_KEYMGMT_SELECT_PUBLIC_KEY) && !k->has_pk) return 0;
    return 1;
}

static void *cobalt_gen_init(void *provctx, int selection, const OSSL_PARAM params[]) {
    (void)provctx; (void)selection; (void)params;
    return calloc(1, sizeof(int));
}

static void *cobalt_gen(void *genctx, OSSL_CALLBACK *cb, void *cbarg) {
    (void)genctx; (void)cb; (void)cbarg;
    COBALT769_KEY *k = calloc(1, sizeof(COBALT769_KEY));
    if (!k) return NULL;
    if (cobalt769_keygen(k->pk, k->seed) != COBALT769_OK ||
        cobalt769_expand(k->seed, &k->expanded) != COBALT769_OK) {
        cobalt_key_free(k);
        return NULL;
    }
    k->has_pk = 1;
    k->has_sk = 1;
    return k;
}

static void cobalt_gen_cleanup(void *genctx) {
    free(genctx);
}

static const OSSL_DISPATCH cobalt_keymgmt_funcs[] = {
    { OSSL_FUNC_KEYMGMT_NEW, (void (*)(void))cobalt_key_new },
    { OSSL_FUNC_KEYMGMT_FREE, (void (*)(void))cobalt_key_free },
    { OSSL_FUNC_KEYMGMT_HAS, (void (*)(void))cobalt_key_has },
    { OSSL_FUNC_KEYMGMT_GEN_INIT, (void (*)(void))cobalt_gen_init },
    { OSSL_FUNC_KEYMGMT_GEN, (void (*)(void))cobalt_gen },
    { OSSL_FUNC_KEYMGMT_GEN_CLEANUP, (void (*)(void))cobalt_gen_cleanup },
    { 0, NULL }
};

static void *cobalt_kem_newctx(void *provctx) {
    (void)provctx;
    return calloc(1, sizeof(COBALT769_KEM_CTX));
}

static void cobalt_kem_freectx(void *vctx) {
    free(vctx);
}

static int cobalt_kem_encap_init(void *vctx, void *vkey, const OSSL_PARAM params[]) {
    (void)params;
    COBALT769_KEM_CTX *ctx = (COBALT769_KEM_CTX *)vctx;
    COBALT769_KEY *k = (COBALT769_KEY *)vkey;
    if (!ctx || !k || !k->has_pk) return 0;
    ctx->key = k;
    return 1;
}

static int cobalt_kem_encapsulate(void *vctx, unsigned char *out, size_t *outlen,
                                  unsigned char *secret, size_t *secretlen) {
    COBALT769_KEM_CTX *ctx = (COBALT769_KEM_CTX *)vctx;
    if (!ctx || !ctx->key || !ctx->key->has_pk) return 0;
    if (out == NULL) {
        if (outlen) *outlen = COBALT769_CT_BYTES;
        if (secretlen) *secretlen = COBALT769_SS_BYTES;
        return 1;
    }
    if (!outlen || *outlen < COBALT769_CT_BYTES || !secret || !secretlen || *secretlen < COBALT769_SS_BYTES)
        return 0;
    if (cobalt769_encaps(ctx->key->pk, out, secret) != COBALT769_OK) return 0;
    *outlen = COBALT769_CT_BYTES;
    *secretlen = COBALT769_SS_BYTES;
    return 1;
}

static int cobalt_kem_decap_init(void *vctx, void *vkey, const OSSL_PARAM params[]) {
    (void)params;
    COBALT769_KEM_CTX *ctx = (COBALT769_KEM_CTX *)vctx;
    COBALT769_KEY *k = (COBALT769_KEY *)vkey;
    if (!ctx || !k || !k->has_sk || !k->expanded) return 0;
    ctx->key = k;
    return 1;
}

static int cobalt_kem_decapsulate(void *vctx, unsigned char *out, size_t *outlen,
                                  const unsigned char *in, size_t inlen) {
    COBALT769_KEM_CTX *ctx = (COBALT769_KEM_CTX *)vctx;
    if (!ctx || !ctx->key || !ctx->key->expanded) return 0;
    if (out == NULL) {
        if (outlen) *outlen = COBALT769_SS_BYTES;
        return 1;
    }
    if (!outlen || *outlen < COBALT769_SS_BYTES || !in || inlen != COBALT769_CT_BYTES)
        return 0;
    if (cobalt769_decaps_expanded(ctx->key->expanded, in, out) != COBALT769_OK) return 0;
    *outlen = COBALT769_SS_BYTES;
    return 1;
}

static const OSSL_DISPATCH cobalt_kem_funcs[] = {
    { OSSL_FUNC_KEM_NEWCTX, (void (*)(void))cobalt_kem_newctx },
    { OSSL_FUNC_KEM_FREECTX, (void (*)(void))cobalt_kem_freectx },
    { OSSL_FUNC_KEM_ENCAPSULATE_INIT, (void (*)(void))cobalt_kem_encap_init },
    { OSSL_FUNC_KEM_ENCAPSULATE, (void (*)(void))cobalt_kem_encapsulate },
    { OSSL_FUNC_KEM_DECAPSULATE_INIT, (void (*)(void))cobalt_kem_decap_init },
    { OSSL_FUNC_KEM_DECAPSULATE, (void (*)(void))cobalt_kem_decapsulate },
    { 0, NULL }
};

static const OSSL_ALGORITHM cobalt_keymgmt[] = {
    { "COBALT769", "provider=cobalt769", cobalt_keymgmt_funcs, "Cobalt-769 KEM" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM cobalt_kem[] = {
    { "COBALT769", "provider=cobalt769", cobalt_kem_funcs, "Cobalt-769 KEM" },
    { NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *cobalt_query(void *provctx, int operation_id, int *no_cache) {
    (void)provctx;
    *no_cache = 0;
    switch (operation_id) {
        case OSSL_OP_KEYMGMT: return cobalt_keymgmt;
        case OSSL_OP_KEM:     return cobalt_kem;
        default:              return NULL;
    }
}

static const OSSL_DISPATCH cobalt_dispatch[] = {
    { OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))cobalt_query },
    { 0, NULL }
};

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **provctx) {
    (void)handle; (void)in;
    *provctx = NULL;
    *out = cobalt_dispatch;
    return 1;
}
