#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <openssl/evp.h>
#include <openssl/provider.h>

static double now_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static int cmp_dbl(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static void bench_kem(const char *name, const char *propq, int iters) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_from_name(NULL, name, propq);
    EVP_PKEY *pkey = NULL;
    if (!kctx || EVP_PKEY_keygen_init(kctx) <= 0 || EVP_PKEY_generate(kctx, &pkey) <= 0) {
        fprintf(stderr, "keygen failed for %s\n", name);
        exit(1);
    }
    EVP_PKEY_CTX_free(kctx);

    size_t ct_len = 0, ss_len = 0;
    EVP_PKEY_CTX *ectx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, propq);
    EVP_PKEY_encapsulate_init(ectx, NULL);
    EVP_PKEY_encapsulate(ectx, NULL, &ct_len, NULL, &ss_len);

    unsigned char *ct = malloc(ct_len);
    unsigned char *ss1 = malloc(ss_len);
    unsigned char *ss2 = malloc(ss_len);
    double *t_enc = malloc(sizeof(double) * iters);
    double *t_dec = malloc(sizeof(double) * iters);

    EVP_PKEY_CTX *dctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, propq);
    EVP_PKEY_decapsulate_init(dctx, NULL);

    for (int i = 0; i < iters; i++) {
        size_t cl = ct_len, sl1 = ss_len, sl2 = ss_len;
        double t0 = now_us();
        if (EVP_PKEY_encapsulate(ectx, ct, &cl, ss1, &sl1) != 1) { fprintf(stderr, "encaps fail\n"); exit(1); }
        double t1 = now_us();
        if (EVP_PKEY_decapsulate(dctx, ss2, &sl2, ct, cl) != 1) { fprintf(stderr, "decaps fail\n"); exit(1); }
        double t2 = now_us();
        if (sl1 != sl2 || memcmp(ss1, ss2, sl1) != 0) { fprintf(stderr, "mismatch\n"); exit(1); }
        t_enc[i] = t1 - t0;
        t_dec[i] = t2 - t1;
    }

    qsort(t_enc, iters, sizeof(double), cmp_dbl);
    qsort(t_dec, iters, sizeof(double), cmp_dbl);
    printf("%-18s  CT=%4zu B  SS=%2zu B  Enc=%6.1f us  Dec=%6.1f us  [PASS %d/%d]\n",
           name, ct_len, ss_len, t_enc[iters/2], t_dec[iters/2], iters, iters);

    free(ct); free(ss1); free(ss2); free(t_enc); free(t_dec);
    EVP_PKEY_CTX_free(ectx); EVP_PKEY_CTX_free(dctx); EVP_PKEY_free(pkey);
}

int main(void) {
    OSSL_PROVIDER *def = OSSL_PROVIDER_load(NULL, "default");
    OSSL_PROVIDER_set_default_search_path(NULL, ".");
    OSSL_PROVIDER *cb = OSSL_PROVIDER_load(NULL, "cobalt769_provider");
    if (!def || !cb) {
        fprintf(stderr, "Failed to load providers (def=%p cb=%p)\n", (void*)def, (void*)cb);
        return 1;
    }
    printf("=== #5 Real OpenSSL 3.5.9 EVP_PKEY KEM Provider Benchmark (1000 iters) ===\n");
    bench_kem("ML-KEM-768", "provider=default", 1000);
    bench_kem("COBALT769",  "provider=cobalt769", 1000);
    OSSL_PROVIDER_unload(cb);
    OSSL_PROVIDER_unload(def);
    return 0;
}
