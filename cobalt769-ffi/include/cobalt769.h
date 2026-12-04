#ifndef COBALT769_H
#define COBALT769_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define COBALT769_ABI_VERSION 1u
uint32_t cobalt769_abi_version(void);
/** Borrowed static string, including for unknown status codes. */
const char *cobalt769_strerror(int status);
/** Wipe len initialized writable bytes. NULL and zero length are no-ops. */
void cobalt769_secure_wipe(void *buf, size_t len);

#define COBALT769_PK_BYTES   922
#define COBALT769_CT_BYTES   817
#define COBALT769_SEED_BYTES  48
#define COBALT769_SS_BYTES    32
#define COBALT769_MSG_BYTES   33

enum cobalt769_status {
    COBALT769_OK = 0,
    COBALT769_ERR_NULL = -1,
    COBALT769_ERR_PUBLIC_KEY = -2,
    COBALT769_ERR_ENTROPY = -3,
    COBALT769_ERR_PANIC = -4,
    COBALT769_ERR_LENGTH = -5,
    COBALT769_ERR_OCCUPIED = -6
};

/** Sizes in bytes for runtime ABI checks. */
size_t cobalt769_msg_bytes(void);
size_t cobalt769_pk_bytes(void);
size_t cobalt769_ct_bytes(void);
size_t cobalt769_seed_bytes(void);
size_t cobalt769_ss_bytes(void);

/** Key and KEM operations return a cobalt769_status. Except where documented, every pointer must be non-null.
 * Byte buffers must span the declared size and outputs must be writable and
 * disjoint from inputs and other outputs. Callers validate serialized lengths
 * before calling and own the storage and erasure of their secret buffers.
 * Byte outputs are written on success only.
 */

/** Generate a public key and its secret seed using OS entropy. */
int cobalt769_keygen(uint8_t pk[COBALT769_PK_BYTES], uint8_t seed[COBALT769_SEED_BYTES]);
/** Derive the public key from a secret seed. */
int cobalt769_keygen_from_seed(const uint8_t seed[COBALT769_SEED_BYTES], uint8_t pk[COBALT769_PK_BYTES]);
/** Encapsulate using OS entropy. Zero and noncanonical public keys yield ERR_PUBLIC_KEY. */
int cobalt769_encaps(const uint8_t pk[COBALT769_PK_BYTES], uint8_t ct[COBALT769_CT_BYTES], uint8_t ss[COBALT769_SS_BYTES]);
/** Deterministic encapsulation. For test vectors. msg is secret randomness. */
int cobalt769_encaps_deterministic(const uint8_t pk[COBALT769_PK_BYTES], const uint8_t msg[COBALT769_MSG_BYTES], uint8_t ct[COBALT769_CT_BYTES], uint8_t ss[COBALT769_SS_BYTES]);
/** Expand the seed for this call. Invalid ciphertexts of the specified size
 * produce a deterministic rejection secret and return OK. */
int cobalt769_decaps_from_seed(const uint8_t seed[COBALT769_SEED_BYTES], const uint8_t ct[COBALT769_CT_BYTES], uint8_t ss[COBALT769_SS_BYTES]);

typedef struct cobalt769_expanded_key cobalt769_expanded_key;
/** Write a newly owned handle into out, or NULL on error. Use an empty slot. */
int cobalt769_expand(const uint8_t seed[COBALT769_SEED_BYTES], cobalt769_expanded_key **out);
/** Reuse a live handle. Concurrent reads are permitted. Implicit rejection
 * also applies here. */
int cobalt769_decaps_expanded(const cobalt769_expanded_key *key, const uint8_t ct[COBALT769_CT_BYTES], uint8_t ss[COBALT769_SS_BYTES]);
/** Length-delimited interfaces for importing buffers. Sizes must match the
 * declared constants. A length error leaves every output unchanged.
 * expand_checked requires an initialized slot and preserves a live handle. */
int cobalt769_encaps_checked(const uint8_t *pk, size_t pk_len, uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len);
int cobalt769_expand_checked(const uint8_t *seed, size_t seed_len, cobalt769_expanded_key **out);
int cobalt769_decaps_expanded_checked(const cobalt769_expanded_key *key, const uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len);

/** Release a live handle once, after all concurrent calls finish. NULL returns OK. */
int cobalt769_expanded_key_free(cobalt769_expanded_key *key);

#ifdef __cplusplus
}
#endif
#endif
