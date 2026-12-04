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

#define COBALT769D_PK_BYTES   922
#define COBALT769D_CT_BYTES   888
#define COBALT769D_SEED_BYTES  48
#define COBALT769D_SS_BYTES    32
#define COBALT769D_MSG_BYTES   33

#define COBALT1033_PK_BYTES   1293
#define COBALT1033_CT_BYTES   1138
#define COBALT1033_SEED_BYTES   48
#define COBALT1033_SS_BYTES     32
#define COBALT1033_MSG_BYTES    44

enum cobalt769_status {
    COBALT769_OK = 0,
    COBALT769_ERR_NULL = -1,
    COBALT769_ERR_PUBLIC_KEY = -2,
    COBALT769_ERR_ENTROPY = -3,
    COBALT769_ERR_PANIC = -4,
    COBALT769_ERR_LENGTH = -5,
    COBALT769_ERR_OCCUPIED = -6
};

/** Each suite exports the operations below with its own prefix and opaque key
 * type. All operations return a cobalt769_status except the size queries.
 * Pointers must be non-null unless documented. Buffers must span their
 * declared sizes. Outputs must be writable and disjoint from all other
 * buffers. Byte outputs are written only on success. The caller owns and
 * erases seed, message and shared-secret buffers.
 *
 * keygen and encaps use OS entropy. keygen_from_seed and encaps_deterministic
 * are deterministic (use the latter for test vectors). Zero or noncanonical
 * public keys yield ERR_PUBLIC_KEY. Invalid ciphertexts of the correct size
 * return OK with a pseudorandom secret specific to the key and ciphertext.
 *
 * expand writes an owned handle or NULL on error into an empty slot.
 * Concurrent decaps_expanded calls may share a live handle. Call
 * expanded_key_free once after all uses finish. Freeing NULL returns OK.
 * Checked calls validate lengths before accessing buffers. expand_checked
 * requires an initialized slot and preserves an occupied one.
 */
#define COBALT_DECLARE_SUITE(prefix, caps) \
typedef struct prefix##_expanded_key prefix##_expanded_key; \
size_t prefix##_pk_bytes(void); \
size_t prefix##_ct_bytes(void); \
size_t prefix##_seed_bytes(void); \
size_t prefix##_ss_bytes(void); \
size_t prefix##_msg_bytes(void); \
int prefix##_keygen(uint8_t pk[caps##_PK_BYTES], uint8_t seed[caps##_SEED_BYTES]); \
int prefix##_keygen_from_seed(const uint8_t seed[caps##_SEED_BYTES], uint8_t pk[caps##_PK_BYTES]); \
int prefix##_encaps(const uint8_t pk[caps##_PK_BYTES], uint8_t ct[caps##_CT_BYTES], uint8_t ss[caps##_SS_BYTES]); \
int prefix##_encaps_deterministic(const uint8_t pk[caps##_PK_BYTES], const uint8_t msg[caps##_MSG_BYTES], uint8_t ct[caps##_CT_BYTES], uint8_t ss[caps##_SS_BYTES]); \
int prefix##_decaps_from_seed(const uint8_t seed[caps##_SEED_BYTES], const uint8_t ct[caps##_CT_BYTES], uint8_t ss[caps##_SS_BYTES]); \
int prefix##_expand(const uint8_t seed[caps##_SEED_BYTES], prefix##_expanded_key **out); \
int prefix##_decaps_expanded(const prefix##_expanded_key *key, const uint8_t ct[caps##_CT_BYTES], uint8_t ss[caps##_SS_BYTES]); \
int prefix##_encaps_checked(const uint8_t *pk, size_t pk_len, uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len); \
int prefix##_expand_checked(const uint8_t *seed, size_t seed_len, prefix##_expanded_key **out); \
int prefix##_decaps_expanded_checked(const prefix##_expanded_key *key, const uint8_t *ct, size_t ct_len, uint8_t *ss, size_t ss_len); \
int prefix##_expanded_key_free(prefix##_expanded_key *key)

COBALT_DECLARE_SUITE(cobalt769, COBALT769);
COBALT_DECLARE_SUITE(cobalt769d, COBALT769D);
COBALT_DECLARE_SUITE(cobalt1033, COBALT1033);
#undef COBALT_DECLARE_SUITE

#ifdef __cplusplus
}
#endif
#endif
