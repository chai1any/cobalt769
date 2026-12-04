/*
 * Cobalt-769 post-quantum key exchange for OpenSSH:
 *   cobalt769-sha256@cobalt769.org
 *
 * Wire payload: 922-byte public key + 817-byte ciphertext = 1,739 bytes total
 * (vs. 2,336 bytes for mlkem768x25519-sha256, -25.6%).
 */

#include "includes.h"

#include <sys/types.h>
#include <stdint.h>
#include <string.h>

#include "sshkey.h"
#include "kex.h"
#include "sshbuf.h"
#include "digest.h"
#include "ssherr.h"
#include "log.h"
#include "cobalt769.h"

int
kex_kem_cobalt769_keypair(struct kex *kex)
{
	struct sshbuf *buf = NULL;
	u_char seed[COBALT769_SEED_BYTES];
	u_char *cp = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	if ((buf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_reserve(buf, COBALT769_PK_BYTES, &cp)) != 0)
		goto out;
	if (cobalt769_keygen(cp, seed) != COBALT769_OK) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	if (kex->cobalt769_client_key != NULL) {
		cobalt769_expanded_key_free(kex->cobalt769_client_key);
		kex->cobalt769_client_key = NULL;
	}
	if (cobalt769_expand(seed, &kex->cobalt769_client_key) != COBALT769_OK) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	kex->client_pub = buf;
	buf = NULL;
	r = 0;
 out:
	cobalt769_secure_wipe(seed, sizeof(seed));
	sshbuf_free(buf);
	return r;
}

int
kex_kem_cobalt769_enc(struct kex *kex,
    const struct sshbuf *client_blob, struct sshbuf **server_blobp,
    struct sshbuf **shared_secretp)
{
	struct sshbuf *server_blob = NULL;
	struct sshbuf *buf = NULL;
	u_char ss[COBALT769_SS_BYTES];
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	u_char *cp = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	*server_blobp = NULL;
	*shared_secretp = NULL;

	if (sshbuf_len(client_blob) != COBALT769_PK_BYTES) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((server_blob = sshbuf_new()) == NULL ||
	    (buf = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_reserve(server_blob, COBALT769_CT_BYTES, &cp)) != 0)
		goto out;
	int st = cobalt769_encaps(sshbuf_ptr(client_blob), cp, ss);
	if (st != COBALT769_OK) {
		r = (st == COBALT769_ERR_PUBLIC_KEY)
		    ? SSH_ERR_SIGNATURE_INVALID
		    : SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	if ((r = ssh_digest_memory(kex->hash_alg, ss, sizeof(ss),
	    hash, sizeof(hash))) != 0)
		goto out;
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;

	*server_blobp = server_blob;
	*shared_secretp = buf;
	server_blob = NULL;
	buf = NULL;
	r = 0;
 out:
	cobalt769_secure_wipe(ss, sizeof(ss));
	explicit_bzero(hash, sizeof(hash));
	sshbuf_free(server_blob);
	sshbuf_free(buf);
	return r;
}

int
kex_kem_cobalt769_dec(struct kex *kex,
    const struct sshbuf *server_blob, struct sshbuf **shared_secretp)
{
	struct sshbuf *buf = NULL;
	u_char ss[COBALT769_SS_BYTES];
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	int r = SSH_ERR_INTERNAL_ERROR;

	*shared_secretp = NULL;

	if (sshbuf_len(server_blob) != COBALT769_CT_BYTES ||
	    kex->cobalt769_client_key == NULL) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((buf = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (cobalt769_decaps_expanded(kex->cobalt769_client_key,
	    sshbuf_ptr(server_blob), ss) != COBALT769_OK) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((r = ssh_digest_memory(kex->hash_alg, ss, sizeof(ss),
	    hash, sizeof(hash))) != 0)
		goto out;
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;

	*shared_secretp = buf;
	buf = NULL;
	r = 0;
 out:
	cobalt769_secure_wipe(ss, sizeof(ss));
	explicit_bzero(hash, sizeof(hash));
	sshbuf_free(buf);
	return r;
}
