/*
 * This file is part of the Pico FIDO distribution (https://github.com/polhenarejos/pico-fido).
 * Copyright (c) 2022 Pol Henarejos.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include "fido.h"
#include "credential.h"
#include "random.h"
#include "ctap.h"
#include "mbedtls/md.h"
#include "mbedtls/platform_util.h"

#ifdef ENABLE_PQC
#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_PARAMETER_SET
#endif

#ifdef ENABLE_PQC
size_t fido_mldsa_public_key_size(int alg) {
    if (alg == FIDO2_ALG_MLDSA44) {
        return MLDSA44_PUBLICKEYBYTES;
    }
    if (alg == FIDO2_ALG_MLDSA65) {
        return MLDSA65_PUBLICKEYBYTES;
    }
    if (alg == FIDO2_ALG_MLDSA87) {
        return MLDSA87_PUBLICKEYBYTES;
    }
    return 0;
}

size_t fido_mldsa_private_key_size(int alg) {
    if (alg == FIDO2_ALG_MLDSA44) {
        return MLDSA44_SECRETKEYBYTES;
    }
    if (alg == FIDO2_ALG_MLDSA65) {
        return MLDSA65_SECRETKEYBYTES;
    }
    if (alg == FIDO2_ALG_MLDSA87) {
        return MLDSA87_SECRETKEYBYTES;
    }
    return 0;
}

size_t fido_mldsa_signature_size(int alg) {
    if (alg == FIDO2_ALG_MLDSA44) {
        return MLDSA44_BYTES;
    }
    if (alg == FIDO2_ALG_MLDSA65) {
        return MLDSA65_BYTES;
    }
    if (alg == FIDO2_ALG_MLDSA87) {
        return MLDSA87_BYTES;
    }
    return 0;
}

static int fido_mldsa_derive_seed(int alg, const uint8_t *key_seed, size_t key_seed_len, uint8_t seed[MLDSA_SEEDBYTES]) {
    static const uint8_t label44[] = "FIDO ML-DSA-44 key seed";
    static const uint8_t label65[] = "FIDO ML-DSA-65 key seed";
    static const uint8_t label87[] = "FIDO ML-DSA-87 key seed";
    const uint8_t *label = NULL;
    size_t label_len = 0;
    uint8_t credential_key[64] = {0};
    int ret;

    if (!key_seed || key_seed_len < CRED_PROTO_LEN || !seed) {
        return CTAP1_ERR_INVALID_PARAMETER;
    }
    if (alg == FIDO2_ALG_MLDSA44) {
        label = label44;
        label_len = sizeof(label44) - 1;
    }
    else if (alg == FIDO2_ALG_MLDSA65) {
        label = label65;
        label_len = sizeof(label65) - 1;
    }
    else if (alg == FIDO2_ALG_MLDSA87) {
        label = label87;
        label_len = sizeof(label87) - 1;
    }
    else {
        return CTAP2_ERR_UNSUPPORTED_ALGORITHM;
    }

    ret = credential_derive_hmac_key(key_seed, key_seed_len, credential_key);
    if (ret == 0) {
        ret = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), credential_key, 32, label, label_len, seed);
    }
    mbedtls_platform_zeroize(credential_key, sizeof(credential_key));
    return ret;
}

int fido_mldsa_keypair(int alg, const uint8_t *key_seed, size_t key_seed_len, fido_mldsa_keypair_t *keypair) {
    uint8_t seed[MLDSA_SEEDBYTES] = {0};
    size_t public_key_len = fido_mldsa_public_key_size(alg);
    size_t private_key_len = fido_mldsa_private_key_size(alg);
    int ret;

    if (!keypair || public_key_len == 0 || private_key_len == 0) {
        return CTAP1_ERR_INVALID_PARAMETER;
    }
    memset(keypair, 0, sizeof(*keypair));
    keypair->public_key = (uint8_t *)calloc(1, public_key_len);
    keypair->private_key = (uint8_t *)calloc(1, private_key_len);
    if (!keypair->public_key || !keypair->private_key) {
        fido_mldsa_keypair_free(keypair);
        return PICOKEYS_ERR_MEMORY_FATAL;
    }
    keypair->public_key_len = public_key_len;
    keypair->private_key_len = private_key_len;
    ret = fido_mldsa_derive_seed(alg, key_seed, key_seed_len, seed);
    if (ret == 0) {
        if (alg == FIDO2_ALG_MLDSA44) {
            ret = mldsa44_keypair_internal(keypair->public_key, keypair->private_key, seed);
        }
        else if (alg == FIDO2_ALG_MLDSA65) {
            ret = mldsa65_keypair_internal(keypair->public_key, keypair->private_key, seed);
        }
        else {
            ret = mldsa87_keypair_internal(keypair->public_key, keypair->private_key, seed);
        }
    }
    mbedtls_platform_zeroize(seed, sizeof(seed));
    if (ret != 0) {
        fido_mldsa_keypair_free(keypair);
    }
    return ret;
}

void fido_mldsa_keypair_free(fido_mldsa_keypair_t *keypair) {
    if (!keypair) {
        return;
    }
    if (keypair->public_key) {
        free(keypair->public_key);
    }
    if (keypair->private_key) {
        mbedtls_platform_zeroize(keypair->private_key, keypair->private_key_len);
        free(keypair->private_key);
    }
    memset(keypair, 0, sizeof(*keypair));
}

int fido_mldsa_sign(int alg, const fido_mldsa_keypair_t *keypair, const uint8_t *message, size_t message_len, uint8_t *signature, size_t signature_size, size_t *signature_len) {
    uint8_t rnd[MLDSA_RNDBYTES] = {0};
    uint8_t prefix[MLD_DOMAIN_SEPARATION_MAX_BYTES] = {0};
    size_t expected_private_key_len = fido_mldsa_private_key_size(alg);
    size_t expected_signature_len = fido_mldsa_signature_size(alg);
    size_t prefix_len;
    int ret;

    if (!signature_len) {
        return CTAP1_ERR_INVALID_PARAMETER;
    }
    *signature_len = 0;
    if (!keypair || !keypair->private_key || expected_private_key_len == 0 || keypair->private_key_len != expected_private_key_len || !signature || expected_signature_len == 0 || signature_size < expected_signature_len || (!message && message_len != 0)) {
        return CTAP1_ERR_INVALID_PARAMETER;
    }
    if (random_fill_buffer(BYTE_ARRAY(rnd, sizeof(rnd))) != 0) {
        ret = CTAP2_ERR_PROCESSING;
        goto cleanup;
    }
    if (alg == FIDO2_ALG_MLDSA44) {
        prefix_len = mldsa44_prepare_domain_separation_prefix(prefix, NULL, 0, NULL, 0, MLD_PREHASH_NONE);
        ret = prefix_len == 0 ? CTAP2_ERR_PROCESSING : mldsa44_signature_internal(signature, message, message_len, prefix, prefix_len, rnd, keypair->private_key, 0);
    }
    else if (alg == FIDO2_ALG_MLDSA65) {
        prefix_len = mldsa65_prepare_domain_separation_prefix(prefix, NULL, 0, NULL, 0, MLD_PREHASH_NONE);
        ret = prefix_len == 0 ? CTAP2_ERR_PROCESSING : mldsa65_signature_internal(signature, message, message_len, prefix, prefix_len, rnd, keypair->private_key, 0);
    }
    else if (alg == FIDO2_ALG_MLDSA87) {
        prefix_len = mldsa87_prepare_domain_separation_prefix(prefix, NULL, 0, NULL, 0, MLD_PREHASH_NONE);
        ret = prefix_len == 0 ? CTAP2_ERR_PROCESSING : mldsa87_signature_internal(signature, message, message_len, prefix, prefix_len, rnd, keypair->private_key, 0);
    }
    else {
        ret = CTAP2_ERR_UNSUPPORTED_ALGORITHM;
    }
    if (ret == 0) {
        *signature_len = expected_signature_len;
    }

cleanup:
    mbedtls_platform_zeroize(rnd, sizeof(rnd));
    mbedtls_platform_zeroize(prefix, sizeof(prefix));
    if (ret != 0) {
        mbedtls_platform_zeroize(signature, signature_size);
        *signature_len = 0;
    }
    return ret;
}
#endif

bool fido_is_mldsa_alg(int alg) {
    return alg == FIDO2_ALG_MLDSA44 || alg == FIDO2_ALG_MLDSA65 || alg == FIDO2_ALG_MLDSA87;
}
