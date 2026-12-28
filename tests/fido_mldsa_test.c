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

#include <assert.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "credential.h"
#include "fido.h"
#include "random.h"

typedef struct {
    int alg;
    size_t public_key_len;
    size_t private_key_len;
    size_t signature_len;
} mldsa_case_t;

int credential_derive_hmac_key(const uint8_t *cred_id, size_t cred_id_len, uint8_t *outk) {
    if (!cred_id || cred_id_len == 0 || !outk) {
        return -1;
    }
    for (size_t i = 0; i < 64; i++) {
        outk[i] = cred_id[i % cred_id_len] ^ (uint8_t)(i * 17u);
    }
    return 0;
}

int random_fill_buffer(byte_array_t buffer) {
    if (!buffer.data && buffer.len != 0) {
        return -1;
    }
    for (size_t i = 0; i < buffer.len; i++) {
        buffer.data[i] = (uint8_t)(i * 13u + 7u);
    }
    return 0;
}

int randombytes(uint8_t *out, size_t outlen) {
    return random_fill_buffer(BYTE_ARRAY(out, outlen));
}

int main(void) {
    static const mldsa_case_t modes[] = {
        {
            .alg = FIDO2_ALG_MLDSA44,
            .public_key_len = 1312,
            .private_key_len = 2560,
            .signature_len = 2420,
        },
        {
            .alg = FIDO2_ALG_MLDSA65,
            .public_key_len = 1952,
            .private_key_len = 4032,
            .signature_len = 3309,
        },
        {
            .alg = FIDO2_ALG_MLDSA87,
            .public_key_len = 2592,
            .private_key_len = 4896,
            .signature_len = 4627,
        },
    };
    static const uint8_t key_seed[] = "test credential identifier";
    static const uint8_t message[] = "CTAP authenticator data and client data hash";

    assert(!fido_is_mldsa_alg(FIDO2_ALG_ES256));
    assert(fido_mldsa_keypair(FIDO2_ALG_ES256, key_seed, sizeof(key_seed), NULL) == CTAP1_ERR_INVALID_PARAMETER);

    for (size_t i = 0; i < sizeof(modes) / sizeof(modes[0]); i++) {
        const mldsa_case_t *mode = &modes[i];
        fido_mldsa_keypair_t first = { 0 };
        fido_mldsa_keypair_t second = { 0 };
        size_t first_signature_len = 0;
        size_t second_signature_len = 0;
        uint8_t *first_signature = (uint8_t *)calloc(1, mode->signature_len);
        uint8_t *second_signature = (uint8_t *)calloc(1, mode->signature_len);

        assert(fido_is_mldsa_alg(mode->alg));
        assert(first_signature != NULL);
        assert(second_signature != NULL);
        assert(fido_mldsa_keypair(mode->alg, key_seed, sizeof(key_seed), &first) == 0);
        assert(fido_mldsa_keypair(mode->alg, key_seed, sizeof(key_seed), &second) == 0);
        assert(first.public_key_len == mode->public_key_len);
        assert(first.private_key_len == mode->private_key_len);
        assert(memcmp(first.public_key, second.public_key, mode->public_key_len) == 0);
        assert(memcmp(first.private_key, second.private_key, mode->private_key_len) == 0);
        assert(fido_mldsa_sign(mode->alg, &first, message, sizeof(message) - 1, first_signature, mode->signature_len, &first_signature_len) == 0);
        assert(fido_mldsa_sign(mode->alg, &second, message, sizeof(message) - 1, second_signature, mode->signature_len, &second_signature_len) == 0);
        assert(first_signature_len == mode->signature_len);
        assert(second_signature_len == mode->signature_len);
        assert(memcmp(first_signature, second_signature, mode->signature_len) == 0);

        fido_mldsa_keypair_free(&first);
        fido_mldsa_keypair_free(&second);
        free(first_signature);
        free(second_signature);
    }

    fido_mldsa_keypair_t invalid = { 0 };
    assert(fido_mldsa_keypair(FIDO2_ALG_MLDSA44, key_seed, 3, &invalid) != 0);
    fido_mldsa_keypair_free(&invalid);
    return 0;
}
