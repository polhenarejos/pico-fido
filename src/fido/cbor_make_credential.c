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

#include "picokeys.h"
#include "cbor_make_credential.h"
#include "ctap2_cbor.h"
#include "hid/ctap_hid.h"
#include "fido.h"
#include "ctap.h"
#include "files.h"
#include "apdu.h"
#include "credential.h"
#include "mbedtls/sha256.h"
#include "random.h"
#include "crypto_utils.h"
#include "event.h"

char *rp_id = NULL, *user_name = NULL, *display_name = NULL;
size_t rp_id_len = 0;
uint8_t current_fido_operation = OP_NONE;

static bool minpin_contains_rp(const uint8_t *rp_id_hash) {
    file_t *ef_minpin = file_search_by_fid(EF_MINPINLEN, NULL, SPECIFY_EF);
    if (!file_has_data(ef_minpin)) {
        return false;
    }

    uint32_t minpin_size = file_get_size(ef_minpin);
    if (minpin_size < 2 + RP_ID_HASH_LEN) {
        return false;
    }

    uint8_t *minpin_data = file_get_data(ef_minpin);
    for (uint32_t offset = 2; offset <= minpin_size - RP_ID_HASH_LEN; offset += RP_ID_HASH_LEN) {
        if (memcmp(minpin_data + offset, rp_id_hash, RP_ID_HASH_LEN) == 0) {
            return true;
        }
    }

    return false;
}

int cbor_make_credential(const uint8_t *data, size_t len) {
    current_fido_operation = OP_MC;
    CborParser parser;
    CborValue map;
    CborError error = CborNoError;
    CborByteString clientDataHash = { 0 }, pinUvAuthParam = { 0 };
    PublicKeyCredentialRpEntity rp = { 0 };
    PublicKeyCredentialUserEntity user = { 0 };
    PublicKeyCredentialParameters pubKeyCredParams[MAX_CREDENTIAL_COUNT_IN_LIST] = { 0 };
    size_t pubKeyCredParams_len = 0;
    PublicKeyCredentialDescriptor excludeList[MAX_CREDENTIAL_COUNT_IN_LIST] = { 0 };
    size_t excludeList_len = 0;
    CredOptions options = { 0 };
    uint64_t pinUvAuthProtocol = 0, enterpriseAttestation = 0, hmacSecretPinUvAuthProtocol = 1;
    int64_t kty = 2, hmac_alg = 0, crv = 0;
    CborByteString kax = { 0 }, kay = { 0 }, salt_enc = { 0 }, salt_auth = { 0 };
    bool hmac_secret_mc = false, has_credprot = false, pinUvAuthProtocol_present = false, enterpriseAttestation_present = false;
    const bool *pin_complexity_policy = NULL, *uvm = NULL;
    uint8_t *aut_data = NULL;
    size_t resp_size = 0;
    int curve = -1, alg = 0;
    bool is_mldsa = false;
#ifdef ENABLE_PQC
    fido_mldsa_keypair_t mldsa_keypair = { 0 };
    uint8_t *mldsa_sig = NULL;
#endif
    uint8_t flags = 0;
#ifndef ENABLE_EMULATION
    bool button_pressed = false;
#endif
    CredExtensions extensions = { 0 };
    //options.present = true;
    //options.up = ptrue;
    options.uv = pfalse;
    //options.rk = pfalse;

    CBOR_CHECK(cbor_parser_init(data, len, 0, &parser, &map));
    uint64_t val_c = 1;
    CBOR_PARSE_MAP_START(map, 1)
    {
        uint64_t val_u = 0;
        CBOR_FIELD_GET_UINT(val_u, 1);
        if (val_c <= 4 && val_c != val_u) {
            CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
        }
        if (val_u < val_c) {
            CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
        }
        val_c = val_u + 1;
        if (val_u == 0x01) { // clientDataHash
            CBOR_FIELD_GET_BYTES(clientDataHash, 1);
        }
        else if (val_u == 0x02) { // rp
            CBOR_PARSE_MAP_START(_f1, 2)
            {
                CBOR_FIELD_GET_KEY_TEXT(2);
                CBOR_FIELD_KEY_TEXT_VAL_TEXT(2, "id", rp.id);
                CBOR_FIELD_KEY_TEXT_VAL_TEXT(2, "name", rp.parent.name);
            }
            CBOR_PARSE_MAP_END(_f1, 2);
        }
        else if (val_u == 0x03) { // user
            CBOR_PARSE_MAP_START(_f1, 2)
            {
                CBOR_FIELD_GET_KEY_TEXT(2);
                CBOR_FIELD_KEY_TEXT_VAL_BYTES(2, "id", user.id);
                CBOR_FIELD_KEY_TEXT_VAL_TEXT(2, "name", user.parent.name);
                CBOR_FIELD_KEY_TEXT_VAL_TEXT(2, "displayName", user.displayName);
                CBOR_ADVANCE(2);
            }
            CBOR_PARSE_MAP_END(_f1, 2);
        }
        else if (val_u == 0x04) { // pubKeyCredParams
            CBOR_PARSE_ARRAY_START(_f1, 2)
            {
                if (pubKeyCredParams_len >= MAX_CREDENTIAL_COUNT_IN_LIST) {
                    CBOR_ERROR(CTAP2_ERR_LIMIT_EXCEEDED);
                }
                PublicKeyCredentialParameters *pk = &pubKeyCredParams[pubKeyCredParams_len];
                CBOR_PARSE_MAP_START(_f2, 3)
                {
                    CBOR_FIELD_GET_KEY_TEXT(3);
                    CBOR_FIELD_KEY_TEXT_VAL_TEXT(3, "type", pk->type);
                    CBOR_FIELD_KEY_TEXT_VAL_INT(3, "alg", pk->alg);
                }
                CBOR_PARSE_MAP_END(_f2, 3);
                pubKeyCredParams_len++;
            }
            CBOR_PARSE_ARRAY_END(_f1, 2);
        }
        else if (val_u == 0x05) { // excludeList
            CBOR_PARSE_ARRAY_START(_f1, 2)
            {
                if (excludeList_len >= MAX_CREDENTIAL_COUNT_IN_LIST) {
                    CBOR_ERROR(CTAP2_ERR_LIMIT_EXCEEDED);
                }
                PublicKeyCredentialDescriptor *pc = &excludeList[excludeList_len];
                CBOR_PARSE_MAP_START(_f2, 3)
                {
                    CBOR_FIELD_GET_KEY_TEXT(3);
                    CBOR_FIELD_KEY_TEXT_VAL_BYTES(3, "id", pc->id);
                    CBOR_FIELD_KEY_TEXT_VAL_TEXT(3, "type", pc->type);
                    if (strcmp(_fd3, "transports") == 0) {
                        CBOR_PARSE_ARRAY_START(_f3, 4)
                        {
                            if (pc->transports_len >= sizeof(pc->transports) / sizeof(pc->transports[0])) {
                                CBOR_ERROR(CTAP2_ERR_LIMIT_EXCEEDED);
                            }
                            CBOR_FIELD_GET_TEXT(pc->transports[pc->transports_len], 4);
                            pc->transports_len++;
                        }
                        CBOR_PARSE_ARRAY_END(_f3, 4);
                    }
                }
                CBOR_PARSE_MAP_END(_f2, 3);
                excludeList_len++;
            }
            CBOR_PARSE_ARRAY_END(_f1, 2);
        }
        else if (val_u == 0x06) { // extensions
            extensions.present = true;
            CBOR_PARSE_MAP_START(_f1, 2)
            {
                CBOR_FIELD_GET_KEY_TEXT(2);
                if (strcmp(_fd2, "hmac-secret-mc") == 0) {
                    CBOR_ASSERT(cbor_value_is_map(&_f2) == true || cbor_value_is_boolean(&_f2) == true);
                    if (cbor_value_is_map(&_f2) && !cbor_value_is_length_known(&_f2)) {
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                    if (cbor_value_is_boolean(&_f2)) {
                        bool ignored = false;
                        CBOR_CHECK(cbor_value_get_boolean(&_f2, &ignored));
                        CBOR_CHECK(cbor_value_advance_fixed(&_f2));
                        continue;
                    }
                    uint64_t ukey = 0;
                    bool hmac_secret_mc_has_fields = false;
                    CBOR_PARSE_MAP_START(_f2, 3)
                    {
                        hmac_secret_mc_has_fields = true;
                        CBOR_FIELD_GET_UINT(ukey, 3);
                        if (ukey == 0x01) {
                            CBOR_CHECK(COSE_read_key(&_f3, &kty, &hmac_alg, &crv, &kax, &kay));
                        }
                        else if (ukey == 0x02) {
                            CBOR_FIELD_GET_BYTES(salt_enc, 3);
                        }
                        else if (ukey == 0x03) {
                            CBOR_FIELD_GET_BYTES(salt_auth, 3);
                        }
                        else if (ukey == 0x04) {
                            CBOR_FIELD_GET_UINT(hmacSecretPinUvAuthProtocol, 3);
                        }
                        else {
                            CBOR_ADVANCE(3);
                        }
                    }
                    CBOR_PARSE_MAP_END(_f2, 3);
                    hmac_secret_mc = hmac_secret_mc_has_fields;
                    continue;
                }
                if (strcmp(_fd2, "hmac-secret") == 0) {
                    if (cbor_value_is_map(&_f2)) {
                        if (!cbor_value_is_length_known(&_f2)) {
                            CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                        }
                        CBOR_ADVANCE(2);
                    }
                    else {
                        CBOR_FIELD_GET_BOOL(extensions.hmac_secret, 2);
                    }
                    continue;
                }
                if (strcmp(_fd2, "credProtect") == 0) {
                    CBOR_FIELD_GET_UINT(extensions.credProtect, 2);
                    has_credprot = true;
                    continue;
                }
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "minPinLength", extensions.minPinLength);
                CBOR_FIELD_KEY_TEXT_VAL_BYTES(2, "credBlob", extensions.credBlob);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "largeBlobKey", extensions.largeBlobKey);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "thirdPartyPayment", extensions.thirdPartyPayment);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "pinComplexityPolicy", pin_complexity_policy);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "uvm", uvm);

                CBOR_ADVANCE(2);
            }
            CBOR_PARSE_MAP_END(_f1, 2);
        }
        else if (val_u == 0x07) { // options
            options.present = true;
            CBOR_PARSE_MAP_START(_f1, 2)
            {
                CBOR_FIELD_GET_KEY_TEXT(2);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "rk", options.rk);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "up", options.up);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "uv", options.uv);
                CBOR_ADVANCE(2);
            }
            CBOR_PARSE_MAP_END(_f1, 2);
        }
        else if (val_u == 0x08) { // pinUvAuthParam
            CBOR_FIELD_GET_BYTES(pinUvAuthParam, 1);
        }
        else if (val_u == 0x09) { // pinUvAuthProtocol
            CBOR_FIELD_GET_UINT(pinUvAuthProtocol, 1);
            pinUvAuthProtocol_present = true;
        }
        else if (val_u == 0x0A) { // enterpriseAttestation
            CBOR_FIELD_GET_UINT(enterpriseAttestation, 1);
            enterpriseAttestation_present = true;
        }
    }
    CBOR_PARSE_MAP_END(map, 1);
    if (val_c <= 4 || clientDataHash.present == false || rp.id.present == false || user.id.present == false) {
        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
    }
    if (clientDataHash.len != 32 || rp.id.len == 0) {
        CBOR_ERROR(CTAP1_ERR_INVALID_LEN);
    }
    if (user.id.len == 0) {
        CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
    }
    if (pinUvAuthProtocol_present && pinUvAuthProtocol != 1 && pinUvAuthProtocol != 2) {
        CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
    }
    if (enterpriseAttestation_present) {
        file_t *ef_ee_ea = file_search_by_fid(EF_EE_DEV_EA, NULL, SPECIFY_EF);
        if (!(get_opts() & FIDO2_OPT_EA) || !file_has_data(ef_ee_ea)) {
            CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
        }
        if (enterpriseAttestation != 1 && enterpriseAttestation != 2) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
    }
    if (hmac_secret_mc && extensions.hmac_secret != ptrue) {
        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
    }
    if (hmac_secret_mc) {
        if (kax.present == false || kay.present == false || crv == 0 || hmac_alg == 0 ||
            salt_enc.present == false || salt_auth.present == false) {
            CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
        }
        if (hmacSecretPinUvAuthProtocol != 1 && hmacSecretPinUvAuthProtocol != 2) {
            CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
        }
        if ((salt_enc.len != 32 && salt_enc.len != 48 && salt_enc.len != 64 && salt_enc.len != 80) ||
            (salt_auth.len != 16 && salt_auth.len != 32)) {
            CBOR_ERROR(CTAP1_ERR_INVALID_LEN);
        }
    }
    rp_id = rp.id.data;
    rp_id_len = rp.id.len;
    user_name = user.parent.name.data;
    display_name = user.displayName.data;

    flags = FIDO2_AUT_FLAG_AT;
    uint8_t rp_id_hash[RP_ID_HASH_LEN] = {0};
    mbedtls_sha256((uint8_t *) rp.id.data, rp.id.len, rp_id_hash, 0);

    if (pinUvAuthParam.present == true) {
        if (pinUvAuthParam.len == 0 || pinUvAuthParam.data == NULL) {
            if (check_user_presence() == false) {
                CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
            }
#ifndef ENABLE_EMULATION
            button_pressed = phy_data.up_btn != 0;
#endif
            if (!file_has_data(ef_pin)) {
                CBOR_ERROR(CTAP2_ERR_PIN_NOT_SET);
            }
            else {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
        }
        else {
            if (pinUvAuthProtocol_present == false) {
                CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
            }
        }
    }

    if (pubKeyCredParams_len == 0) {
        CBOR_ERROR(CTAP2_ERR_UNSUPPORTED_ALGORITHM);
    }

    for (unsigned int i = 0; i < pubKeyCredParams_len; i++) {
        if (pubKeyCredParams[i].type.present == false) {
            CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
        }
        if (pubKeyCredParams[i].alg == 0) {
            CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
        }
        if (strcmp(pubKeyCredParams[i].type.data, "public-key") != 0) {
            continue;
        }
#ifdef FIDO_NIST_STRICT
        bool strict_algorithm = pubKeyCredParams[i].alg == FIDO2_ALG_ESP384 || pubKeyCredParams[i].alg == FIDO2_ALG_ES384 ||
                                pubKeyCredParams[i].alg == FIDO2_ALG_ESP512 || pubKeyCredParams[i].alg == FIDO2_ALG_ES512;
#ifdef MBEDTLS_EDDSA_C
        strict_algorithm = strict_algorithm || pubKeyCredParams[i].alg == FIDO2_ALG_ED448;
#endif
#ifdef ENABLE_PQC
        strict_algorithm = strict_algorithm || fido_is_mldsa_alg((int)pubKeyCredParams[i].alg);
#endif
        if (!strict_algorithm) {
            continue;
        }
#endif
        if ((pubKeyCredParams[i].alg == FIDO2_ALG_ES256 || pubKeyCredParams[i].alg == FIDO2_ALG_ESP256) && fido_curve_is_enabled(PHY_CURVE_SECP256R1)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_P256;
            }
        }
        else if ((pubKeyCredParams[i].alg == FIDO2_ALG_ES384 || pubKeyCredParams[i].alg == FIDO2_ALG_ESP384) && fido_curve_is_enabled(PHY_CURVE_SECP384R1)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_P384;
            }
        }
        else if ((pubKeyCredParams[i].alg == FIDO2_ALG_ES512 || pubKeyCredParams[i].alg == FIDO2_ALG_ESP512) && fido_curve_is_enabled(PHY_CURVE_SECP521R1)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_P521;
            }
        }
        else if (pubKeyCredParams[i].alg == FIDO2_ALG_ESB256 && fido_curve_is_enabled(PHY_CURVE_BP256R1)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_BP256R1;
            }
        }
        else if (pubKeyCredParams[i].alg == FIDO2_ALG_ESB384 && fido_curve_is_enabled(PHY_CURVE_BP384R1)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_BP384R1;
            }
        }
        else if (pubKeyCredParams[i].alg == FIDO2_ALG_ESB512 && fido_curve_is_enabled(PHY_CURVE_BP512R1)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_BP512R1;
            }
        }
        else if (pubKeyCredParams[i].alg == FIDO2_ALG_ES256K && fido_curve_is_enabled(PHY_CURVE_SECP256K1)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_P256K1;
            }
        }
#ifdef MBEDTLS_EDDSA_C
        else if ((pubKeyCredParams[i].alg == FIDO2_ALG_EDDSA || pubKeyCredParams[i].alg == FIDO2_ALG_ED25519) && fido_curve_is_enabled(PHY_CURVE_ED25519)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_ED25519;
            }
        }
        else if (pubKeyCredParams[i].alg == FIDO2_ALG_ED448 && fido_curve_is_enabled(PHY_CURVE_ED448)) {
            if (curve <= 0) {
                curve = FIDO2_CURVE_ED448;
            }
        }
#endif
        else if (pubKeyCredParams[i].alg <= FIDO2_ALG_RS256 && pubKeyCredParams[i].alg >= FIDO2_ALG_RS512) {
            // pass
        }
#ifdef ENABLE_PQC
        else if (alg == 0 && fido_is_mldsa_alg((int)pubKeyCredParams[i].alg) && fido_mldsa_alg_is_enabled((int)pubKeyCredParams[i].alg)) {
            alg = (int)pubKeyCredParams[i].alg;
        }
#endif
        //else {
        //    CBOR_ERROR(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
        //}
        if (curve > 0 && alg == 0) {
            alg = (int)pubKeyCredParams[i].alg;
        }
    }
#ifdef ENABLE_PQC
    is_mldsa = fido_is_mldsa_alg(alg);
    if (is_mldsa) {
        curve = 0;
    }
    if (alg == 0 || (!is_mldsa && curve <= 0)) {
#else
    if (curve <= 0) {
#endif
        CBOR_ERROR(CTAP2_ERR_UNSUPPORTED_ALGORITHM);
    }

    if (options.present) {
        if (options.uv == ptrue) { //5.3
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
        if (options.rk != NULL) {
            if (get_opts() & FIDO2_OPT_NORK) { //5.4
                CBOR_ERROR(CTAP2_ERR_UNSUPPORTED_OPTION);
            }
        }
        else {
            options.rk = pfalse;
        }
        if (options.up == pfalse) { //5.6
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
        //else if (options.up == NULL) //5.7
        //rup = ptrue;
    }
    if (get_opts() & FIDO2_OPT_AUV) {
        if (!file_has_data(ef_pin) || (pinUvAuthParam.present == false && options.uv != ptrue)) { //6.2, 6.4
            CBOR_ERROR(CTAP2_ERR_PUAT_REQUIRED);
        }
    }
    else if (get_opts() & FIDO2_OPT_MCUV_NOTRQD) {
        if (file_has_data(ef_pin) && options.uv == pfalse && pinUvAuthParam.present == false && options.rk == ptrue) { //7.1
            CBOR_ERROR(CTAP2_ERR_PUAT_REQUIRED);
        }
    }
    else {
        if (file_has_data(ef_pin) && pinUvAuthParam.present == false && options.uv == pfalse) { //8.1
            CBOR_ERROR(CTAP2_ERR_PUAT_REQUIRED);
        }
    }
    if (has_credprot == true && (extensions.credProtect < CRED_PROT_UV_OPTIONAL || extensions.credProtect > CRED_PROT_UV_REQUIRED)) {
        CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
    }
    if (!((get_opts() & FIDO2_OPT_MCUV_NOTRQD) && options.rk != ptrue && options.uv != ptrue && pinUvAuthParam.present == false)) { //10.1
        if (pinUvAuthParam.present == true) { //11.1
            int ret = verify_paut((uint8_t)pinUvAuthProtocol, clientDataHash.data, (uint16_t)clientDataHash.len, pinUvAuthParam.data, pinUvAuthParam.len);
            if (ret != CborNoError) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            if (!(paut.permissions & CTAP_PERMISSION_MC)) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            if (paut.has_rp_id == true && memcmp(paut.rp_id_hash, rp_id_hash, RP_ID_HASH_LEN) != 0) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            if (getUserVerifiedFlagValue() == false) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            flags |= FIDO2_AUT_FLAG_UV;
            if (paut.has_rp_id == false) {
                memcpy(paut.rp_id_hash, rp_id_hash, RP_ID_HASH_LEN);
                paut.has_rp_id = true;
            }
        }
    }

    for (size_t e = 0; e < excludeList_len; e++) { //12.1
        if (excludeList[e].type.present == false || excludeList[e].id.present == false) {
            CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
        }
        if (strcmp(excludeList[e].type.data, (char *)"public-key") != 0) {
            continue;
        }
        Credential ecred = {0};
        if (credential_is_resident(excludeList[e].id.data, excludeList[e].id.len)) {
            for (int i = 0; i < MAX_RESIDENT_CREDENTIALS; i++) {
                file_t *ef_cred = file_search((uint16_t)(EF_CRED + i));
                if (!file_has_data(ef_cred) || !credential_resident_matches_rp(ef_cred, rp_id_hash)) {
                    continue;
                }
                if (credential_resident_matches_id(ef_cred, excludeList[e].id.data, excludeList[e].id.len)) {
                    if (credential_load_resident(ef_cred, rp_id_hash, &ecred) == 0 && (ecred.extensions.credProtect != CRED_PROT_UV_REQUIRED || (flags & FIDO2_AUT_FLAG_UV))) {
                        credential_free(&ecred);
                        if (options.up == ptrue || options.present == false || options.up == NULL) {
                            if (pinUvAuthParam.present == true) {
                                if (getUserPresentFlagValue() == false && check_user_presence() == false) {
                                    CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
                                }
                            }
                            else if (!(flags & FIDO2_AUT_FLAG_UP) && check_user_presence() == false) {
                                CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
                            }
                            flags |= FIDO2_AUT_FLAG_UP;
                            clearUserPresentFlag();
                            clearUserVerifiedFlag();
                            clearPinUvAuthTokenPermissionsExceptLbw();
                        }
                        CBOR_ERROR(CTAP2_ERR_CREDENTIAL_EXCLUDED);
                    }
                }
            }
        }
        else {
            if (credential_load(excludeList[e].id.data, excludeList[e].id.len, rp_id_hash, &ecred) == 0 && (ecred.extensions.credProtect != CRED_PROT_UV_REQUIRED || (flags & FIDO2_AUT_FLAG_UV))) {
                credential_free(&ecred);
                if (options.up == ptrue || options.present == false || options.up == NULL) {
                    if (pinUvAuthParam.present == true) {
                        if (getUserPresentFlagValue() == false && check_user_presence() == false) {
                            CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
                        }
                    }
                    else if (!(flags & FIDO2_AUT_FLAG_UP) && check_user_presence() == false) {
                        CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
                    }
                    flags |= FIDO2_AUT_FLAG_UP;
                    clearUserPresentFlag();
                    clearUserVerifiedFlag();
                    clearPinUvAuthTokenPermissionsExceptLbw();
                }
                CBOR_ERROR(CTAP2_ERR_CREDENTIAL_EXCLUDED);
            }
        }
        credential_free(&ecred);
    }

    if (extensions.largeBlobKey == pfalse || (extensions.largeBlobKey == ptrue && options.rk != ptrue)) {
        CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
    }

    if (options.up == ptrue || options.up == NULL) { //14.1
        if (pinUvAuthParam.present == true) {
            if (getUserPresentFlagValue() == false) {
                if (check_user_presence() == false) {
                    CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
                }
#ifndef ENABLE_EMULATION
                button_pressed = phy_data.up_btn != 0;
#endif
            }
        }
        else if (!(flags & FIDO2_AUT_FLAG_UP)) { // 14.2
            if (check_user_presence() == false) {
                CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
            }
#ifndef ENABLE_EMULATION
            button_pressed = phy_data.up_btn != 0;
#endif
        }
        flags |= FIDO2_AUT_FLAG_UP;
        clearUserPresentFlag();
        clearUserVerifiedFlag();
        clearPinUvAuthTokenPermissionsExceptLbw();
    }

    const known_app_t *ka = find_app_by_rp_id_hash(rp_id_hash);

    uint8_t cred_id[MAX_CRED_ID_LENGTH] = {0};
    uint16_t cred_id_len = 0;

    CBOR_CHECK(credential_create(&rp.id, &user.id, &user.parent.name, &user.displayName, &options, &extensions, (!ka || ka->use_sign_count == ptrue), alg, curve, cred_id, &cred_id_len));
    uint8_t cred_idr[CRED_RESIDENT_LEN] = {0};
    const uint8_t *key_seed = cred_id;
    size_t key_seed_len = cred_id_len;
    if (options.rk == ptrue) {
        credential_derive_resident(cred_id, cred_id_len, cred_idr);
        key_seed = cred_idr;
        key_seed_len = sizeof(cred_idr);
    }

    if (getUserVerifiedFlagValue()) {
        flags |= FIDO2_AUT_FLAG_UV;
    }
    size_t ext_len = 0;
    uint8_t ext[512] = {0};
    CborEncoder encoder, mapEncoder, mapEncoder2;
    if (extensions.present == true) {
        cbor_encoder_init(&encoder, ext, sizeof(ext), 0);
        int l = 0;
        uint8_t minPinLen = 0;
        if (extensions.hmac_secret == ptrue) {
            l++;
        }
        if (extensions.credProtect != 0) {
            l++;
        }
        if (extensions.minPinLength == ptrue) {
            file_t *ef_minpin = file_search_by_fid(EF_MINPINLEN, NULL, SPECIFY_EF);
            if (file_has_data(ef_minpin) && file_get_data(ef_minpin)[0] > 0 && minpin_contains_rp(rp_id_hash)) {
                minPinLen = file_get_data(ef_minpin)[0];
                l++;
            }
        }
        if (extensions.credBlob.present == true) {
            l++;
        }
        if (extensions.thirdPartyPayment == ptrue) {
            l++;
        }
        if (hmac_secret_mc) {
            l++;
        }
        if (pin_complexity_policy == ptrue && minpin_contains_rp(rp_id_hash)) {
            l++;
        }
        if (uvm == ptrue) {
            l++;
        }
        if (l > 0) {
            CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, l));
            if (uvm == ptrue) {
                CborEncoder uvm_outer, uvm_entry;

                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "uvm"));
                CBOR_CHECK(cbor_encoder_create_array(&mapEncoder, &uvm_outer, 1));
                CBOR_CHECK(cbor_encoder_create_array(&uvm_outer, &uvm_entry, 3));

                CBOR_CHECK(cbor_encode_uint(&uvm_entry, 0x00000800)); // passcode_external
                CBOR_CHECK(cbor_encode_uint(&uvm_entry, 0x0002));     // hardware
                CBOR_CHECK(cbor_encode_uint(&uvm_entry, 0x0004));     // on_chip

                CBOR_CHECK(cbor_encoder_close_container(&uvm_outer, &uvm_entry));
                CBOR_CHECK(cbor_encoder_close_container(&mapEncoder, &uvm_outer));
            }
            if (extensions.credBlob.present == true) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "credBlob"));
                CBOR_CHECK(cbor_encode_boolean(&mapEncoder, extensions.credBlob.len < MAX_CREDBLOB_LENGTH));
            }
            if (extensions.credProtect != 0) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "credProtect"));
                CBOR_CHECK(cbor_encode_uint(&mapEncoder, extensions.credProtect));
            }
            if (extensions.hmac_secret == ptrue) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "hmac-secret"));
                CBOR_CHECK(cbor_encode_boolean(&mapEncoder, true));
            }
            if (minPinLen > 0) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "minPinLength"));
                CBOR_CHECK(cbor_encode_uint(&mapEncoder, minPinLen));
            }
            if (extensions.thirdPartyPayment == ptrue) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "thirdPartyPayment"));
                CBOR_CHECK(cbor_encode_boolean(&mapEncoder, true));
            }
            if (hmac_secret_mc) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "hmac-secret-mc"));

                uint8_t sharedSecret[64] = {0};
                mbedtls_ecp_point Qp;
                mbedtls_ecp_point_init(&Qp);
                mbedtls_mpi_lset(&Qp.Z, 1);
                if (mbedtls_mpi_read_binary(&Qp.X, kax.data, kax.len) != 0) {
                    mbedtls_ecp_point_free(&Qp);
                    CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
                }
                if (mbedtls_mpi_read_binary(&Qp.Y, kay.data, kay.len) != 0) {
                    mbedtls_ecp_point_free(&Qp);
                    CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
                }
                int ret = ecdh((uint8_t)hmacSecretPinUvAuthProtocol, &Qp, sharedSecret);
                mbedtls_ecp_point_free(&Qp);
                if (ret != 0) {
                    mbedtls_platform_zeroize(sharedSecret, sizeof(sharedSecret));
                    CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
                }
                if (verify_hmac_secret((uint8_t)hmacSecretPinUvAuthProtocol, sharedSecret, salt_enc.data, (uint16_t)salt_enc.len, salt_auth.data, (uint16_t)salt_auth.len) != 0) {
                    mbedtls_platform_zeroize(sharedSecret, sizeof(sharedSecret));
                    CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
                }
                uint8_t salt_dec[64] = {0};
                size_t poff = ((size_t)hmacSecretPinUvAuthProtocol - 1u) * IV_SIZE;
                if (salt_enc.len != 32 + poff && salt_enc.len != 64 + poff) {
                    mbedtls_platform_zeroize(sharedSecret, sizeof(sharedSecret));
                    CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
                }
                ret = decrypt((uint8_t)hmacSecretPinUvAuthProtocol, sharedSecret, salt_enc.data, (uint16_t)salt_enc.len, salt_dec);
                if (ret != 0) {
                    mbedtls_platform_zeroize(sharedSecret, sizeof(sharedSecret));
                    CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
                }
                uint8_t cred_random[64] = {0}, *crd = NULL;
                ret = credential_derive_hmac_key(key_seed, key_seed_len, cred_random);
                if (ret != 0) {
                    mbedtls_platform_zeroize(sharedSecret, sizeof(sharedSecret));
                    CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
                }
                if (flags & FIDO2_AUT_FLAG_UV) {
                    crd = cred_random + 32;
                }
                else {
                    crd = cred_random;
                }
                uint8_t out1[64] = {0}, hmac_res[80] = {0};
                mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), crd, 32, salt_dec, 32, out1);
                if ((uint8_t)salt_enc.len == 64 + poff) {
                    mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), crd, 32, salt_dec + 32, 32, out1 + 32);
                }
                encrypt((uint8_t)hmacSecretPinUvAuthProtocol, sharedSecret, out1, (uint16_t)(salt_enc.len - poff), hmac_res);
                CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, hmac_res, salt_enc.len));
            }
            if (pin_complexity_policy == ptrue && minpin_contains_rp(rp_id_hash)) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "pinComplexityPolicy"));
                file_t *ef_pin_complexity_policy = file_search_by_fid(EF_PIN_COMPLEXITY_POLICY, NULL, SPECIFY_EF);
                CBOR_CHECK(cbor_encode_boolean(&mapEncoder, file_has_data(ef_pin_complexity_policy)));
            }

            CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
            ext_len = cbor_encoder_get_buffer_size(&encoder, ext);
            flags |= FIDO2_AUT_FLAG_ED;
        }
    }
    mbedtls_ecp_keypair ekey;
    mbedtls_ecp_keypair_init(&ekey);
#ifdef ENABLE_PQC
    int ret = is_mldsa ? fido_mldsa_keypair(alg, key_seed, key_seed_len, &mldsa_keypair) : fido_load_key(curve, key_seed, &ekey);
#else
    int ret = fido_load_key(curve, key_seed, &ekey);
#endif
    if (ret != 0) {
        mbedtls_ecp_keypair_free(&ekey);
        CBOR_ERROR(CTAP1_ERR_OTHER);
    }
#ifdef ENABLE_PQC
    if (!is_mldsa) {
#endif
        const mbedtls_ecp_curve_info *cinfo = mbedtls_ecp_curve_info_from_grp_id(ekey.grp.id);
        if (cinfo == NULL) {
            mbedtls_ecp_keypair_free(&ekey);
            CBOR_ERROR(CTAP1_ERR_OTHER);
        }
#ifdef ENABLE_PQC
    }
#endif
    size_t olen = 0;
    uint32_t ctr = 0;
    if (bump_sign_counter(&ctr) != PICOKEYS_OK) {
        mbedtls_ecp_keypair_free(&ekey);
        CBOR_ERROR(CTAP2_ERR_PROCESSING);
    }
#ifdef ENABLE_PQC
    uint8_t cbor_buf[3072] = {0};
#else
    uint8_t cbor_buf[1024] = {0};
#endif
    cbor_encoder_init(&encoder, cbor_buf, sizeof(cbor_buf), 0);
#ifdef ENABLE_PQC
    if (is_mldsa) {
        CBOR_CHECK(COSE_mldsa_key(alg, mldsa_keypair.public_key, mldsa_keypair.public_key_len, &encoder, &mapEncoder));
    }
    else {
#endif
    CBOR_CHECK(COSE_key(&ekey, alg, &encoder, &mapEncoder));
#ifdef ENABLE_PQC
    }
#endif
    size_t rs = cbor_encoder_get_buffer_size(&encoder, cbor_buf);

    size_t aut_data_len = RP_ID_HASH_LEN + 1 + 4 + (16 + 2 + (options.rk == ptrue ? CRED_RESIDENT_LEN : cred_id_len) + rs) + ext_len;
    aut_data = (uint8_t *) calloc(1, aut_data_len + clientDataHash.len);
    if (!aut_data) {
        mbedtls_ecp_keypair_free(&ekey);
        CBOR_ERROR(CTAP2_ERR_PROCESSING);
    }
    uint8_t *pa = aut_data;
    memcpy(pa, rp_id_hash, RP_ID_HASH_LEN); pa += RP_ID_HASH_LEN;
    *pa++ = flags;
    pa += put_uint32_be(ctr, pa);
    memcpy(pa, aaguid, 16); pa += 16;
    if (options.rk == ptrue) {
        pa += put_uint16_be(sizeof(cred_idr), pa);
        memcpy(pa, cred_idr, sizeof(cred_idr)); pa += sizeof(cred_idr);
    }
    else {
        pa += put_uint16_be(cred_id_len, pa);
        memcpy(pa, cred_id, cred_id_len); pa += (uint16_t)cred_id_len;
    }
    memcpy(pa, cbor_buf, rs); pa += (uint16_t)rs;
    memcpy(pa, ext, ext_len); pa += (uint16_t)ext_len;
    if ((size_t)(pa - aut_data) != aut_data_len) {
        mbedtls_ecp_keypair_free(&ekey);
        CBOR_ERROR(CTAP1_ERR_OTHER);
    }

    memcpy(pa, clientDataHash.data, clientDataHash.len);
    uint8_t hash[64] = {0}, ec_sig[MBEDTLS_ECDSA_MAX_LEN] = {0};
    uint8_t *sig = ec_sig;
    size_t sig_capacity = sizeof(ec_sig);
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
#ifdef ENABLE_PQC
    if (!is_mldsa) {
#endif
    if (ekey.grp.id == MBEDTLS_ECP_DP_SECP384R1 || ekey.grp.id == MBEDTLS_ECP_DP_BP384R1) {
        md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA384);
    }
    else if (ekey.grp.id == MBEDTLS_ECP_DP_SECP521R1 || ekey.grp.id == MBEDTLS_ECP_DP_BP512R1) {
        md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    }
#ifdef MBEDTLS_EDDSA_C
    else if (ekey.grp.id == MBEDTLS_ECP_DP_ED25519 || ekey.grp.id == MBEDTLS_ECP_DP_ED448) {
        md = NULL;
    }
#endif
#ifdef ENABLE_PQC
    }
#endif

    bool self_attestation = true;
    if (enterpriseAttestation == 2 || (ka && ka->use_self_attestation == pfalse)) {
        if (!is_mldsa) {
            mbedtls_ecp_keypair_free(&ekey);
        }
        mbedtls_ecp_keypair_init(&ekey);
        uint8_t key[32] = {0};
        if (load_keydev(key) != 0) {
            CBOR_ERROR(CTAP1_ERR_OTHER);
        }
        ret = mbedtls_ecp_read_key(MBEDTLS_ECP_DP_SECP256R1, &ekey, key, 32);
        mbedtls_platform_zeroize(key, sizeof(key));
        if (ret != 0) {
            mbedtls_ecp_keypair_free(&ekey);
            CBOR_ERROR(CTAP2_ERR_PROCESSING);
        }
        md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
        self_attestation = false;
    }
#ifdef ENABLE_PQC
    if (is_mldsa && self_attestation) {
        sig_capacity = fido_mldsa_signature_size(alg);
        mldsa_sig = (uint8_t *)calloc(1, sig_capacity);
        if (!mldsa_sig) {
            CBOR_ERROR(CTAP2_ERR_PROCESSING);
        }
        sig = mldsa_sig;
        ret = fido_mldsa_sign(alg, &mldsa_keypair, aut_data, aut_data_len + clientDataHash.len, sig, sig_capacity, &olen);
    }
    else {
#endif
        if (md != NULL) {
            ret = mbedtls_md(md, aut_data, aut_data_len + clientDataHash.len, hash);
            if (ret == 0) {
                ret = mbedtls_ecdsa_write_signature(&ekey, mbedtls_md_get_type(md), hash, mbedtls_md_get_size(md), sig, sig_capacity, &olen, random_fill_iterator, NULL);
            }
        }
#ifdef MBEDTLS_EDDSA_C
        else {
            ret = mbedtls_eddsa_write_signature(&ekey, aut_data, aut_data_len + clientDataHash.len, sig, sig_capacity, &olen, MBEDTLS_EDDSA_PURE, NULL, 0, random_fill_iterator, NULL);
        }
#endif
#ifdef ENABLE_PQC
    }
#endif
    mbedtls_ecp_keypair_free(&ekey);
    if (ret != 0) {
        CBOR_ERROR(CTAP2_ERR_PROCESSING);
    }

    uint8_t largeBlobKey[32] = {0};
    if (extensions.largeBlobKey == ptrue && options.rk == ptrue) {
        ret = credential_derive_large_blob_key(key_seed, key_seed_len, largeBlobKey);
        if (ret != 0) {
            CBOR_ERROR(CTAP2_ERR_PROCESSING);
        }
    }

    cbor_encoder_init(&encoder, ctap_resp->init.data + 1, CTAP_MAX_CBOR_PAYLOAD, 0);
    uint8_t lparams = 3;
    if (enterpriseAttestation == 2) {
        lparams++;
    }
    if (extensions.largeBlobKey == ptrue && options.rk == ptrue) {
        lparams++;
    }
    CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, lparams));

    CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x01));
    CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "packed"));
    CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x02));
    CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, aut_data, aut_data_len));
    CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x03));

    CBOR_CHECK(cbor_encoder_create_map(&mapEncoder, &mapEncoder2, self_attestation == false || is_nk ? 3 : 2));
    CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "alg"));
    CBOR_CHECK(cbor_encode_negative_int(&mapEncoder2, self_attestation || is_nk ? -alg : -FIDO2_ALG_ES256));
    CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "sig"));
    CBOR_CHECK(cbor_encode_byte_string(&mapEncoder2, sig, olen));
    if (self_attestation == false || is_nk) {
        CborEncoder arrEncoder;
        file_t *ef_cert = NULL;
        if (enterpriseAttestation == 2) {
            ef_cert = file_search_by_fid(EF_EE_DEV_EA, NULL, SPECIFY_EF);
        }
        if (!file_has_data(ef_cert)) {
            ef_cert = ef_certdev;
        }
        CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "x5c"));
        CBOR_CHECK(cbor_encoder_create_array(&mapEncoder2, &arrEncoder, 1));
        CBOR_CHECK(cbor_encode_byte_string(&arrEncoder, file_get_data(ef_cert), file_get_size(ef_cert)));
        CBOR_CHECK(cbor_encoder_close_container(&mapEncoder2, &arrEncoder));
    }
    CBOR_CHECK(cbor_encoder_close_container(&mapEncoder, &mapEncoder2));

    if (enterpriseAttestation == 2) {
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x04));
        CBOR_CHECK(cbor_encode_boolean(&mapEncoder, true));
    }

    if (extensions.largeBlobKey == ptrue && options.rk == ptrue) {
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x05));
        CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, largeBlobKey, sizeof(largeBlobKey)));
    }
    mbedtls_platform_zeroize(largeBlobKey, sizeof(largeBlobKey));
    CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
    resp_size = cbor_encoder_get_buffer_size(&encoder, ctap_resp->init.data + 1);
    if (resp_size > CTAP_MAX_PACKET_SIZE) {
        CBOR_ERROR(CTAP2_ERR_LIMIT_EXCEEDED);
    }

    if (options.rk == ptrue) {
        if (credential_store(cred_id, cred_id_len, rp_id_hash, cbor_buf, rs) != 0) {
            CBOR_ERROR(CTAP2_ERR_KEY_STORE_FULL);
        }
        dev_state_update(DEV_STATE_CRED_STATE);
    }
    flash_commit();
err:
    {
        event_field_t event_fields[6];
        size_t event_fields_len = 0;
        uint8_t algorithm[4] = { (uint8_t)(alg >> 24), (uint8_t)(alg >> 16), (uint8_t)(alg >> 8), (uint8_t)alg };
        uint8_t auth_flags = flags;
        uint8_t event_error = (uint8_t)error;
        if (rp.id.present) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_RPID, CONST_BYTE_ARRAY((const uint8_t *)rp.id.data, rp.id.len) };
        }
        if (user.parent.name.present) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_USER_NAME, CONST_BYTE_ARRAY((const uint8_t *)user.parent.name.data, user.parent.name.len) };
        }
        if (user.displayName.present) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_USER_DISPLAY_NAME, CONST_BYTE_ARRAY((const uint8_t *)user.displayName.data, user.displayName.len) };
        }
        if (alg != 0) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_ALGO, CONST_BYTE_ARRAY(algorithm, sizeof(algorithm)) };
        }
        event_fields[event_fields_len++] = (event_field_t){ TLV_AUTH_FLAGS, CONST_BYTE_ARRAY(&auth_flags, sizeof(auth_flags)) };
        if (error != CborNoError) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_ERROR, CONST_BYTE_ARRAY(&event_error, sizeof(event_error)) };
        }
        event_send(OP_MC, error == CborNoError ? RC_OK : RC_ERROR, event_fields, event_fields_len);
    }
    current_fido_operation = OP_NONE;
    rp_id = NULL;
    rp_id_len = 0;
    CBOR_FREE_BYTE_STRING(clientDataHash);
    CBOR_FREE_BYTE_STRING(pinUvAuthParam);
    CBOR_FREE_BYTE_STRING(rp.id);
    CBOR_FREE_BYTE_STRING(rp.parent.name);
    CBOR_FREE_BYTE_STRING(user.id);
    CBOR_FREE_BYTE_STRING(user.displayName);
    CBOR_FREE_BYTE_STRING(user.parent.name);
    CBOR_FREE_BYTE_STRING(kax);
    CBOR_FREE_BYTE_STRING(kay);
    CBOR_FREE_BYTE_STRING(salt_enc);
    CBOR_FREE_BYTE_STRING(salt_auth);
    if (extensions.present == true) {
        CBOR_FREE_BYTE_STRING(extensions.credBlob);
    }
    for (size_t n = 0; n < MAX_CREDENTIAL_COUNT_IN_LIST; n++) {
        CBOR_FREE_BYTE_STRING(pubKeyCredParams[n].type);
    }

    for (size_t m = 0; m < MAX_CREDENTIAL_COUNT_IN_LIST; m++) {
        CBOR_FREE_BYTE_STRING(excludeList[m].type);
        CBOR_FREE_BYTE_STRING(excludeList[m].id);
        for (size_t n = 0; n < excludeList[m].transports_len; n++) {
            CBOR_FREE_BYTE_STRING(excludeList[m].transports[n]);
        }
    }
    if (aut_data) {
        free(aut_data);
    }
#ifdef ENABLE_PQC
    if (mldsa_sig) {
        mbedtls_platform_zeroize(mldsa_sig, fido_mldsa_signature_size(alg));
        free(mldsa_sig);
    }
    fido_mldsa_keypair_free(&mldsa_keypair);
#endif
    if (error != CborNoError) {
        if (error == CborErrorImproperValue) {
            return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        }
        return error;
    }
#ifndef ENABLE_EMULATION
    if (!button_pressed) {
        fido_led_3_blinks();
    }
#endif
    res_APDU_size = (uint16_t)resp_size;
    return 0;
}
