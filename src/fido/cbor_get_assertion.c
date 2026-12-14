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
#include "cbor.h"
#include "ctap.h"
#if defined(PICO_PLATFORM)
#include "bsp/board.h"
#endif
#include "hid/ctap_hid.h"
#include "fido.h"
#include "files.h"
#include "crypto_utils.h"
#include "apdu.h"
#include "cbor_make_credential.h"
#include "credential.h"
#include "mbedtls/sha256.h"
#include "random.h"
#ifndef ENABLE_EMULATION
#include "button.h"
#endif
#include "event.h"
#ifdef ENABLE_PREVIEW_SIGN
#include "arkg.h"
#include "mbedtls/constant_time.h"
#endif

int cbor_get_assertion(const uint8_t *data, size_t len, bool next);
extern char *rp_id, *user_name, *display_name;
extern size_t rp_id_len;
extern uint8_t current_fido_operation;

bool residentx = false;
Credential credsx[MAX_CREDENTIAL_COUNT_IN_LIST] = { 0 };
uint8_t credentialCounter = 1;
uint8_t numberOfCredentialsx = 0;
uint8_t flagsx = 0;
uint32_t timerx = 0;
uint32_t channelx = 0;
uint8_t *datax = NULL;
size_t lenx = 0;

void reset_gna_state(void) {
    for (int i = 0; i < MAX_CREDENTIAL_COUNT_IN_LIST; i++) {
        credential_free(&credsx[i]);
    }
    if (datax) {
        free(datax);
        datax = NULL;
    }
    lenx = 0;
    residentx = false;
    timerx = 0;
    channelx = 0;
    flagsx = 0;
    credentialCounter = 0;
    numberOfCredentialsx = 0;
}

int cbor_get_next_assertion(const uint8_t *data, size_t len) {
    (void) data;
    (void) len;
    CborError error = CborNoError;
    uint32_t channel = ctap_req ? ctap_req->cid : 0;
    if (channelx != channel) {
        CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
    }
    if (credentialCounter >= numberOfCredentialsx) {
        CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
    }
    if (board_millis() - timerx >= STATEFUL_WALK_IDLE_MS) {
        CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
    }
    CBOR_CHECK(cbor_get_assertion(datax, lenx, true));
    timerx = board_millis();
    credentialCounter++;
err:
    if (error != CborNoError || credentialCounter == numberOfCredentialsx) {
        reset_gna_state();
        if (error == CborErrorImproperValue) {
            return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        }
        return error;
    }
    return 0;
}

int cbor_get_assertion(const uint8_t *data, size_t len, bool next) {
    current_fido_operation = OP_GA;
    size_t resp_size = 0;
    uint64_t pinUvAuthProtocol = 0, hmacSecretPinUvAuthProtocol = 1;
    CredOptions options = { 0 };
    CredExtensions extensions = { 0 };
    CborParser parser;
    CborEncoder encoder, mapEncoder, mapEncoder2;
    CborValue map;
    CborError error = CborNoError;
    CborByteString pinUvAuthParam = { 0 }, clientDataHash = { 0 };
    CborCharString rpId = { 0 };
    PublicKeyCredentialDescriptor allowList[MAX_CREDENTIAL_COUNT_IN_LIST] = { 0 };
    Credential creds[MAX_CREDENTIAL_COUNT_IN_LIST] = { 0 };
    size_t allowList_len = 0, creds_len = 0;
    uint8_t *aut_data = NULL;
    bool asserted = false, up = false, uv = false, pinUvAuthProtocol_present = false;
    int64_t kty = 2, alg = 0, crv = 0;
    CborByteString kax = { 0 }, kay = { 0 }, salt_enc = { 0 }, salt_auth = { 0 };
    const bool *credBlob = NULL;
    uint8_t flags = 0;
    uint8_t numberOfCredentials = 0;
    Credential *selcred = NULL;
    bool resident = false;
#ifndef ENABLE_EMULATION
    bool button_pressed = false;
#endif

    CBOR_CHECK(cbor_parser_init(data, len, 0, &parser, &map));
    uint64_t val_c = 1;
    CBOR_PARSE_MAP_START(map, 1)
    {
        uint64_t val_u = 0;
        CBOR_FIELD_GET_UINT(val_u, 1);
        if (val_c <= 2 && val_c != val_u) {
            CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
        }
        if (val_u < val_c) {
            CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
        }
        val_c = val_u + 1;
        if (val_u == 0x01) {
            CBOR_FIELD_GET_TEXT(rpId, 1);
        }
        else if (val_u == 0x02) {
            CBOR_FIELD_GET_BYTES(clientDataHash, 1);
        }
        else if (val_u == 0x03) { // excludeList
            CBOR_PARSE_ARRAY_START(_f1, 2)
            {
                if (allowList_len >= MAX_CREDENTIAL_COUNT_IN_LIST) {
                    CBOR_ERROR(CTAP2_ERR_LIMIT_EXCEEDED);
                }
                PublicKeyCredentialDescriptor *pc = &allowList[allowList_len];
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
                allowList_len++;
            }
            CBOR_PARSE_ARRAY_END(_f1, 2);
        }
        else if (val_u == 0x04) { // extensions
            extensions.present = true;
            CBOR_PARSE_MAP_START(_f1, 2)
            {
                CBOR_FIELD_GET_KEY_TEXT(2);
                if (strcmp(_fd2, "hmac-secret") == 0) {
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
                    bool hmac_secret_has_fields = false;
                    CBOR_PARSE_MAP_START(_f2, 3)
                    {
                        hmac_secret_has_fields = true;
                        CBOR_FIELD_GET_UINT(ukey, 3);
                        if (ukey == 0x01) {
                            CBOR_CHECK(COSE_read_key(&_f3, &kty, &alg, &crv, &kax, &kay));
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
                    if (hmac_secret_has_fields) {
                        extensions.hmac_secret = ptrue;
                    }
                    continue;
                }
                if (strcmp(_fd2, "credProtect") == 0) {
                    uint64_t ignored = 0;
                    CBOR_FIELD_GET_UINT(ignored, 2);
                    continue;
                }
                if (strcmp(_fd2, "minPinLength") == 0) {
                    bool ignored = false;
                    CBOR_ASSERT(cbor_value_is_boolean(&_f2) == true);
                    CBOR_CHECK(cbor_value_get_boolean(&_f2, &ignored));
                    CBOR_CHECK(cbor_value_advance_fixed(&_f2));
                    continue;
                }
                if (strcmp(_fd2, "hmac-secret-mc") == 0) {
                    CBOR_ASSERT(cbor_value_is_map(&_f2) == true || cbor_value_is_boolean(&_f2) == true);
                    if (cbor_value_is_map(&_f2) && !cbor_value_is_length_known(&_f2)) {
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                    CBOR_ADVANCE(2);
                    continue;
                }
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "credBlob", credBlob);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "largeBlobKey", extensions.largeBlobKey);
                CBOR_FIELD_KEY_TEXT_VAL_BOOL(2, "thirdPartyPayment", extensions.thirdPartyPayment);
#ifdef ENABLE_PREVIEW_SIGN
                /* previewSign v4: accept only a finite-length map with:
                 *   Key 2 = inner credential ID / signing key handle (required)
                 *   Key 6 = tbs (to-be-signed data, required)
                 *   Key 7 = additional_args CBOR (optional, required for ARKG) */
                if (strcmp(_fd2, "previewSign") == 0) {
                    CBOR_ASSERT(cbor_value_is_map(&_f2) == true);
                    if (!cbor_value_is_length_known(&_f2)) {
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                    extensions.previewSign = ptrue;
                    CborValue _psf;
                    CBOR_CHECK(cbor_value_enter_container(&_f2, &_psf));
                    while (!cbor_value_at_end(&_psf)) {
                        int64_t ps_key = 0;
                        CBOR_ASSERT(cbor_value_is_integer(&_psf) == true);
                        CBOR_CHECK(cbor_value_get_int64(&_psf, &ps_key));
                        CBOR_CHECK(cbor_value_advance_fixed(&_psf));
                        if (ps_key == 2) {
                            /* Key 2 = inner credential ID */
                            if (extensions.ps_key_handle.present) {
                                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                            }
                            CBOR_ASSERT(cbor_value_is_byte_string(&_psf) == true);
                            CBOR_CHECK(cbor_value_dup_byte_string(&_psf, &extensions.ps_key_handle.data, &extensions.ps_key_handle.len, &_psf));
                            extensions.ps_key_handle.present = true;
                        }
                        else if (ps_key == 6) {
                            /* Key 6 = tbs (to-be-signed data) */
                            if (extensions.ps_tbs.present) {
                                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                            }
                            CBOR_ASSERT(cbor_value_is_byte_string(&_psf) == true);
                            CBOR_CHECK(cbor_value_dup_byte_string(&_psf, &extensions.ps_tbs.data, &extensions.ps_tbs.len, &_psf));
                            extensions.ps_tbs.present = true;
                        }
                        else if (ps_key == 7) {
                            /* Key 7 = additional_args (CBOR-encoded COSE_Sign_Args) */
                            if (extensions.ps_additional_args.present) {
                                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                            }
                            CBOR_ASSERT(cbor_value_is_byte_string(&_psf) == true);
                            CBOR_CHECK(cbor_value_dup_byte_string(&_psf, &extensions.ps_additional_args.data, &extensions.ps_additional_args.len, &_psf));
                            extensions.ps_additional_args.present = true;
                        }
                        else if (ps_key == 3 || ps_key == 4) {
                            /* Registration ceremony parameters are forbidden during authentication */
                            CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
                        }
                        else {
                            CBOR_ERROR(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                        }
                    }
                    CBOR_CHECK(cbor_value_leave_container(&_f2, &_psf));
                    continue;
                }
#endif
                CBOR_ADVANCE(2);
            }
            CBOR_PARSE_MAP_END(_f1, 2);
        }
        else if (val_u == 0x05) { // options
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
        else if (val_u == 0x06) { // pinUvAuthParam
            CBOR_FIELD_GET_BYTES(pinUvAuthParam, 1);
        }
        else if (val_u == 0x07) { // pinUvAuthProtocol
            CBOR_FIELD_GET_UINT(pinUvAuthProtocol, 1);
            pinUvAuthProtocol_present = true;
        }
    }
    CBOR_PARSE_MAP_END(map, 1);

    if (val_c <= 2 || rpId.present == false || clientDataHash.present == false) {
        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
    }
    if (rpId.len == 0 || clientDataHash.len != 32) {
        CBOR_ERROR(CTAP1_ERR_INVALID_LEN);
    }
    if (pinUvAuthProtocol_present && pinUvAuthProtocol != 1 && pinUvAuthProtocol != 2) {
        CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
    }
    rp_id = rpId.data;
    rp_id_len = rpId.len;
    user_name = NULL;
    display_name = NULL;

    uint8_t rp_id_hash[RP_ID_HASH_LEN] = {0};
    mbedtls_sha256((uint8_t *) rpId.data, rpId.len, rp_id_hash, 0);

    if (next == false) {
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
        if (options.present) {
            if (options.uv == ptrue) { //4.3
                CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
            }
            if (options.uv == NULL || pinUvAuthParam.present == true) {
                uv = false;
            }
            else {
                uv = *options.uv;
            }
            //if (options.up != NULL) { //4.5
            //    CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
            //}
            if (options.rk != NULL) {
                CBOR_ERROR(CTAP2_ERR_UNSUPPORTED_OPTION);
            }
            //else if (options.up == NULL) //5.7
            //rup = ptrue;
            if (options.up != NULL) {
                up = *options.up;
            }
            else {
                up = true;
            }
        }

        if (pinUvAuthParam.present == true) { //6.1
            int ret = verify_paut((uint8_t)pinUvAuthProtocol, clientDataHash.data, (uint16_t)clientDataHash.len, pinUvAuthParam.data, pinUvAuthParam.len);
            if (ret != CborNoError) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            if (getUserVerifiedFlagValue() == false) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            if (!(paut.permissions & CTAP_PERMISSION_GA)) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            if (paut.has_rp_id == true && memcmp(paut.rp_id_hash, rp_id_hash, RP_ID_HASH_LEN) != 0) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            if (paut.has_rp_id == false) {
                memcpy(paut.rp_id_hash, rp_id_hash, RP_ID_HASH_LEN);
                paut.has_rp_id = true;
            }
            flags |= FIDO2_AUT_FLAG_UV;
            // Check pinUvAuthToken permissions. See 6.2.2.4
        }
        if (extensions.present == true && extensions.hmac_secret == ptrue) {
            if (kax.present == false || kay.present == false || crv == 0 || alg == 0 ||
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

        bool silent = (up == false && uv == false);

        if (options.up == pfalse && extensions.hmac_secret == ptrue) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }
#ifdef ENABLE_PREVIEW_SIGN
        if (extensions.previewSign == ptrue) {
            /* v4 steps 1-2: non-empty allowList, kh (key 2), and tbs (key 6) are required */
            if (allowList_len == 0 || !extensions.ps_key_handle.present || !extensions.ps_tbs.present) {
                CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
            }
        }
#endif

        if (allowList_len > 0) {
            for (size_t e = 0; e < allowList_len; e++) {
                if (allowList[e].type.present == false || allowList[e].id.present == false) {
                    CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
                }
                if (strcmp(allowList[e].type.data, "public-key") != 0) {
                    continue;
                }
                if (credential_is_resident(allowList[e].id.data, allowList[e].id.len)) {
                    for (int i = 0; i < MAX_RESIDENT_CREDENTIALS && creds_len < MAX_CREDENTIAL_COUNT_IN_LIST; i++) {
                        file_t *ef = file_search((uint16_t)(EF_CRED + i));
                        if (!file_has_data(ef) || !credential_resident_matches_rp(ef, rp_id_hash)) {
                            continue;
                        }
                        if (credential_resident_matches_id(ef, allowList[e].id.data, allowList[e].id.len)) {
                            if (credential_load_resident(ef, rp_id_hash, &creds[creds_len]) != 0) {
                                // Should never happen
                                credential_free(&creds[creds_len]);
                                continue;
                            }
                            resident = true;
                            creds_len++;
                            silent = false; // If we are able to load a credential, we are not silent
                            break;
                        }
                    }
                }
                else {
                    if (credential_load(allowList[e].id.data, allowList[e].id.len, rp_id_hash, &creds[creds_len]) != 0) {
                        credential_free(&creds[creds_len]);
                    }
                    else {
                        creds_len++;
                        silent = false; // If we are able to load a credential, we are not silent
                        // Even we provide allowList, we need to check if the credential is resident
                        if (!resident) {
                            for (int i = 0; i < MAX_RESIDENT_CREDENTIALS && creds_len < MAX_CREDENTIAL_COUNT_IN_LIST; i++) {
                                file_t *ef = file_search((uint16_t)(EF_CRED + i));
                                if (!file_has_data(ef) || !credential_resident_matches_rp(ef, rp_id_hash)) {
                                    continue;
                                }
                                if (credential_resident_matches_id(ef, allowList[e].id.data, allowList[e].id.len)) {
                                    resident = true;
                                    break;
                                }
                            }
                            if (resident) {
                                break;
                            }
                        }
                    }
                }
            }
        }
        else {
            for (int i = 0; i < MAX_RESIDENT_CREDENTIALS && creds_len < MAX_CREDENTIAL_COUNT_IN_LIST; i++) {
                file_t *ef = file_search((uint16_t)(EF_CRED + i));
                if (!file_has_data(ef) || !credential_resident_matches_rp(ef, rp_id_hash)) {
                    continue;
                }
                int ret = credential_load_resident(ef, rp_id_hash, &creds[creds_len]);
                if (ret != 0) {
                    credential_free(&creds[creds_len]);
                }
                else {
                    creds_len++;
                    silent = false; // If we are able to load a credential, we are not silent
                }
            }
            resident = true;
        }
        for (size_t i = 0; i < creds_len; i++) {
            if (creds[i].present == true) {
                if (creds[i].extensions.present == true) {
                    if (creds[i].extensions.credProtect == CRED_PROT_UV_REQUIRED && !(flags & FIDO2_AUT_FLAG_UV)) {
                        credential_free(&creds[i]);
                    }
                    else if (creds[i].extensions.credProtect == CRED_PROT_UV_OPTIONAL_WITH_LIST && allowList_len == 0 && !(flags & FIDO2_AUT_FLAG_UV)) {
                        credential_free(&creds[i]);
                    }
                    else {
                        if (numberOfCredentials != i) {
                            creds[numberOfCredentials++] = creds[i];
                        }
                        else {
                            numberOfCredentials++;
                        }
                    }
                }
                else {
                    if (numberOfCredentials != i) {
                        creds[numberOfCredentials++] = creds[i];
                    }
                    else {
                        numberOfCredentials++;
                    }
                }
            }
        }
        if (numberOfCredentials == 0) {
            if (silent && allowList_len > 0) {
                for (size_t e = 0; e < allowList_len; e++) {
                    if (allowList[e].type.present == false || allowList[e].id.present == false) {
                        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
                    }
                    if (strcmp(allowList[e].type.data, "public-key") != 0) {
                        continue;
                    }
                    if (credential_is_resident(allowList[e].id.data, allowList[e].id.len)) {
                        for (int i = 0; i < MAX_RESIDENT_CREDENTIALS && creds_len < MAX_CREDENTIAL_COUNT_IN_LIST; i++) {
                            file_t *ef = file_search((uint16_t)(EF_CRED + i));
                            if (!file_has_data(ef) || !credential_resident_matches_rp(ef, rp_id_hash)) {
                                continue;
                            }
                            if (credential_resident_matches_id(ef, allowList[e].id.data, allowList[e].id.len)) {
                                if (credential_resident_verify(ef, rp_id_hash, true) == 0) {
                                    numberOfCredentials++;
                                }
                                break;
                            }
                        }
                    }
                    else {
                        if (credential_verify(allowList[e].id.data, allowList[e].id.len, rp_id_hash, true) == 0) {
                            numberOfCredentials++;
                        }
                    }
                }
            }
            if (numberOfCredentials == 0) {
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
                CBOR_ERROR(CTAP2_ERR_NO_CREDENTIALS);
            }
        }

        if (!silent) {
            for (int i = 0; i < numberOfCredentials; i++) {
                for (int j = i + 1; j < numberOfCredentials; j++) {
                    if (creds[j].board_creation > creds[i].board_creation) {
                        Credential tmp = creds[j];
                        creds[j] = creds[i];
                        creds[i] = tmp;
                    }
                }
            }
#ifdef ENABLE_PREVIEW_SIGN
            if (extensions.previewSign == ptrue && numberOfCredentials > 0) {
                /* Match the credential whose integrity-protected keyHandle equals ps_key_handle */
                int matched_idx = -1;
                for (int i = 0; i < numberOfCredentials; i++) {
                    int64_t cand_alg = creds[i].extensions.ps_algorithm;
                    uint64_t cand_flags = creds[i].extensions.ps_flags;
                    if (!ps_algorithm_supported(cand_alg)) {
                        continue;
                    }
                    const uint8_t *cand_seed = creds[i].id.data;
                    size_t cand_seed_len = creds[i].id.len;
                    if (creds[i].residentId.present == true &&
                        credential_resident_id_uses_stable_keys(creds[i].residentId.data, creds[i].residentId.len)) {
                        cand_seed = creds[i].residentId.data;
                        cand_seed_len = creds[i].residentId.len;
                    }
                    uint8_t expected_kh[PS_KEY_HANDLE_LEN] = {0};
                    if (ps_compute_key_handle(cand_seed, cand_seed_len, rp_id_hash,
                                              cand_alg, (uint8_t)cand_flags, expected_kh) == 0 &&
                        extensions.ps_key_handle.len == PS_KEY_HANDLE_LEN &&
                        mbedtls_ct_memcmp(extensions.ps_key_handle.data, expected_kh, PS_KEY_HANDLE_LEN) == 0) {
                        mbedtls_platform_zeroize(expected_kh, sizeof(expected_kh));
                        matched_idx = i;
                        break;
                    }
                    mbedtls_platform_zeroize(expected_kh, sizeof(expected_kh));
                }
                if (matched_idx < 0) {
                    CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
                }
                if (matched_idx > 0) {
                    Credential chosen = creds[matched_idx];
                    creds[matched_idx] = creds[0];
                    creds[0] = chosen;
                }
                for (int i = 1; i < numberOfCredentials; i++) {
                    credential_free(&creds[i]);
                }
                numberOfCredentials = 1;

                /* Check UV before prompting for UP (matches CTAP 2.1 silent pre-flight & YubiKey 5.8) */
                if ((creds[0].extensions.ps_flags & 0x04) && !(flags & FIDO2_AUT_FLAG_UV)) {
                    CBOR_ERROR(CTAP2_ERR_PUAT_REQUIRED);
                }
                if (options.up == pfalse && (creds[0].extensions.ps_flags & 0x01) && !(flags & FIDO2_AUT_FLAG_UP)) {
                    CBOR_ERROR(CTAP2_ERR_UP_REQUIRED);
                }
            }
#endif
        }
#ifdef ENABLE_PREVIEW_SIGN
        else if (extensions.previewSign == ptrue) {
            /* Silent discovery while credential store is locked cannot produce a previewSign signature */
            CBOR_ERROR(file_has_data(ef_pin) ? CTAP2_ERR_PUAT_REQUIRED : CTAP2_ERR_UP_REQUIRED);
        }
#endif
        bool require_button = numberOfCredentials > 0 && (creds[0].require_button != NULL
            ? *creds[0].require_button
#ifndef ENABLE_EMULATION
#ifdef FORCE_BUTTON_WAIT
            : true
#else
            : button_timeout_seconds() != 0
#endif
#else
            : false
#endif
        );
#ifndef ENABLE_EMULATION
#ifdef FORCE_BUTTON_WAIT
        bool button_wait_required = require_button;
#else
        bool button_wait_required = require_button && button_timeout_seconds() != 0;
#endif
#endif

        if (options.up == ptrue || options.present == false || options.up == NULL) { //9.1
            if (pinUvAuthParam.present == true) {
                if (getUserPresentFlagValue() == false) {
                    if (check_user_presence_for_credential(require_button) == false) {
                        CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
                    }
#ifndef ENABLE_EMULATION
                    button_pressed = button_wait_required;
#endif
                }
            }
            else {
                if (!(flags & FIDO2_AUT_FLAG_UP)) {
                    if (check_user_presence_for_credential(require_button) == false) {
                        CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
                    }
#ifndef ENABLE_EMULATION
                    button_pressed = button_wait_required;
#endif
                }
            }
            flags |= FIDO2_AUT_FLAG_UP;
            clearUserPresentFlag();
            clearUserVerifiedFlag();
            clearPinUvAuthTokenPermissionsExceptLbw();
        }

        if (extensions.largeBlobKey == pfalse) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }

        if (silent && !resident) {
            // Silent authentication, do nothing
        }
        else {
            selcred = &creds[0];
            if (resident && allowList_len > 1) {
                numberOfCredentials = 1;
            }
            if (numberOfCredentials > 1) {
                asserted = true;
                residentx = resident;
                for (int i = 0; i < MAX_CREDENTIAL_COUNT_IN_LIST; i++) {
                    credential_free(&credsx[i]);
                }
                numberOfCredentials = MIN(numberOfCredentials, MAX_CREDENTIAL_COUNT_IN_LIST);
                for (int i = 0; i < numberOfCredentials; i++) {
                    credsx[i] = creds[i];
                }
                numberOfCredentialsx = numberOfCredentials;
                datax = (uint8_t *) calloc(1, len);
                memcpy(datax, data, len);
                lenx = len;
                flagsx = flags;
                timerx = board_millis();
                channelx = ctap_req ? ctap_req->cid : 0;
                credentialCounter = 1;
            }
        }
    }
    else {
        resident = residentx;
        numberOfCredentials = numberOfCredentialsx;
        flags = flagsx;
        selcred = &credsx[credentialCounter];
    }

    int ret = 0;
    const uint8_t *key_seed = NULL;
    size_t key_seed_len = 0;
    if (selcred) {
        key_seed = selcred->id.data;
        key_seed_len = selcred->id.len;
        if (selcred->residentId.present == true && credential_resident_id_uses_stable_keys(selcred->residentId.data, selcred->residentId.len)) {
            key_seed = selcred->residentId.data;
            key_seed_len = selcred->residentId.len;
        }
    }
    uint8_t largeBlobKey[32] = {0};
    if (selcred) {
        if (extensions.largeBlobKey == ptrue && selcred->extensions.largeBlobKey == ptrue) {
            ret = credential_derive_large_blob_key(key_seed, key_seed_len, largeBlobKey);
            if (ret != 0) {
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }
        }
    }

    size_t ext_len = 0;
    uint8_t ext[512] = {0};
#ifdef ENABLE_PREVIEW_SIGN
    uint8_t ps_sig_buf[MBEDTLS_ECDSA_MAX_LEN] = {0};
    size_t ps_sig_len = 0;
    if (selcred && extensions.present == true && extensions.previewSign == ptrue) {
        if (allowList_len == 0 || !extensions.ps_key_handle.present || !extensions.ps_tbs.present) {
            CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
        }

        int64_t cred_ps_alg = selcred->extensions.ps_algorithm;
        uint64_t cred_ps_flags = selcred->extensions.ps_flags;
        if (!ps_algorithm_supported(cred_ps_alg)) {
            CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
        }

        /* Verify integrity-protected signing key handle (key 2) */
        uint8_t expected_kh[PS_KEY_HANDLE_LEN] = {0};
        if (ps_compute_key_handle(key_seed, key_seed_len, rp_id_hash,
                                  cred_ps_alg, (uint8_t)cred_ps_flags, expected_kh) != 0 ||
            extensions.ps_key_handle.len != PS_KEY_HANDLE_LEN ||
            mbedtls_ct_memcmp(extensions.ps_key_handle.data, expected_kh, PS_KEY_HANDLE_LEN) != 0) {
            mbedtls_platform_zeroize(expected_kh, sizeof(expected_kh));
            CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
        }
        mbedtls_platform_zeroize(expected_kh, sizeof(expected_kh));

        /* Enforce UV before UP (matches YubiKey 5.8 & CTAP 2.1 pre-flight) */
        if ((cred_ps_flags & 0x04) && !(flags & FIDO2_AUT_FLAG_UV)) {
            CBOR_ERROR(CTAP2_ERR_PUAT_REQUIRED);
        }
        if ((cred_ps_flags & 0x01) && !(flags & FIDO2_AUT_FLAG_UP)) {
            CBOR_ERROR(CTAP2_ERR_UP_REQUIRED);
        }

        /* Parse COSE_Sign_Args (key 7) whenever present (v4 steps 5-6) */
        uint8_t *arkg_kh_data = NULL;
        size_t arkg_kh_len = 0;
        uint8_t *arkg_ctx_data = NULL;
        size_t arkg_ctx_len = 0;
        int64_t args_alg = 0;
        bool args_alg_present = false;

        if (extensions.ps_additional_args.present == true) {
            if (extensions.ps_additional_args.len == 0) {
                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
            }
            CborParser aa_parser;
            CborValue aa_map;
            CborError aa_err = cbor_parser_init(extensions.ps_additional_args.data,
                                                extensions.ps_additional_args.len,
                                                0, &aa_parser, &aa_map);
            if (aa_err != CborNoError) {
                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
            }
            if (!cbor_value_is_map(&aa_map)) {
                CBOR_ERROR(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
            }
            if (!cbor_value_is_length_known(&aa_map)) {
                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
            }
            CborValue aa_it;
            aa_err = cbor_value_enter_container(&aa_map, &aa_it);
            if (aa_err != CborNoError) {
                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
            }
            while (!cbor_value_at_end(&aa_it)) {
                if (!cbor_value_is_integer(&aa_it)) {
                    free(arkg_kh_data);
                    free(arkg_ctx_data);
                    CBOR_ERROR(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                }
                int64_t aa_key = 0;
                aa_err = cbor_value_get_int64(&aa_it, &aa_key);
                if (aa_err == CborNoError) {
                    aa_err = cbor_value_advance_fixed(&aa_it);
                }
                if (aa_err != CborNoError) {
                    free(arkg_kh_data);
                    free(arkg_ctx_data);
                    CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                }
                if (aa_key == 3) {
                    if (args_alg_present) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                    if (!cbor_value_is_integer(&aa_it)) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    }
                    aa_err = cbor_value_get_int64(&aa_it, &args_alg);
                    if (aa_err == CborNoError) {
                        aa_err = cbor_value_advance_fixed(&aa_it);
                    }
                    if (aa_err != CborNoError) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                    args_alg_present = true;
                }
                else if (aa_key == -1) {
                    if (arkg_kh_data != NULL) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                    if (!cbor_value_is_byte_string(&aa_it)) {
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    }
                    aa_err = cbor_value_dup_byte_string(&aa_it, &arkg_kh_data, &arkg_kh_len, &aa_it);
                    if (aa_err != CborNoError) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                }
                else if (aa_key == -2) {
                    if (arkg_ctx_data != NULL) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                    if (!cbor_value_is_byte_string(&aa_it)) {
                        free(arkg_kh_data);
                        CBOR_ERROR(CTAP2_ERR_CBOR_UNEXPECTED_TYPE);
                    }
                    aa_err = cbor_value_dup_byte_string(&aa_it, &arkg_ctx_data, &arkg_ctx_len, &aa_it);
                    if (aa_err != CborNoError) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                }
                else {
                    aa_err = cbor_value_advance(&aa_it);
                    if (aa_err != CborNoError) {
                        free(arkg_kh_data);
                        free(arkg_ctx_data);
                        CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
                    }
                }
            }
            aa_err = cbor_value_leave_container(&aa_map, &aa_it);
            if (aa_err != CborNoError) {
                free(arkg_kh_data);
                free(arkg_ctx_data);
                CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
            }

            /* v4 step 6: args[alg] must be present and equal chosenAlg */
            if (!args_alg_present || args_alg != cred_ps_alg) {
                free(arkg_kh_data);
                free(arkg_ctx_data);
                CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
            }
        }

        int ps_ret = 0;
        if (ps_algorithm_is_arkg(cred_ps_alg)) {
            /* v4 step 7: additional_args (key 7) required for ARKG */
            if (extensions.ps_additional_args.present != true) {
                CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
            }
            /* Split-ARKG tbs is a pre-hashed digest (1..64 bytes, matching YubiKey 5.8) */
            if (extensions.ps_tbs.len == 0) {
                free(arkg_kh_data);
                free(arkg_ctx_data);
                CBOR_ERROR(CTAP2_ERR_INVALID_OPTION);
            }
            if (extensions.ps_tbs.len > 64) {
                free(arkg_kh_data);
                free(arkg_ctx_data);
                CBOR_ERROR(CTAP1_ERR_INVALID_LEN);
            }
            if (!(arkg_kh_data && arkg_kh_len == ARKG_KH_LEN && arkg_ctx_data && arkg_ctx_len <= 64)) {
                free(arkg_kh_data);
                free(arkg_ctx_data);
                CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
            }

            mbedtls_mpi arkg_sk_bl, arkg_sk_kem;
            mbedtls_mpi_init(&arkg_sk_bl);
            mbedtls_mpi_init(&arkg_sk_kem);
            {
                mbedtls_ecp_point pk_bl_tmp, pk_kem_tmp;
                mbedtls_ecp_point_init(&pk_bl_tmp);
                mbedtls_ecp_point_init(&pk_kem_tmp);
                ps_ret = arkg_derive_seed_keys(key_seed, key_seed_len,
                                               &arkg_sk_bl, &pk_bl_tmp,
                                               &arkg_sk_kem, &pk_kem_tmp);
                mbedtls_ecp_point_free(&pk_bl_tmp);
                mbedtls_ecp_point_free(&pk_kem_tmp);
            }

            if (ps_ret != 0) {
                mbedtls_mpi_free(&arkg_sk_bl);
                mbedtls_mpi_free(&arkg_sk_kem);
                free(arkg_kh_data);
                free(arkg_ctx_data);
                CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
            }

            mbedtls_ecp_keypair derived_key;
            mbedtls_ecp_keypair_init(&derived_key);
            ps_ret = arkg_derive_private_key(&arkg_sk_bl, &arkg_sk_kem,
                                             arkg_kh_data, arkg_kh_len,
                                             arkg_ctx_data, arkg_ctx_len,
                                             &derived_key);
            if (ps_ret == 0) {
                ps_ret = mbedtls_ecdsa_write_signature(&derived_key,
                    MBEDTLS_MD_SHA256,
                    extensions.ps_tbs.data, extensions.ps_tbs.len,
                    ps_sig_buf, sizeof(ps_sig_buf), &ps_sig_len,
                    random_fill_iterator, NULL);
            }

            mbedtls_ecp_keypair_free(&derived_key);
            mbedtls_mpi_free(&arkg_sk_bl);
            mbedtls_mpi_free(&arkg_sk_kem);
            free(arkg_kh_data);
            free(arkg_ctx_data);

            if (ps_ret != 0) {
                CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
            }
        }
        else {
            free(arkg_kh_data);
            free(arkg_ctx_data);

            /* Non-ARKG (ES256/ESP256): derive signing key, SHA-256 hash tbs, sign */
            mbedtls_ecp_keypair ps_sign_key;
            mbedtls_ecp_keypair_init(&ps_sign_key);
            ps_ret = ps_load_signing_key(key_seed, &ps_sign_key);
            if (ps_ret == 0) {
                uint8_t ps_hash[32] = {0};
                ps_ret = mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                                    extensions.ps_tbs.data, extensions.ps_tbs.len,
                                    ps_hash);
                if (ps_ret == 0) {
                    ps_ret = mbedtls_ecdsa_write_signature(&ps_sign_key,
                        MBEDTLS_MD_SHA256,
                        ps_hash, sizeof(ps_hash),
                        ps_sig_buf, sizeof(ps_sig_buf), &ps_sig_len,
                        random_fill_iterator, NULL);
                }
                mbedtls_platform_zeroize(ps_hash, sizeof(ps_hash));
            }
            mbedtls_ecp_keypair_free(&ps_sign_key);

            if (ps_ret != 0) {
                CBOR_ERROR(CTAP2_ERR_INVALID_CREDENTIAL);
            }
        }
    }
#endif
    if (selcred && extensions.present == true) {
        cbor_encoder_init(&encoder, ext, sizeof(ext), 0);
        int l = 0;
        if (options.up == pfalse) {
            extensions.hmac_secret = NULL;
        }
        if (extensions.hmac_secret == ptrue) {
            l++;
        }
        if (credBlob == ptrue) {
            l++;
        }
        if (extensions.thirdPartyPayment == ptrue) {
            l++;
        }
#ifdef ENABLE_PREVIEW_SIGN
        if (extensions.previewSign == ptrue) {
            l++;
        }
#endif
        if (l > 0) {
            CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, l));
            if (credBlob == ptrue) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "credBlob"));
                if (selcred->extensions.credBlob.present == true) {
                    CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, selcred->extensions.credBlob.data,
                                                    selcred->extensions.credBlob.len));
                }
                else {
                    CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, NULL, 0));
                }
            }
            if (extensions.hmac_secret == ptrue) {

                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "hmac-secret"));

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
                ret = ecdh((uint8_t)hmacSecretPinUvAuthProtocol, &Qp, sharedSecret);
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
#ifdef ENABLE_PREVIEW_SIGN
            if (extensions.previewSign == ptrue) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "previewSign"));
                CborEncoder psMapEncoder;
                CBOR_CHECK(cbor_encoder_create_map(&mapEncoder, &psMapEncoder, 1));
                CBOR_CHECK(cbor_encode_uint(&psMapEncoder, 6));
                CBOR_CHECK(cbor_encode_byte_string(&psMapEncoder, ps_sig_buf, ps_sig_len));
                CBOR_CHECK(cbor_encoder_close_container(&mapEncoder, &psMapEncoder));
            }
#endif
            if (extensions.thirdPartyPayment == ptrue) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder, "thirdPartyPayment"));
                if (selcred->extensions.thirdPartyPayment == ptrue) {
                    CBOR_CHECK(cbor_encode_boolean(&mapEncoder, true));
                }
                else {
                    CBOR_CHECK(cbor_encode_boolean(&mapEncoder, false));
                }
            }

            CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
            ext_len = cbor_encoder_get_buffer_size(&encoder, ext);
            flags |= FIDO2_AUT_FLAG_ED;
        }
    }

    uint32_t ctr = 0;
    if (!selcred || !selcred->imported) {
        if (bump_sign_counter(&ctr) != PICOKEYS_OK) {
            CBOR_ERROR(CTAP2_ERR_PROCESSING);
        }
    }

    size_t aut_data_len = RP_ID_HASH_LEN + 1 + 4 + ext_len;
    aut_data = (uint8_t *) calloc(1, aut_data_len + clientDataHash.len);
    uint8_t *pa = aut_data;
    memcpy(pa, rp_id_hash, RP_ID_HASH_LEN); pa += RP_ID_HASH_LEN;
    *pa++ = flags;
    pa += put_uint32_be(ctr, pa);
    memcpy(pa, ext, ext_len); pa += ext_len;
    if ((size_t)(pa - aut_data) != aut_data_len) {
        CBOR_ERROR(CTAP1_ERR_OTHER);
    }

    memcpy(pa, clientDataHash.data, clientDataHash.len);
    uint8_t hash[64] = {0}, sig[MBEDTLS_ECDSA_MAX_LEN] = {0};
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    mbedtls_ecp_keypair ekey;
    mbedtls_ecp_keypair_init(&ekey);
    size_t olen = 0;
    if (selcred) {
        if (selcred->privateKey.present) {
            ret = mbedtls_ecp_read_key(fido_curve_to_mbedtls((int)selcred->curve), &ekey, selcred->privateKey.data, selcred->privateKey.len);
            if (ret == 0) ret = mbedtls_ecp_keypair_calc_public(&ekey, random_fill_iterator, NULL);
        }
        else {
            ret = fido_load_key((int)selcred->curve, key_seed, &ekey);
        }
        if (ret != 0) {
            if (derive_key(rp_id_hash, false, (uint8_t *)key_seed, MBEDTLS_ECP_DP_SECP256R1, &ekey) != 0) {
                mbedtls_ecp_keypair_free(&ekey);
                CBOR_ERROR(CTAP1_ERR_OTHER);
            }
        }
        if (ekey.grp.id == MBEDTLS_ECP_DP_SECP384R1 || ekey.grp.id == MBEDTLS_ECP_DP_BP384R1) {
            md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA384);
        }
        else if (ekey.grp.id == MBEDTLS_ECP_DP_SECP521R1 || ekey.grp.id == MBEDTLS_ECP_DP_BP512R1) {
            md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
        }
#ifdef MBEDTLS_EDDSA_C
        else if (ekey.grp.id == MBEDTLS_ECP_DP_ED25519) {
            md = NULL;
        }
#endif
        if (md != NULL) {
            ret = mbedtls_md(md, aut_data, aut_data_len + clientDataHash.len, hash);
            ret = mbedtls_ecdsa_write_signature(&ekey, mbedtls_md_get_type(md), hash, mbedtls_md_get_size(md), sig, sizeof(sig), &olen, random_fill_iterator, NULL);
        }
#ifdef MBEDTLS_EDDSA_C
        else {
            ret = mbedtls_eddsa_write_signature(&ekey, aut_data, aut_data_len + clientDataHash.len, sig, sizeof(sig), &olen, MBEDTLS_EDDSA_PURE, NULL, 0, random_fill_iterator, NULL);
        }
#endif
    }
    else {
        // Bogus signature
        olen = 64;
        memset(sig, 0x0B, olen);
    }
    mbedtls_ecp_keypair_free(&ekey);
    if (ret != 0) {
        CBOR_ERROR(CTAP2_ERR_PROCESSING);
    }

    uint8_t lfields = 3;
    if (selcred && selcred->opts.present == true && selcred->opts.rk == ptrue) {
        lfields++;
    }
    if (numberOfCredentials > 1 && next == false && (!resident || allowList_len <= 1)) {
        lfields++;
    }
    if (selcred && extensions.largeBlobKey == ptrue && selcred->extensions.largeBlobKey == ptrue) {
        lfields++;
    }
    cbor_encoder_init(&encoder, ctap_resp->init.data + 1, CTAP_MAX_CBOR_PAYLOAD, 0);
    CBOR_CHECK(cbor_encoder_create_map(&encoder, &mapEncoder, lfields));

    CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x01));
    CBOR_CHECK(cbor_encoder_create_map(&mapEncoder, &mapEncoder2, 2));
    CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "id"));
    if (selcred) {
        if (resident) {
            if (selcred->residentId.present == true) {
                CBOR_CHECK(cbor_encode_byte_string(&mapEncoder2, selcred->residentId.data, selcred->residentId.len));
            }
            else {
                uint8_t cred_idr[CRED_RESIDENT_LEN] = {0};
                credential_derive_resident(selcred->id.data, selcred->id.len, cred_idr);
                CBOR_CHECK(cbor_encode_byte_string(&mapEncoder2, cred_idr, sizeof(cred_idr)));
            }
        }
        else {
            CBOR_CHECK(cbor_encode_byte_string(&mapEncoder2, selcred->id.data, selcred->id.len));
        }
    }
    else {
        CBOR_CHECK(cbor_encode_byte_string(&mapEncoder2, (uint8_t *)"\x00\x01\x00\x01\x00\x01\x00\x01\x00\x01\x00\x01\x00\x01\x00\x01", 16));
    }
    CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "type"));
    CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "public-key"));
    CBOR_CHECK(cbor_encoder_close_container(&mapEncoder, &mapEncoder2));

    CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x02));
    CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, aut_data, aut_data_len));
    CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x03));
    CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, sig, olen));

    if (selcred && selcred->opts.present == true && selcred->opts.rk == ptrue) {
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x04));
        uint8_t lu = 1;
        if (numberOfCredentials > 1 && allowList_len == 0 && (flags & FIDO2_AUT_FLAG_UV)) {
            if (selcred->userName.present == true) {
                lu++;
            }
            if (selcred->userDisplayName.present == true) {
                lu++;
            }
        }
        CBOR_CHECK(cbor_encoder_create_map(&mapEncoder, &mapEncoder2, lu));
        CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "id"));
        CBOR_CHECK(cbor_encode_byte_string(&mapEncoder2, selcred->userId.data, selcred->userId.len));
        if (numberOfCredentials > 1 && allowList_len == 0 && (flags & FIDO2_AUT_FLAG_UV)) {
            if (selcred->userName.present == true) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "name"));
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, selcred->userName.data));
            }
            if (selcred->userDisplayName.present == true) {
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, "displayName"));
                CBOR_CHECK(cbor_encode_text_stringz(&mapEncoder2, selcred->userDisplayName.data));
            }
        }
        CBOR_CHECK(cbor_encoder_close_container(&mapEncoder, &mapEncoder2));
    }
    if (numberOfCredentials > 1 && next == false && (!resident || allowList_len <= 1)) {
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x05));
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, numberOfCredentials));
    }
    if (selcred && extensions.largeBlobKey == ptrue && selcred->extensions.largeBlobKey == ptrue) {
        CBOR_CHECK(cbor_encode_uint(&mapEncoder, 0x07));
        CBOR_CHECK(cbor_encode_byte_string(&mapEncoder, largeBlobKey, sizeof(largeBlobKey)));
    }
    mbedtls_platform_zeroize(largeBlobKey, sizeof(largeBlobKey));
    CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
    resp_size = cbor_encoder_get_buffer_size(&encoder, ctap_resp->init.data + 1);
err:
    {
        event_field_t event_fields[6];
        size_t event_fields_len = 0;
        uint8_t auth_flags = flags;
        uint8_t credential_count = numberOfCredentials;
        uint8_t event_error = (uint8_t)error;
        if (rpId.present) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_RPID, CONST_BYTE_ARRAY((const uint8_t *)rpId.data, rpId.len) };
        }
        if (selcred != NULL && selcred->userName.present) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_USER_NAME, CONST_BYTE_ARRAY((const uint8_t *)selcred->userName.data, selcred->userName.len) };
        }
        if (selcred != NULL && selcred->userDisplayName.present) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_USER_DISPLAY_NAME, CONST_BYTE_ARRAY((const uint8_t *)selcred->userDisplayName.data, selcred->userDisplayName.len) };
        }
        event_fields[event_fields_len++] = (event_field_t){ TLV_AUTH_FLAGS, CONST_BYTE_ARRAY(&auth_flags, sizeof(auth_flags)) };
        event_fields[event_fields_len++] = (event_field_t){ TLV_CREDENTIAL_COUNT, CONST_BYTE_ARRAY(&credential_count, sizeof(credential_count)) };
        if (error != CborNoError) {
            event_fields[event_fields_len++] = (event_field_t){ TLV_ERROR, CONST_BYTE_ARRAY(&event_error, sizeof(event_error)) };
        }
        event_send(OP_GA, error == CborNoError ? RC_OK : RC_ERROR, event_fields, event_fields_len);
    }
    current_fido_operation = OP_NONE;
    rp_id = NULL;
    rp_id_len = 0;
    CBOR_FREE_BYTE_STRING(clientDataHash);
    CBOR_FREE_BYTE_STRING(pinUvAuthParam);
    CBOR_FREE_BYTE_STRING(rpId);
    CBOR_FREE_BYTE_STRING(kax);
    CBOR_FREE_BYTE_STRING(kay);
    CBOR_FREE_BYTE_STRING(salt_enc);
    CBOR_FREE_BYTE_STRING(salt_auth);
#ifdef ENABLE_PREVIEW_SIGN
    CBOR_FREE_BYTE_STRING(extensions.ps_key_handle);
    CBOR_FREE_BYTE_STRING(extensions.ps_tbs);
    CBOR_FREE_BYTE_STRING(extensions.ps_additional_args);
#endif
    if (asserted == false) {
        for (int i = 0; i < MAX_CREDENTIAL_COUNT_IN_LIST; i++) {
            credential_free(&creds[i]);
        }
    }

    for (size_t m = 0; m < MAX_CREDENTIAL_COUNT_IN_LIST; m++) {
        CBOR_FREE_BYTE_STRING(allowList[m].type);
        CBOR_FREE_BYTE_STRING(allowList[m].id);
        for (size_t n = 0; n < 8; n++) {
            CBOR_FREE_BYTE_STRING(allowList[m].transports[n]);
        }
    }
    if (aut_data) {
        free(aut_data);
    }
    if (error != CborNoError) {
        if (next == false) {
            reset_gna_state();
        }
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
