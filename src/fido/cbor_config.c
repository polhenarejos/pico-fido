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
#include "ctap2_cbor.h"
#include "fido.h"
#include "ctap.h"
#include "hid/ctap_hid.h"
#include "files.h"
#include "apdu.h"
#include "credential.h"
#include "random.h"
#include "mbedtls/ecdh.h"
#include "mbedtls/chachapoly.h"
#include "mbedtls/sha256.h"
#include "file.h"
#include "pico_time.h"

extern uint8_t keydev_dec[32];
extern bool has_keydev_dec;

static file_t *config_resident_credential(uint64_t slot) {
    if (slot > UINT8_MAX) {
        return NULL;
    }
    file_t *ef = file_search((uint16_t)(EF_CRED + (uint8_t)slot));
    return resident_container_is_marker(ef) ? ef : NULL;
}

static file_t *config_resident_credential_by_id(const uint8_t *credential_id, size_t credential_id_len) {
    if (!credential_id || credential_id_len == 0) {
        return NULL;
    }
    for (uint16_t slot = 0; slot < MAX_RESIDENT_CREDENTIALS; slot++) {
        file_t *ef = file_search((uint16_t)(EF_CRED + slot));
        if (resident_container_is_marker(ef) && credential_resident_matches_id(ef, credential_id, credential_id_len)) {
            return ef;
        }
    }
    return NULL;
}

int cbor_config(const uint8_t *data, size_t len) {
    CborParser parser;
    CborValue map;
    CborError error = CborNoError;
    uint64_t subcommand = 0, pinUvAuthProtocol = 0, vendorCommandId = 0, newMinPinLength = 0, vendorParamInt = 0;
    const bool *vendorParamBool = NULL;
    CborByteString pinUvAuthParam = { 0 }, vendorParamByteString = { 0 };
    CborCharString minPinLengthRPIDs[MAX_RPIDS_MINPIN_LENGTH] = { 0 }, vendorParamTextString = { 0 };
    size_t resp_size = 0, raw_subpara_len = 0, minPinLengthRPIDs_len = 0;
    CborEncoder encoder;
    //CborEncoder mapEncoder;
    uint8_t *raw_subpara = NULL;
    const bool *forceChangePin = NULL, *pinPolicy = NULL;
    bool vendorCommandIdPresent = false, vendorParamIntPresent = false, vendorParamBoolPresent = false, pinUvAuthProtocol_present = false;

    CBOR_CHECK(cbor_parser_init(data, len, 0, &parser, &map));
    uint64_t val_c = 1;
    CBOR_PARSE_MAP_START(map, 1)
    {
        uint64_t val_u = 0;
        CBOR_FIELD_GET_UINT(val_u, 1);
        if (val_c <= 1 && val_c != val_u) {
            CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
        }
        if (val_u < val_c) {
            CBOR_ERROR(CTAP2_ERR_INVALID_CBOR);
        }
        val_c = val_u + 1;
        if (val_u == 0x01) {
            CBOR_FIELD_GET_UINT(subcommand, 1);
        }
        else if (val_u == 0x02) {
            uint64_t subpara = 0;
            raw_subpara = (uint8_t *) cbor_value_get_next_byte(&_f1);
            CBOR_PARSE_MAP_START(_f1, 2)
            {
                if (subcommand == 0xFF) { // Vendor
                    CBOR_FIELD_GET_UINT(subpara, 2);
                    if (subpara == 0x01) {
                        CBOR_FIELD_GET_UINT(vendorCommandId, 2);
                        vendorCommandIdPresent = true;
                    }
                    else if (subpara == 0x02) {
                        CBOR_FIELD_GET_BYTES(vendorParamByteString, 2);
                    }
                    else if (subpara == 0x03) {
                        CBOR_FIELD_GET_UINT(vendorParamInt, 2);
                        vendorParamIntPresent = true;
                    }
                    else if (subpara == 0x04) {
                        CBOR_FIELD_GET_TEXT(vendorParamTextString, 2);
                    }
                    else if (subpara == 0x05) {
                        CBOR_FIELD_GET_BOOL(vendorParamBool, 2);
                        vendorParamBoolPresent = true;
                    }
                    else {
                        CBOR_ERROR(CTAP2_ERR_INVALID_SUBCOMMAND);
                    }
                }
                else if (subcommand == 0x03) { // Extensions
                    CBOR_FIELD_GET_UINT(subpara, 2);
                    if (subpara == 0x01) {
                        CBOR_FIELD_GET_UINT(newMinPinLength, 2);
                    }
                    else if (subpara == 0x02) {
                        CBOR_PARSE_ARRAY_START(_f2, 3)
                        {
                            if (minPinLengthRPIDs_len >= MAX_RPIDS_MINPIN_LENGTH) {
                                CBOR_ERROR(CTAP2_ERR_KEY_STORE_FULL);
                            }
                            CBOR_FIELD_GET_TEXT(minPinLengthRPIDs[minPinLengthRPIDs_len], 3);
                            minPinLengthRPIDs_len++;
                        }
                        CBOR_PARSE_ARRAY_END(_f2, 3);
                    }
                    else if (subpara == 0x03) {
                        CBOR_FIELD_GET_BOOL(forceChangePin, 2);
                    }
                    else if (subpara == 0x04) {
                        CBOR_FIELD_GET_BOOL(pinPolicy, 2);
                    }
                }
            }
            CBOR_PARSE_MAP_END(_f1, 2);
            raw_subpara_len = cbor_value_get_next_byte(&_f1) - raw_subpara;
        }
        else if (val_u == 0x03) {
            CBOR_FIELD_GET_UINT(pinUvAuthProtocol, 1);
            pinUvAuthProtocol_present = true;
        }
        else if (val_u == 0x04) {
            CBOR_FIELD_GET_BYTES(pinUvAuthParam, 1);
        }
    }
    CBOR_PARSE_MAP_END(map, 1);

    if (subcommand == 0) {
        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
    }
    if (subcommand != 0x01 && subcommand != 0x02 && subcommand != 0x03 && subcommand != 0xFF) {
        CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
    }

    cbor_encoder_init(&encoder, ctap_resp->init.data + 1, CTAP_MAX_CBOR_PAYLOAD, 0);

    if (pinUvAuthProtocol_present && pinUvAuthProtocol != 1 && pinUvAuthProtocol != 2) {
        CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
    }
    if (pinUvAuthParam.present == false) {
        CBOR_ERROR(CTAP2_ERR_PUAT_REQUIRED);
    }
    if (pinUvAuthProtocol_present == false) {
        CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
    }
    size_t expected_auth_len = pinUvAuthProtocol == 1 ? 16u : 32u;
    if (pinUvAuthParam.len != expected_auth_len) {
        CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
    }

    uint8_t *verify_payload = (uint8_t *) calloc(1, 32 + 1 + 1 + raw_subpara_len);
    memset(verify_payload, 0xff, 32);
    verify_payload[32] = 0x0d;
    verify_payload[33] = (uint8_t)subcommand;
    memcpy(verify_payload + 34, raw_subpara, raw_subpara_len);
    error = verify_paut((uint8_t)pinUvAuthProtocol, verify_payload, (uint16_t)(32 + 1 + 1 + raw_subpara_len), pinUvAuthParam.data, pinUvAuthParam.len);
    free(verify_payload);
    if (error != CborNoError) {
        CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
    }

    if (!(paut.permissions & CTAP_PERMISSION_ACFG)) {
        CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
    }

    if (subcommand == 0xFF) {
        if (vendorCommandId == CTAP_CONFIG_AUT_DISABLE){
            if (!file_has_data(ef_keydev_enc)) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            if (has_keydev_dec == false) {
                CBOR_ERROR(CTAP2_ERR_PIN_AUTH_INVALID);
            }
            int ret = encrypt_keydev_f1(keydev_dec);
            if (ret != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }
            if (file_put_data(ef_keydev_enc, CONST_BYTE_ARRAY(NULL, 0)) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }
            flash_commit();
            mbedtls_platform_zeroize(keydev_dec, sizeof(keydev_dec));
            has_keydev_dec = false;
        }
        else if (vendorCommandId == CTAP_CONFIG_AUT_ENABLE) {
            if (!file_has_data(ef_keydev)) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            if (mse.init == false) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            if (vendorParamByteString.present == false || vendorParamByteString.len != 32 + 16) {
                CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
            }

            uint32_t keydev_size = file_get_size(ef_keydev);
            uint8_t format = *file_get_data(ef_keydev);
            if (keydev_size != 32 && keydev_size != 33 && keydev_size != 61) {
                CBOR_ERROR(CTAP2_ERR_INTEGRITY_FAILURE);
            }
            if ((keydev_size == 33 && format != 0x01) || (keydev_size == 61 && format != 0x02 && format != 0x03)) {
                CBOR_ERROR(CTAP2_ERR_INTEGRITY_FAILURE);
            }

            mbedtls_chachapoly_context chatx;
            int ret = mse_decrypt_ct(vendorParamByteString.data, vendorParamByteString.len);
            if (ret != PICOKEYS_OK) {
                CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
            }

            uint8_t keydev[32] = { 0 };
            ret = load_keydev(keydev);
            if (ret != PICOKEYS_OK) {
                mbedtls_platform_zeroize(keydev, sizeof(keydev));
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }

            uint8_t key_dev_enc[12 + sizeof(keydev) + 16] = { 0 };
            random_fill_buffer(BYTE_ARRAY(key_dev_enc, 12));
            mbedtls_chachapoly_init(&chatx);
            ret = mbedtls_chachapoly_setkey(&chatx, vendorParamByteString.data);
            if (ret == 0) {
                ret = mbedtls_chachapoly_encrypt_and_tag(&chatx, sizeof(keydev), key_dev_enc, NULL, 0, keydev, key_dev_enc + 12, key_dev_enc + 12 + sizeof(keydev));
            }
            mbedtls_chachapoly_free(&chatx);
            if (ret != 0) {
                mbedtls_platform_zeroize(keydev, sizeof(keydev));
                mbedtls_platform_zeroize(key_dev_enc, sizeof(key_dev_enc));
                CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
            }

            ret = file_put_data(ef_keydev_enc, CONST_BYTE_ARRAY(key_dev_enc, sizeof(key_dev_enc)));
            if (ret != PICOKEYS_OK) {
                mbedtls_platform_zeroize(keydev, sizeof(keydev));
                mbedtls_platform_zeroize(key_dev_enc, sizeof(key_dev_enc));
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }

            uint8_t zeros[61] = { 0 };
            ret = file_put_data(ef_keydev, CONST_BYTE_ARRAY(zeros, keydev_size));
            mbedtls_platform_zeroize(keydev, sizeof(keydev));
            mbedtls_platform_zeroize(key_dev_enc, sizeof(key_dev_enc));
            if (ret != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }
            if (file_put_data(ef_keydev, CONST_BYTE_ARRAY(NULL, 0)) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_PROCESSING);
            }
            flash_commit();
        }
        else if (vendorCommandId == CTAP_CONFIG_EA_UPLOAD) {
            if (vendorParamByteString.present == false) {
                CBOR_ERROR(CTAP2_ERR_MISSING_PARAMETER);
            }
            file_t *ef_ee_ea = file_search_by_fid(EF_EE_DEV_EA, NULL, SPECIFY_EF);
            if (ef_ee_ea) {
                file_put_data(ef_ee_ea, CONST_BYTE_ARRAY(vendorParamByteString.data, vendorParamByteString.len));
            }
            flash_commit();
        }
        else if (vendorCommandId == CTAP_CONFIG_PIN_POLICY) {
            file_t *ef_pin_policy = file_search_by_fid(EF_PIN_COMPLEXITY_POLICY, NULL, SPECIFY_EF);
            if (ef_pin_policy) {
                uint8_t *val = calloc(1, 2 + vendorParamByteString.len);
                if (val) {
                    val[0] = (uint8_t)(vendorParamInt >> 8);
                    val[1] = (uint8_t)(vendorParamInt & 0xFF);
                    if (vendorParamByteString.len > 0) {
                        memcpy(val + 2, vendorParamByteString.data, vendorParamByteString.len);
                    }
                    file_put_data(ef_pin_policy, CONST_BYTE_ARRAY(val, 2 + vendorParamByteString.len));
                    free(val);
                }
            }
            flash_commit();
        }
        else if (vendorCommandId == CTAP_CONFIG_NORK) {
            set_opts(get_opts() ^ FIDO2_OPT_NORK);
        }
        else if (vendorCommandId == CTAP_CONFIG_MCUV_NOTRQD) {
            set_opts(get_opts() ^ FIDO2_OPT_MCUV_NOTRQD);
        }
        else if (vendorCommandId == CTAP_CONFIG_CREDENTIAL_REVOKE) {
            // Keep the legacy slot form (0x03) and accept a resident credential ID in 0x02.
            bool by_id = vendorParamByteString.present && vendorParamByteString.len == CRED_RESIDENT_LEN && !vendorParamIntPresent;
            bool by_slot = vendorParamIntPresent && !vendorParamByteString.present;
            if (!vendorCommandIdPresent || (!by_id && !by_slot)) {
                CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
            }
            file_t *ef = by_id ? config_resident_credential_by_id(vendorParamByteString.data, vendorParamByteString.len) : config_resident_credential(vendorParamInt);
            fido_resident_metadata_t metadata;
            if (!ef || credential_resident_read_metadata(ef, &metadata) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_NO_CREDENTIALS);
            }
            metadata.status = FIDO_RESIDENT_STATUS_REVOKED;
            if (credential_resident_update_metadata(ef, &metadata) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            flash_commit();
        }
        else if (vendorCommandId == CTAP_CONFIG_CREDENTIAL_EXPIRE) {
            // Slot form: 0x03=slot, 0x02=4-byte timestamp. ID form: 0x02=ID, 0x03=timestamp.
            bool by_id = vendorParamByteString.present && vendorParamByteString.len == CRED_RESIDENT_LEN && vendorParamIntPresent && vendorParamInt <= UINT32_MAX;
            bool by_slot = vendorParamIntPresent && vendorParamByteString.present && vendorParamByteString.len == sizeof(uint32_t);
            if (!vendorCommandIdPresent || (!by_id && !by_slot)) {
                CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
            }
            if (!has_set_rtc()) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            file_t *ef = by_id ? config_resident_credential_by_id(vendorParamByteString.data, vendorParamByteString.len) : config_resident_credential(vendorParamInt);
            fido_resident_metadata_t metadata;
            if (!ef || credential_resident_read_metadata(ef, &metadata) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_NO_CREDENTIALS);
            }
            if (metadata.status != FIDO_RESIDENT_STATUS_ACTIVE ||
                (metadata.expiration != 0 && (uint64_t)metadata.expiration <= (uint64_t)get_rtc_time())) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            metadata.expiration = by_id ? (uint32_t)vendorParamInt : get_uint32_be(vendorParamByteString.data);
            if (metadata.expiration != 0 && (uint64_t)metadata.expiration <= (uint64_t)get_rtc_time()) {
                metadata.status = FIDO_RESIDENT_STATUS_EXPIRED;
            }
            if (credential_resident_update_metadata(ef, &metadata) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            flash_commit();
        }
        else if (vendorCommandId == CTAP_CONFIG_CREDENTIAL_BUTTON) {
            bool by_id = vendorParamByteString.present && vendorParamByteString.len == CRED_RESIDENT_LEN && !vendorParamIntPresent;
            bool by_slot = vendorParamIntPresent && !vendorParamByteString.present && vendorParamInt <= UINT8_MAX;
            if (!vendorCommandIdPresent || !vendorParamBoolPresent || vendorParamTextString.present || (!by_id && !by_slot)) {
                CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
            }
            file_t *ef = by_id ? config_resident_credential_by_id(vendorParamByteString.data, vendorParamByteString.len) : config_resident_credential(vendorParamInt);
            fido_resident_metadata_t metadata;
            if (!ef || credential_resident_read_metadata(ef, &metadata) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_NO_CREDENTIALS);
            }
            if (*vendorParamBool) {
                metadata.properties = (metadata.properties & (uint8_t)~FIDO_RESIDENT_PROPERTY_BUTTON_MASK) | FIDO_RESIDENT_PROPERTY_BUTTON_TRUE;
            }
            else {
                metadata.properties = (metadata.properties & (uint8_t)~FIDO_RESIDENT_PROPERTY_BUTTON_MASK) | FIDO_RESIDENT_PROPERTY_BUTTON_FALSE;
            }
            if (credential_resident_update_metadata(ef, &metadata) != PICOKEYS_OK) {
                CBOR_ERROR(CTAP2_ERR_NOT_ALLOWED);
            }
            flash_commit();
        }
        else {
            CBOR_ERROR(CTAP2_ERR_INVALID_SUBCOMMAND);
        }
        goto err;
    }
    else if (subcommand == 0x02) {
        if (!(get_opts() & FIDO2_OPT_AUV)) {
            if (get_opts() & FIDO2_OPT_MCUV_NOTRQD) {
                set_opts(get_opts() & ~FIDO2_OPT_MCUV_NOTRQD);
            }
            set_opts(get_opts() | FIDO2_OPT_AUV);
            goto err;
        }
        else {
#ifndef FORBID_DISABLE_AUV
            set_opts(get_opts() & ~FIDO2_OPT_AUV);
            goto err;
#else
            CBOR_ERROR(CTAP2_ERR_OPERATION_DENIED);
#endif
        }
    }
    else if (subcommand == 0x03) {
        uint8_t currentMinPinLen = 4;
        file_t *ef_minpin = file_search_by_fid(EF_MINPINLEN, NULL, SPECIFY_EF);
        if (ef_minpin && ef_minpin->data && file_read_at(ef_minpin, 0, BYTE_ARRAY(&currentMinPinLen, sizeof(currentMinPinLen))) != PICOKEYS_OK) {
            CBOR_ERROR(CTAP2_ERR_PROCESSING);
        }
        if (newMinPinLength == 0) {
            newMinPinLength = currentMinPinLen;
        }
        else if (newMinPinLength > MAX_PIN_LENGTH) {
            CBOR_ERROR(CTAP2_ERR_PIN_POLICY_VIOLATION);
        }
        else if (newMinPinLength > 0 && newMinPinLength < currentMinPinLen) {
            CBOR_ERROR(CTAP2_ERR_PIN_POLICY_VIOLATION);
        }
        bool pin_set = file_has_data(ef_pin);
        uint8_t pin_header[2] = { 0 };
        if (forceChangePin == ptrue && !pin_set) {
            CBOR_ERROR(CTAP2_ERR_PIN_NOT_SET);
        }
        if (pin_set && file_read_at(ef_pin, 0, BYTE_ARRAY(pin_header, sizeof(pin_header))) != PICOKEYS_OK) {
            CBOR_ERROR(CTAP2_ERR_PROCESSING);
        }
        if (pin_set && pin_header[1] < newMinPinLength) {
            forceChangePin = ptrue;
        }
        if (forceChangePin) {
            resetPersistentPinUvAuthToken();
            resetPinUvAuthToken();
        }
        uint8_t *dataf = (uint8_t *) calloc(1, 2 + minPinLengthRPIDs_len * RP_ID_HASH_LEN);
        dataf[0] = (uint8_t)newMinPinLength;
        dataf[1] = forceChangePin == ptrue ? 1 : 0;
        for (size_t m = 0; m < minPinLengthRPIDs_len; m++) {
            mbedtls_sha256((uint8_t *) minPinLengthRPIDs[m].data, minPinLengthRPIDs[m].len, dataf + 2 + m * RP_ID_HASH_LEN, 0);
        }
        file_put_data(ef_minpin, CONST_BYTE_ARRAY(dataf, 2 + minPinLengthRPIDs_len * RP_ID_HASH_LEN));
        if (pinPolicy == ptrue) {
            file_t *ef_pin_policy = file_search_by_fid(EF_PIN_COMPLEXITY_POLICY, NULL, SPECIFY_EF);
            if (ef_pin_policy) {
                uint8_t val[2] = { 0 };
                file_put_data(ef_pin_policy, CONST_BYTE_ARRAY(val, sizeof(val)));
            }
        }
        flash_commit();
        free(dataf);
        goto err; //No return
    }
    else if (subcommand == 0x01) {
        set_opts(get_opts() | FIDO2_OPT_EA);
        goto err;
    }
    else {
        CBOR_ERROR(CTAP1_ERR_INVALID_PARAMETER);
    }
    //CBOR_CHECK(cbor_encoder_close_container(&encoder, &mapEncoder));
    //resp_size = cbor_encoder_get_buffer_size(&encoder, ctap_resp->init.data + 1);

err:
    CBOR_FREE_BYTE_STRING(pinUvAuthParam);
    CBOR_FREE_BYTE_STRING(vendorParamByteString);
    CBOR_FREE_BYTE_STRING(vendorParamTextString);
    for (size_t i = 0; i < minPinLengthRPIDs_len; i++) {
        CBOR_FREE_BYTE_STRING(minPinLengthRPIDs[i]);
    }

    if (error != CborNoError) {
        if (error == CborErrorImproperValue) {
            return CTAP2_ERR_CBOR_UNEXPECTED_TYPE;
        }
        return error;
    }
    res_APDU_size = (uint16_t)resp_size;
    return 0;
}
