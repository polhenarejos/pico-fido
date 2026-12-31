#
# This file is part of the Pico FIDO distribution (https://github.com/polhenarejos/pico-fido).
# Copyright (c) 2022 Pol Henarejos.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful, but
# WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
# General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <http://www.gnu.org/licenses/>.
#

cmake_minimum_required(VERSION 3.13)

set(USB_VID 0x2E8A)
set(USB_PID 0x10FE)

set(ENABLE_PQC ON CACHE BOOL "Enable/disable PQC support" ON)

if(ESP_PLATFORM)
    set(PICOKEYS_COMPONENTS fido)
    include($ENV{IDF_PATH}/tools/cmake/project.cmake)
else()
    if(NOT ENABLE_EMULATION)
        set(PICO_USE_FASTEST_SUPPORTED_CLOCK 1)
        include(pico_sdk_import.cmake)
    endif()

    project(pico_fido C CXX ASM)

    set(CMAKE_C_STANDARD 11)
    set(CMAKE_CXX_STANDARD 17)

    add_executable(pico_fido)
endif()

set(pico_keys_sdk_options "${CMAKE_CURRENT_SOURCE_DIR}/pico-keys-sdk/cmake/options.cmake")

if(NOT EXISTS "${pico_keys_sdk_options}")
    find_package(Git REQUIRED)

    execute_process(
        COMMAND "${GIT_EXECUTABLE}" submodule update --init --recursive
        WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}"
        RESULT_VARIABLE submodule_result
    )
    message(STATUS submodule_result=${submodule_result})

    if(NOT submodule_result EQUAL 0 OR NOT EXISTS "${pico_keys_sdk_options}")
        message(FATAL_ERROR "Could not initialize the required submodule.")
    endif()
endif()

include("${pico_keys_sdk_options}")

option(NIST_STRICT "Use ML-DSA, ES384, and ES512 (plus Ed448 when EdDSA is enabled) for new credentials" OFF)
if(NIST_STRICT)
    set(ENABLE_PQC ON)
    # P-256 remains available for CTAP key agreement.
    add_compile_definitions(FIDO_NIST_STRICT=1)
    message(STATUS "NIST_STRICT credential profile: enabled")
endif()

option(ENABLE_POWER_ON_RESET "Enable/disable power cycle on reset" ON)
configure_bool_option(
    ENABLE_POWER_ON_RESET
    ENABLE_POWER_ON_RESET
    "Power cycle on reset: \t enabled"
    "Power cycle on reset: \t disabled"
)

option(ENABLE_OATH_APP "Enable/disable OATH application" ON)
configure_bool_option(
    ENABLE_OATH_APP
    ENABLE_OATH_APP
    "OATH Application: \t\t enabled"
    "OATH Application: \t\t disabled"
)

option(ENABLE_OTP_APP "Enable/disable OTP application" ON)
configure_bool_option(
    ENABLE_OTP_APP
    ENABLE_OTP_APP
    "OTP Application: \t\t enabled"
    "OTP Application: \t\t disabled"
)

option(DISABLE_PICO_VAULT "Disable Pico Vault support" OFF)
configure_bool_option(
    DISABLE_PICO_VAULT
    DISABLE_PICO_VAULT
    "Pico Vault: \t\t\t disabled"
    "Pico Vault: \t\t\t enabled"
)

if(FORBID_DISABLE_AUV)
    add_compile_definitions(FORBID_DISABLE_AUV=1)
endif()
if(DEFAULT_MCUV_NOT_REQUIRED)
    add_compile_definitions(DEFAULT_MCUV_NOT_REQUIRED=1)
endif()
if(DEFAULT_PIN_POLICY)
    add_compile_definitions(DEFAULT_PIN_POLICY=1)
endif()
if(MAX_PIN_RETRIES)
    add_compile_definitions(MAX_PIN_RETRIES=${MAX_PIN_RETRIES})
endif()
if(FORCE_BUTTON_WAIT)
    add_compile_definitions(FORCE_BUTTON_WAIT=1)
endif()

if(ENABLE_OTP_APP OR ENABLE_OATH_APP)
    set(USB_ITF_CCID 1)
    set(USB_ITF_WCID 1)
else()
    set(USB_ITF_CCID 0)
endif()

set(USB_ITF_HID 1)
include(pico-keys-sdk/picokeys_sdk_import.cmake)

if(ENABLE_PQC AND NOT ESP_PLATFORM)
    foreach(MLDSA_LEVEL 44 65 87)
        target_compile_definitions(mldsa${MLDSA_LEVEL} PRIVATE
            "MLD_CONFIG_FILE=\"${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/config/mldsa/mldsa_native_config.h\"")
    endforeach()
endif()

if(DISABLE_PICO_VAULT)
    set(PICO_VAULT_SDK_SOURCES
        "${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/vault_container.c"
        "${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/vault.c"
    )
    list(REMOVE_ITEM PICOKEYS_SOURCES ${PICO_VAULT_SDK_SOURCES})
    if(TARGET picokeys_sdk)
        get_target_property(PICOKEYS_SDK_INTERFACE_SOURCES picokeys_sdk INTERFACE_SOURCES)
        list(REMOVE_ITEM PICOKEYS_SDK_INTERFACE_SOURCES ${PICO_VAULT_SDK_SOURCES})
        set_property(TARGET picokeys_sdk PROPERTY INTERFACE_SOURCES "${PICOKEYS_SDK_INTERFACE_SOURCES}")
    endif()
endif()

SET_BUILD_NUMBER("${CMAKE_CURRENT_LIST_DIR}")

if(NOT ESP_PLATFORM)
    set(SOURCES ${PICOKEYS_SOURCES})
endif()

list(APPEND SOURCES
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/fido.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/fido_mldsa.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/object_authorization.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/object_provider.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/resident_container.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/files.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cmd_register.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cmd_authenticate.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cmd_version.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_reset.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_get_info.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_make_credential.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/event.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/known_apps.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_client_pin.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/credential.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_get_assertion.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_selection.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_cred_mgmt.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_config.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_vendor.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/cbor_large_blobs.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/management.c
    ${CMAKE_CURRENT_LIST_DIR}/src/fido/defs.c
)

if(NOT DISABLE_PICO_VAULT)
    list(APPEND SOURCES ${CMAKE_CURRENT_LIST_DIR}/src/fido/fido_vault.c)
endif()

if(ENABLE_OATH_APP)
    list(APPEND SOURCES
        ${CMAKE_CURRENT_LIST_DIR}/src/fido/oath_container.c
        ${CMAKE_CURRENT_LIST_DIR}/src/fido/oath.c
    )
endif()

if(ENABLE_OTP_APP)
    list(APPEND SOURCES
        ${CMAKE_CURRENT_LIST_DIR}/src/fido/otp_container.c
        ${CMAKE_CURRENT_LIST_DIR}/src/fido/otp.c
    )
endif()

SET_VERSION(ver_major ver_minor "${CMAKE_CURRENT_LIST_DIR}/src/fido/version.h")
if(ESP_PLATFORM)
    project(pico_fido)
endif()

set(INCLUDES ${INCLUDES}
    ${CMAKE_CURRENT_LIST_DIR}/src/fido
)

if(NOT ESP_PLATFORM)
    target_sources(pico_fido PUBLIC ${SOURCES})
    target_include_directories(pico_fido PUBLIC ${INCLUDES})
    if(ENABLE_PQC)
        target_compile_definitions(pico_fido PRIVATE USB_BUFFER_SIZE=8192)
    endif()

    set(COMMON_COMPILE_OPTIONS
        -Wall
    )
    target_compile_options(pico_fido PRIVATE ${COMMON_COMPILE_OPTIONS})

    picokeys_apply_strict_flags(
        SOURCES ${SOURCES}
        FILTER_REGEX "/src/fido/|/pico-keys-sdk/src/|/pico-keys-sdk/config/"
    )

    if(NOT MSVC)
        string(FIND ${CMAKE_C_COMPILER} ":" COMPILER_COLON)
        if(${COMPILER_COLON} GREATER_EQUAL 0)
            target_compile_options(pico_fido PRIVATE
                -Wno-error=use-after-free
            )
        endif()
    endif()

    if(ENABLE_EMULATION)
        enable_testing()
        if(NOT MSVC)
            set(EMULATION_NON_MSVC_COMPILE_OPTIONS
                -fdata-sections
                -ffunction-sections
            )
            target_compile_options(pico_fido PRIVATE ${EMULATION_NON_MSVC_COMPILE_OPTIONS})
        endif()

        if(APPLE)
            set(EMULATION_APPLE_LINK_OPTIONS
                -Wl,-dead_strip
            )
            target_link_options(pico_fido PRIVATE ${EMULATION_APPLE_LINK_OPTIONS})

            if(DEBUG_APDU)
                set(DEBUG_APDU_SANITIZER_OPTIONS
                    -fsanitize=address
                    -g
                    -O1
                    -fno-omit-frame-pointer
                )
                target_compile_options(pico_fido PRIVATE ${DEBUG_APDU_SANITIZER_OPTIONS})
                target_link_options(pico_fido PRIVATE ${DEBUG_APDU_SANITIZER_OPTIONS})
            endif()
        elseif(NOT MSVC)
            set(EMULATION_NON_APPLE_LINK_OPTIONS
                -Wl,--gc-sections
            )
            target_link_options(pico_fido PRIVATE ${EMULATION_NON_APPLE_LINK_OPTIONS})
        endif()

        target_link_libraries(pico_fido PRIVATE picokeys_sdk mbedtls)
        if(NOT MSVC)
            target_link_libraries(pico_fido PRIVATE pthread m)
        endif()

        add_executable(fido_object_provider_test
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_crypto_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/object_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/tests/fido_object_provider_test.c
        )
        target_include_directories(fido_object_provider_test PRIVATE ${INCLUDES})
        if(MSVC)
            target_compile_options(fido_object_provider_test PRIVATE /W4 /WX)
        else()
            target_compile_options(fido_object_provider_test PRIVATE -Wall -Wextra -Werror)
        endif()
        target_link_libraries(fido_object_provider_test PRIVATE mbedtls)
        add_test(NAME fido_object_provider_test COMMAND fido_object_provider_test)

        add_executable(fido_object_authorization_test
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/object_authorization.c
            ${CMAKE_CURRENT_LIST_DIR}/tests/fido_object_authorization_test.c
        )
        target_include_directories(fido_object_authorization_test PRIVATE ${INCLUDES})
        if(MSVC)
            target_compile_options(fido_object_authorization_test PRIVATE /W4 /WX)
        else()
            target_compile_options(fido_object_authorization_test PRIVATE -Wall -Wextra -Werror)
        endif()
        target_link_libraries(fido_object_authorization_test PRIVATE mbedtls)
        add_test(NAME fido_object_authorization_test COMMAND fido_object_authorization_test)

        add_executable(fido_resident_container_test
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_container.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_container_store.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_crypto_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_policy.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_store_txn.c
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/object_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/resident_container.c
            ${CMAKE_CURRENT_LIST_DIR}/tests/fido_resident_container_test.c
        )
        target_include_directories(fido_resident_container_test PRIVATE ${INCLUDES})
        if(MSVC)
            target_compile_options(fido_resident_container_test PRIVATE /W4 /WX)
        else()
            target_compile_options(fido_resident_container_test PRIVATE -Wall -Wextra -Werror)
        endif()
        target_link_libraries(fido_resident_container_test PRIVATE mbedtls)
        add_test(NAME fido_resident_container_test COMMAND fido_resident_container_test)

        add_executable(fido_oath_container_test
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_container.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_container_store.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_crypto_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_policy.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_store_txn.c
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/object_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/oath_container.c
            ${CMAKE_CURRENT_LIST_DIR}/tests/fido_oath_container_test.c
        )
        target_include_directories(fido_oath_container_test PRIVATE ${INCLUDES})
        if(MSVC)
            target_compile_options(fido_oath_container_test PRIVATE /W4 /WX)
        else()
            target_compile_options(fido_oath_container_test PRIVATE -Wall -Wextra -Werror)
        endif()
        target_link_libraries(fido_oath_container_test PRIVATE mbedtls)
        add_test(NAME fido_oath_container_test COMMAND fido_oath_container_test)

        add_executable(fido_otp_container_test
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_container.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_container_store.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_crypto_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_policy.c
            ${CMAKE_CURRENT_LIST_DIR}/pico-keys-sdk/src/fs/object_store_txn.c
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/object_provider.c
            ${CMAKE_CURRENT_LIST_DIR}/src/fido/otp_container.c
            ${CMAKE_CURRENT_LIST_DIR}/tests/fido_otp_container_test.c
        )
        target_include_directories(fido_otp_container_test PRIVATE ${INCLUDES})
        if(MSVC)
            target_compile_options(fido_otp_container_test PRIVATE /W4 /WX)
        else()
            target_compile_options(fido_otp_container_test PRIVATE -Wall -Wextra -Werror)
        endif()
        target_link_libraries(fido_otp_container_test PRIVATE mbedtls)
        add_test(NAME fido_otp_container_test COMMAND fido_otp_container_test)

        if(ENABLE_PQC)
            add_executable(fido_mldsa_test
                ${CMAKE_CURRENT_LIST_DIR}/src/fido/fido_mldsa.c
                ${CMAKE_CURRENT_LIST_DIR}/tests/fido_mldsa_test.c
            )
            target_include_directories(fido_mldsa_test PRIVATE ${INCLUDES})
            target_compile_options(fido_mldsa_test PRIVATE -ffunction-sections -fdata-sections)
            target_compile_definitions(fido_mldsa_test PRIVATE USB_BUFFER_SIZE=8192)
            if(APPLE)
                target_link_options(fido_mldsa_test PRIVATE -Wl,-dead_strip)
            elseif(NOT MSVC)
                target_link_options(fido_mldsa_test PRIVATE -Wl,--gc-sections)
            endif()
            target_link_libraries(fido_mldsa_test PRIVATE mbedtls tinycbor mldsa44 mldsa65 mldsa87)
            add_test(NAME fido_mldsa_test COMMAND fido_mldsa_test)
        endif()

    else()
        target_link_libraries(
            pico_fido
            PRIVATE
                picokeys_sdk
                pico_stdlib
                pico_multicore
                hardware_flash
                hardware_sync
                hardware_adc
                pico_unique_id
                pico_aon_timer
                tinyusb_device
                tinyusb_board
        )
        pico_add_extra_outputs(${CMAKE_PROJECT_NAME})
    endif()
endif()
