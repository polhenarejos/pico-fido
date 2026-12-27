idf_component_register(
    SRCS ${SOURCES}
    INCLUDE_DIRS .
    REQUIRES esp_tinyusb mbedtls efuse pico-keys-sdk
)
idf_component_set_property(${COMPONENT_NAME} WHOLE_ARCHIVE ON)

if(NIST_STRICT)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE FIDO_NIST_STRICT=1)
endif()

if(ENABLE_PQC)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE USB_BUFFER_SIZE=8192)
    idf_component_get_property(PICOKEYS_SDK_LIB pico-keys-sdk COMPONENT_LIB)
    target_compile_definitions(${PICOKEYS_SDK_LIB} PUBLIC USB_BUFFER_SIZE=8192)
    foreach(MLDSA_COMPONENT mldsa44 mldsa65 mldsa87)
        idf_component_get_property(MLDSA_LIB ${MLDSA_COMPONENT} COMPONENT_LIB)
        target_compile_definitions(${MLDSA_LIB} PRIVATE
            "MLD_CONFIG_FILE=\"${CMAKE_CURRENT_LIST_DIR}/mldsa_native_config.h\"")
    endforeach()
endif()
