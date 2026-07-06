idf_component_register(SRCS "certificates.c" "asn_utils.c" "bloom_filter.c" "main.c"
                       INCLUDE_DIRS "." "include"
                       EMBED_FILES "certs/ca.crt" "certs/client.crt" "certs/fiit.pem" "certs/fiit_ca.pem"
                       REQUIRES nvs_flash esp_system esp_wifi esp_netif esp_http_client driver wolfssl spi_flash)

idf_component_get_property(wolfssl_lib wolfssl COMPONENT_LIB)
target_compile_definitions(${wolfssl_lib} PUBLIC
    NO_ESP32_HW_SHA
    WOLFSSL_USER_SETTINGS
    WOLFSSL_ESPWROOM32
    WOLFSSL_ESP32
)