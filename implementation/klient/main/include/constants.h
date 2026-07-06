#ifndef BF_CONSTANTS
#define BF_CONSTANTS

#include <wolfssl/wolfcrypt/types.h>

// === CONFIGURATION ===

/**
 * @brief Konštanta spúšťajúca Bloom OCSP cache test ak je definovaná.
 */
#define BLOOM_CACHE_TEST
#undef BLOOM_CACHE_TEST

/**
 * @brief Konštanta spúšťajúca OCSP cache test ak je definovaná.
 */
#define OCSP_CACHE_TEST
#undef OCSP_CACHE_TEST

/**
 * @brief Konštanta nastavujúca či je využité OCSP alebo Bloom OCSP.
 */
#define USE_BLOOM 1

/**
 * @brief Kolko overení by malo byť vykonaných v rámci jedného testu.
 */
static const u_int32_t VERIFICATION_REQUEST_COUNT = 1;

/**
 * @brief Konštanta spúšťajúca overenie certifikátu tretej strany (https://www.fiit.stuba.sk/)
 */
#define THIRD_PARTY_TEST
#undef THIRD_PARTY_TEST
// =====================

// Pre testovanie Bloom OCSP cache je nutné povoliť Bloom OCSP.
#ifdef BLOOM_CACHE_TEST
    #undef USE_BLOOM
    #define USE_BLOOM 1
#endif

//Pre testovanie OCSP cache je nutné zakázať Bloom OCSP.
#ifdef OCSP_CACHE_TEST
    #undef USE_BLOOM
    #define USE_BLOOM 0
#endif

/**
 * @brief Návratová hodnota pre úspešné dokončenie funkcie.
 */
#define BF_SUCCESS 0
/**
 * @brief Návratová hodnota pre chybové dokončenie funkcie.
 */
#define BF_ERROR (-1)

/**
 * @brief Konštantné odsunutie tagu a dĺžky v ASN.1 formáte.
 */
#define BF_ASN_TAG_LENGTH_OFFSET 2

/**
 * @brief OID pre identifikátor skupiny certifikátov.
 */
#define CERT_GROUP_ID_OID "1.3.6.1.4.1.99999.1"

/**
 * @brief OID pre SHA1.
 */
static const byte SHA1_OID[] = {0x2B, 0x0E, 0x03, 0x02, 0x1A};


#ifdef THIRD_PARTY_TEST
    extern const uint8_t ca_cert_start[] asm("_binary_fiit_ca_pem_start");
    extern const uint8_t ca_cert_end[] asm("_binary_fiit_ca_pem_end");

    extern const uint8_t client_cert_start[] asm("_binary_fiit_pem_start");
    extern const uint8_t client_cert_end[] asm("_binary_fiit_pem_end");
#endif

#ifndef THIRD_PARTY_TEST
    extern const uint8_t ca_cert_start[] asm("_binary_ca_crt_start");
    extern const uint8_t ca_cert_end[] asm("_binary_ca_crt_end");

    extern const uint8_t client_cert_start[] asm("_binary_client_crt_start");
    extern const uint8_t client_cert_end[] asm("_binary_client_crt_end");
#endif

#endif