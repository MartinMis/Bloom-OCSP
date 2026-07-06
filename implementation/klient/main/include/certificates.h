#ifndef CERTIFICATES_H
#define CERTIFICATES_H

#include <wolfssl/openssl/ssl.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/types.h>

/**
 * @brief Informácie potrebné pre tvorbu OCSP / Bloom OCSP dopytu.
 * @details
 * Kontext informácií potrebných pre vytvorenie OCSP / Bloom OCSP dopytu. Cert
 * group polia su vyplnené iba pre Bloom OCSP dopyty.
 */
typedef struct {
  byte* serial;                      /**< Bajty sériového čísla. */
  word32 serial_size;                /**< Veľkosť sériového čisla v bajtoch. */
  byte* cert_group_id;               /**< Bajty skupiny certifikátov. */
  word32 cert_group_id_size;         /**< Veľkosť skupiny certifikátov. */
  byte issuer_name_hash[KEYID_SIZE]; /**< Heš mena vydávateľa. */
  byte issuer_key_hash[KEYID_SIZE];  /**< Heš klúča vydávateľa. */
} bf_request_context_t;

/**
 * @brief Funkcia pre získanie skupiny certifikátov z rozšírenia daného
 * certifikátu.
 * @param cert Certifikát, ktorého skupinu chceme zistiť.
 * @param cert_group_id_out Výstupný parameter.
 * @return Dĺžku certifikátovej skupiny alebo BF_ERROR.
 */
int bf_extract_cert_group_id(const WOLFSSL_X509* cert,
                             unsigned char** cert_group_id_out);

/**
 * @brief Vytvor nový kontext pre dopyty.
 * @param client_cert Klientov certifikát.
 * @param client_cert_decoded Dekódovaný klientov certifikát.
 * @param ca_cert_decoded Dekódovaný CA certifikát.
 * @return Novo vytvorený kontext pre dopyty.
 * @note Kontext musí byť uvoľnený pomocou bf_request_context_free.
 */
bf_request_context_t* bf_request_context_new(WOLFSSL_X509* client_cert,
                                             DecodedCert* client_cert_decoded,
                                             DecodedCert* ca_cert_decoded);

/**
 * @brief Uvoľni pamäť kontextu pre dopyty.
 * @param context Kontext na uvolnenie.
 */
void bf_request_context_free(bf_request_context_t* context);

/**
 * @brief Extrahuj URL adresu respondéra z certifikátu.
 * @param certificate Certifikát, z ktorého bude extrahovaná adresa.
 * @param output_url Zásobník pre URL adresu.
 * @param output_url_len Veľkosť zásobníka.
 */
void bf_extract_responder_url(DecodedCert* certificate,
                              char* output_url,
                              size_t output_url_len);

/**
 * @brief Načítaj vnorený certifikát certifikačnej autority.
 * @return Načítaný vnorený CA certifikát.
 */
WOLFSSL_X509* get_embeded_ca_cert(void);

/**
 * @brief Načítaj vnorený certifikát klienta.
 * @return Načítaný vnorený klientský certifikát.
 */
WOLFSSL_X509* get_embeded_client_cert(void);

/**
 * @brief Dekóduj certifikát.
 * @param cert Certifikát na dekódovanie.
 * @param cert_out Výstupný parameter pre dekódovaný certifikát.
 * @return 0 ak úspešné, inak chybová hodnota.
 * @note Výstupný DecodedCert musí byť neskôr uvoľnený pomocou
 * FreeDecodedCert().
 */
int bf_decode_cert(WOLFSSL_X509* cert, DecodedCert* cert_out);

#endif