#ifndef ASN_PARSER_H
#define ASN_PARSER_H

#define OPENSSL_EXTRA
#define WOLFSSL_LOCAL

#include <wolfssl/wolfcrypt/types.h>
#include "certificates.h"

/** @brief Typ komunikácie. */
typedef enum {
  BF_OCSP, /**< OCSP */
  BF_BCSP, /**< Bloom OCSP */
} bf_communication_t;

/**
 * @brief Výstupné dáta zo spracovanej Bloom OCSP odpovede.
 */
typedef struct {
  char oid[128]; /**< OID identifikujúci typ Bloom OCSP odpovde. */
  char this_bitfield_update[32]; /**< Časová pečiatka poslednej aktualizácie
                                    bitového poľa. */
  byte* bitfield;          /**< Bitové pole */
  unsigned int bitfield_bit_len; /**< Dĺžka bitového poľa v bitoch. */
  int num_hashes;                /**< Počet hešov, */
} bf_bloom_response_t;

/**
 * @brief Výstupné dáta zo spracovanej OCSP odpovede.
 */
typedef struct {
  bool cert_status;     /**< Revokačný status certifikátu. */
  char this_update[32]; /**< Časová pečiatka poslednej aktualizácie */
  char next_update[32]; /**< Časová pečiatka nasledujúcej aktualizácie, ak bola
                           uvedená */
} bf_ocsp_response_t;

/**
 * @brief Spracuj OCSP / BCSP odpoveď a extrahuj z nej dáta.
 * @param data Prijatá odpoveď od respondéra.
 * @param data_len Dĺžka prijatej odpovede od respondéra.
 * @param out_bloom_response Výstupný parameter pre dáta z Bloom OCSP odpovede.
 * @param out_ocsp_response Výstupný parameter pre dáta z OCSP odpovede.
 * @return BF_ERROR ak došlo ku chybe, inak BF_SUCCESS.
 * @note out_bloom_response a out_ocsp_response by nemali byť nastavené súčasne.
 * Podľa očakávaného typu odpovede by mal byť nevyužitý typ nastavený na hodnotu
 * NULL.
 */
int bf_parse_asn_response(const byte* data,
                          const word32 data_len,
                          bf_bloom_response_t* out_bloom_response,
                          bf_ocsp_response_t* out_ocsp_response);

/**
 * @brief Zostroj nový OCSP / Bloom OCSP dopyt na základe zadaného dopytového
 * kontextu.
 * @param request_type Druh dopytu, ktorý bude vytvorený. Výsledná štruktúra
 * zostáva rovnaké, no doplnené sú iné informácie.
 * @param context Kontext použitý k vytvoreniu dopytu.
 * @param output_buffer Výstupný zásobník, do ktorého je zapísaný sformovaný
 * dopyt.
 * @param output_buffer_capacity Veľkosť výstupného zásobníka
 * @return Počet bajtov zapísaných do výstupného zásobníka.
 */
int bf_construct_request(bf_communication_t request_type,
                         bf_request_context_t* context,
                         byte* output_buffer,
                         word32 output_buffer_capacity);

#endif