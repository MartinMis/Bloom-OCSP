#include "asn_utils.h"
#include <string.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/types.h>

#include "certificates.h"

static char* TAG = "asn_utils";

#define ASN_PARSING_ERROR (-1)
#define ERROR_CHECK(x)                                                                                                                     \
    if (x < 0)                                                                                                                             \
    return ASN_PARSING_ERROR
#define VERIFY_TAG(read_tag, expected_tag)                                                                                                 \
    if (read_tag != expected_tag)                                                                                                          \
    return ASN_PARSING_ERROR
#define DEBUG_LOG(msg, value) printf("[DEBUG] %s: %d\n", msg, value)

/**
 * @brief Pomocná funkcia pre výpis bitového poľa
 * 
 * @param data Dáta v bajtoch reprezentujúce bitové pole
 * @param index Index do dát na začiatok bitového pola
 * @param total_bits Celková dĺžka bitového pola
 */
void print_bit_field_from_data(const byte* data, const int index, const word32 total_bits) {
    for (word32 i = 0; i < total_bits; i++) {
        unsigned int byte_position = index + 1 + (i / 8);
        unsigned int bit_shift_count = 7 - (i % 8);
        unsigned char bit_value = (data[byte_position] >> bit_shift_count) & 1;
        printf("%d", bit_value);
    }
}

/**
 * @brief Funkcia pre extrakciu Bloom OCSP sekvencie z odpovede.
 * 
 * @param data Bajty odpovede.
 * @param data_len Celková dĺžka odpovede.
 * @param out_response Výstupný parameter, do ktorého budú zapísané načítané informácie.
 * @return int Nula ak úšpené, inak chybovú hodnotu.
 */
int bf_parse_asn_bloom_sequence(const byte* data, const word32 data_len, bf_bloom_response_t* out_response) {
    word32 index = 0;
    int length;
    byte tag;

    ESP_LOGD(TAG, "pokúšam sa načítať sekcenciu: BCSPResponse");

    // Načítaj vonkajšiu sekvenciu obalujúcu odpoveď
    ERROR_CHECK(GetSequence(data, &index, &length, data_len));
    ESP_LOGD(TAG, "načítaná sekvencia o dĺžke: %d", length);

    // Načítaj OID
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    if (tag != ASN_OBJECT_ID)
        return ASN_PARSING_ERROR;
    ERROR_CHECK(GetLength(data, &index, &length, data_len));

    // Vypíš OID v čitateľnom formáte
    char oid[128] = {0};
    ERROR_CHECK(DecodePolicyOID(oid, sizeof(oid), data + index, length));
    memcpy(out_response->oid, oid, sizeof(out_response->oid));
    ESP_LOGD(TAG, "OID: %s\n", out_response->oid);
    index += length;

    // Extrahuj čas z odpovede
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    if (tag != ASN_GENERALIZED_TIME)
        return ASN_PARSING_ERROR;
    ERROR_CHECK(GetLength(data, &index, &length, data_len));

    // Zobraz čas v odpovedi v čitateľnom formáte
    memcpy(out_response->this_bitfield_update, data + index, length);
    out_response->this_bitfield_update[length] = '\0';
    ESP_LOGD(TAG, "thisBitfieldUpdate: %s", out_response->this_bitfield_update);
    index += length;

    // Pokús sa extrahovať bitové pole z odpovede
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    if (tag != ASN_BIT_STRING)
        return ASN_PARSING_ERROR;
    ERROR_CHECK(GetLength(data, &index, &length, data_len));

    byte unused_bits = data[index];
    unsigned int total_bytes = length - 1;
    unsigned int total_bits = total_bytes * 8 - unused_bits;

    out_response->bitfield_bit_len = total_bits;
    out_response->bitfield = malloc(total_bytes * sizeof(byte));
    memcpy(out_response->bitfield, data + index + 1, total_bytes);

    ESP_LOGD(TAG, "Bitfield: ");
    print_bit_field_from_data(data, index, total_bits);
    printf("\n");
    index += length;

    // Extrahuj ID bitového pola
    mp_int bitfield_id;
    mp_init(&bitfield_id);
    ERROR_CHECK(GetInt(&bitfield_id, data, &index, data_len));
    char bitfield_id_str[8] = {0};
    mp_todecimal(&bitfield_id, bitfield_id_str);
    ESP_LOGD(TAG,"Bitfield ID: %s", bitfield_id_str);
    mp_free(&bitfield_id);

    // Extrahuj počet hašov
    ERROR_CHECK(GetASNInt(data, &index, &length, data_len));
    int num_hashes = 0;
    for (int i = 0; i < length; i++) {
        num_hashes = (num_hashes << 8) | (data[index + i]);
    }
    ESP_LOGD(TAG, "Number of hashes: %d", num_hashes);
    out_response->num_hashes = num_hashes;
    index += length;

    printf("--- END SEQUENCE ---\n");

    return 0;
}

int bf_parse_asn_ocsp_sequence(const byte* data, const word32 data_len, bf_ocsp_response_t* out_response) {
    word32 index = 0;
    int length;
    byte tag;

    // Načítaj sekvenciu single response
    ERROR_CHECK(GetSequence(data, &index, &length, data_len));
    ESP_LOGD(TAG, "načítaná sekvencia SingleResponse");

    // Načítaj a preskoč sekvenciu certID
    ERROR_CHECK(GetSequence(data, &index, &length, data_len));
    ESP_LOGD(TAG, "načítaná sekvencia certID");
    index += length;

    // Prečítaj stav certifikátu
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    if (tag == (ASN_CONTEXT_SPECIFIC | 0)) {
        ERROR_CHECK(GetLength(data, &index, &length, data_len));
        ESP_LOGD(TAG, "certifikát NIE JE revokovaný");
        out_response->cert_status = false;
        index += length;
    } else if (tag == (ASN_CONTEXT_SPECIFIC | ASN_CONSTRUCTED | 1)) {
        ERROR_CHECK(GetLength(data, &index, &length, data_len));
        ESP_LOGD(TAG, "certifikát je revokovaný");
        out_response->cert_status = true;
        index += length;
    } else if (tag == (ASN_CONTEXT_SPECIFIC | 2)) {
        ERROR_CHECK(GetLength(data, &index, &length, data_len));
        ESP_LOGD(TAG, "stav certifikátu je NEZNÁMY");
        out_response->cert_status = true;
        index += length;
    } else {
        return -1;
    }

    // Načítaj čas aktualizácie
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    VERIFY_TAG(tag, ASN_GENERALIZED_TIME);
    ERROR_CHECK(GetLength(data, &index, &length, data_len));
    int copy_length = length;
    if (length > 31) {
        copy_length = 31;
    }
    memcpy(out_response->this_update, data + index, copy_length);
    out_response->this_update[copy_length] = '\0';
    index += length;

    // Načítaj čas nasledujúcej aktualizácie ak bol uvedený
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    if (tag == (ASN_CONSTRUCTED | ASN_CONTEXT_SPECIFIC | 0)) {
        ERROR_CHECK(GetLength(data, &index, &length, data_len));
        ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
        if (tag == ASN_GENERALIZED_TIME) {
            ERROR_CHECK(GetLength(data, &index, &length, data_len));
            int copy_length = length;
            if (length > 31) {
                copy_length = 31;
            }
            memcpy(out_response->next_update, data + index, copy_length);
            out_response->next_update[copy_length] = '\0';
        }
    }

    return 0;
}

int bf_parse_asn_response(const byte* data, const word32 data_len, bf_bloom_response_t* out_bloom_response,
                          bf_ocsp_response_t* out_ocsp_response) {
    word32 index = 0;
    int length;
    byte tag;

    ESP_LOGD(TAG, "--- BEGIN SEQUENCE: OCSPResponse ---");

    // Načítaj okolitú sekvenciue
    ERROR_CHECK(GetSequence(data, &index, &length, data_len));
    ESP_LOGD(TAG, "Dĺžka sekvencie: %d", length);

    // Response status ENUMERATE
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    VERIFY_TAG(tag, ASN_ENUMERATED);
    ERROR_CHECK(GetLength(data, &index, &length, data_len));
    
    // Spracuj response status
    int status = 0;
    for (int i = 0; i < length; i++) {
        status = (status << 8) | (data[index + i]);
    }
    ESP_LOGD(TAG, "Status: %d", status);
    index += length;

    // Explicit [0]
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    ERROR_CHECK(GetLength(data, &index, &length, data_len));
    ESP_LOGD(TAG, "Response bytes dĺžka: %d", length);

    ERROR_CHECK(GetSequence(data, &index, &length, data_len));

    // OID
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    if (tag != ASN_OBJECT_ID)
        return ASN_PARSING_ERROR;
    ERROR_CHECK(GetLength(data, &index, &length, data_len));

    char oid[128] = {0};
    ERROR_CHECK(DecodePolicyOID(oid, sizeof(oid), data + index, length));
    ESP_LOGD(TAG, "OID: %d", oid);
    index += length;

    // Response OCTET 
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    ERROR_CHECK(GetLength(data, &index, &length, data_len));
    ESP_LOGD(TAG, "Dĺžka octet string %d", length);

    ESP_LOGD(TAG, "--- BEGIN SEQUENCE: basicOCSPResponse ---");
    ERROR_CHECK(GetSequence(data, &index, &length, data_len));

    ESP_LOGD(TAG, "--- BEGIN SEQUENCE: tbsResponseData ---");
    ERROR_CHECK(GetSequence(data, &index, &length, data_len));

    // responderID [2]
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    ERROR_CHECK(GetLength(data, &index, &length, data_len));

    // responder key heš
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    ERROR_CHECK(GetLength(data, &index, &length, data_len));
    index += length;

    // producedAt GeneralizedTime
    ERROR_CHECK(GetASNTag(data, &index, &tag, data_len));
    ERROR_CHECK(GetLength(data, &index, &length, data_len));
    char time_buffer[32] = {0};
    memcpy(time_buffer, data + index, length);
    time_buffer[length] = '\0';
    ESP_LOGD(TAG, "producedAt: %s", time_buffer);
    index += length;

    ESP_LOGD(TAG, "--- BEGIN SEQUENCE: Responses ---");
    ERROR_CHECK(GetSequence(data, &index, &length, data_len));
    
    // Ak očakávame Bloom OCSP spracuj odpoveď podľa ako Bloom inak ako normálne OCSP
    if (out_bloom_response != NULL) {
        bf_parse_asn_bloom_sequence(data + index, length, out_bloom_response);
    } else if (out_ocsp_response != NULL) {
        bf_parse_asn_ocsp_sequence(data + index, length, out_ocsp_response);
    } else {
        return -1;
    }

    return 0;
}

static const byte SHA1_OID[] = {0x2B, 0x0E, 0x03, 0x02, 0x1A};

int bf_construct_request(bf_communication_t request_type, bf_request_context_t* context, byte* output_buffer,
                         word32 output_buffer_capacity) {

    const byte* in_serial = context->serial;
    word32 in_serial_len = context->serial_size;
    
    // Ak používame Bloom OCSP použi číslo skupiny namiesto čísla certifikátu
    if (request_type == BF_BCSP) {
        in_serial = context->cert_group_id;
        in_serial_len = context->cert_group_id_size;
    }

    // Nastav pomocné premenné
    byte* in_issuer_name_hash = context->issuer_name_hash;
    word32 in_issuer_name_len = sizeof(context->issuer_name_hash);
    byte* in_issuer_key_hash = context->issuer_key_hash;
    word32 in_issuer_key_len = sizeof(context->issuer_key_hash);

    // Vytvor algorithm identifier
    byte hash_algo_buf[32];
    word32 hash_algo_len = 0;
    hash_algo_buf[hash_algo_len++] = ASN_OBJECT_ID;
    hash_algo_buf[hash_algo_len++] = (byte)sizeof(SHA1_OID);
    memcpy(hash_algo_buf + hash_algo_len, SHA1_OID, sizeof(SHA1_OID));
    hash_algo_len += sizeof(SHA1_OID);
    hash_algo_buf[hash_algo_len++] = ASN_TAG_NULL;
    hash_algo_buf[hash_algo_len++] = 0x00;

    // Zapíš identifikátor algoritmu do zásobníka
    byte hash_algo_seq[48];
    word32 hash_algo_seq_len = SetSequence(hash_algo_len, hash_algo_seq);
    memcpy(hash_algo_seq + hash_algo_seq_len, hash_algo_buf, hash_algo_len);
    hash_algo_seq_len += hash_algo_len;

    // Zapíš heš mena do zásobníka
    byte name_hash_buf[40];
    word32 name_hash_len = SetOctetString(in_issuer_name_len, name_hash_buf);
    memcpy(name_hash_buf + name_hash_len, in_issuer_name_hash, in_issuer_name_len);
    name_hash_len += in_issuer_name_len;

    // Zapíš heš kľúča do zásobníka
    byte key_hash_buf[40];
    word32 key_hash_len = SetOctetString(in_issuer_key_len, key_hash_buf);
    memcpy(key_hash_buf + key_hash_len, in_issuer_key_hash, in_issuer_key_len);
    key_hash_len += in_issuer_key_len;

    // Zapíš sériové číslo
    byte serial_buf[48];
    word32 serial_len = 0;
    serial_buf[serial_len++] = ASN_INTEGER;
    if (in_serial[0] & 0x80) {
        serial_buf[serial_len++] = (byte)in_serial_len + 1;
        serial_buf[serial_len++] = 0x00;
    } else {
        serial_buf[serial_len++] = (byte)in_serial_len;
    }
    memcpy(serial_buf + serial_len, in_serial, in_serial_len);
    serial_len += in_serial_len;

    // CertID Sekvencia
    word32 cert_id_content_len = hash_algo_seq_len + name_hash_len + key_hash_len + serial_len;
    byte cert_id_seq[8];
    word32 cert_id_header_len = SetSequence(cert_id_content_len, cert_id_seq);

    // Request Sekvencia
    word32 request_content_len = cert_id_header_len + cert_id_content_len;
    byte request_seq[8];
    word32 request_header_len = SetSequence(request_content_len, request_seq);

    // RequestList Sekvencia
    word32 request_list_content_len = request_content_len + request_header_len;
    byte request_list_header[8];
    word32 request_list_header_len = SetSequence(request_list_content_len, request_list_header);

    // tbsRequest Sekvencia
    word32 tbs_content_len = request_list_content_len + request_list_header_len;
    byte tbs_header[8];
    word32 tbs_header_len = SetSequence(tbs_content_len, tbs_header);

    // OCSP Sekvencia
    word32 ocsp_content_len = tbs_header_len + tbs_content_len;
    byte ocsp_header[8];
    word32 ocsp_header_len = SetSequence(ocsp_content_len, ocsp_header);

    word32 index = 0;

    // Pozapisuj postupne všetky zásobníky do výstupného bufferu tak aby vytvorili
    // valídny dopyt
    memcpy(output_buffer, ocsp_header, ocsp_header_len);
    index += ocsp_header_len;
    memcpy(output_buffer + index, tbs_header, tbs_header_len);
    index += tbs_header_len;
    memcpy(output_buffer + index, request_list_header, request_list_header_len);
    index += request_list_header_len;
    memcpy(output_buffer + index, request_seq, request_header_len);
    index += request_header_len;
    memcpy(output_buffer + index, cert_id_seq, cert_id_header_len);
    index += cert_id_header_len;

    memcpy(output_buffer + index, hash_algo_seq, hash_algo_seq_len);
    index += hash_algo_seq_len;
    memcpy(output_buffer + index, name_hash_buf, name_hash_len);
    index += name_hash_len;
    memcpy(output_buffer + index, key_hash_buf, key_hash_len);
    index += key_hash_len;
    memcpy(output_buffer + index, serial_buf, serial_len);
    index += serial_len;

    return index;
}
