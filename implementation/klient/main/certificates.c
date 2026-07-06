#include <wolfssl/wolfcrypt/settings.h>    
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/asn.h>
#include <wolfssl/wolfcrypt/asn_public.h>
#include "esp_log.h"
#include "constants.h"
#include "certificates.h"


static const char* TAG = "certificates";

int bf_extract_cert_group_id(const WOLFSSL_X509* cert, unsigned char** cert_group_id_out) {
    const uint16_t count = wolfSSL_X509_get_ext_count(cert);
    // preiteruj rozsireniami certifikatov
    for (uint16_t i = 0; i < count; i++) {
        WOLFSSL_X509_EXTENSION* ext = wolfSSL_X509_get_ext(cert, i);
        const WOLFSSL_ASN1_OBJECT* obj = wolfSSL_X509_EXTENSION_get_object(ext);

        char oid_str[64];
        wolfSSL_OBJ_obj2txt(oid_str, sizeof(oid_str), obj, 1);
        // Ak najdes rozsirenie pre skupinu certifikatov spracuj ho
        if (strcmp(oid_str, CERT_GROUP_ID_OID) == 0) {
            WOLFSSL_ASN1_STRING* str = wolfSSL_X509_EXTENSION_get_data(ext);
            *cert_group_id_out = wolfSSL_ASN1_STRING_data(str) + BF_ASN_TAG_LENGTH_OFFSET;
            const int len = wolfSSL_ASN1_STRING_length(str) - BF_ASN_TAG_LENGTH_OFFSET;
            return len;
        }
    }
    return BF_ERROR;
}


void bf_extract_responder_url(DecodedCert* certificate, char* output_url, size_t output_url_len) {
    if (certificate == NULL) {
        ESP_LOGE(TAG, "zadaný certifikát nebolo možné načítať");
        return;
    }
    ESP_LOGD(TAG, "Cerifikát úspešne načítaný");
    // Ak je v certifikate uvedená adresa OCSP respondéra, extrahuj ju
    if (certificate->extAuthInfoSz > 0) {
        int copy_length = (certificate->extAuthInfoSz < 255) ? certificate->extAuthInfoSz : 255;
        if (copy_length > output_url_len) {
            ESP_LOGE(TAG, "buffer vyhradený pre URL je príliš malý");
        }
        memcpy(output_url, certificate->extAuthInfo, copy_length);
        output_url[copy_length] = '\0';
        ESP_LOGI(TAG, "extrahovaná URL adresa respondéra: %s", output_url);
    }
}



int bf_decode_cert(WOLFSSL_X509* cert, DecodedCert* cert_out) {
    int cert_size = 0;
    const unsigned char* der = wolfSSL_X509_get_der(cert, &cert_size);
    InitDecodedCert(cert_out, (unsigned char*)der, cert_size, NULL);
    return ParseCert(cert_out, CERT_TYPE, NO_VERIFY, NULL);
}


bf_request_context_t* bf_request_context_new(WOLFSSL_X509* client_cert, DecodedCert* client_cert_decoded, DecodedCert* ca_cert_decoded) {
    bf_request_context_t* context_out = malloc(sizeof(bf_request_context_t));

    // Alokuj priestor pre sériové číslo a prekopíruj ho
    context_out->serial_size = client_cert_decoded->serialSz;
    context_out->serial = (byte*)malloc(context_out->serial_size);
    memcpy(context_out->serial, client_cert_decoded->serial, context_out->serial_size);

    // Skopíruj vydavateľovo meno a kľúč
    memcpy(context_out->issuer_name_hash, ca_cert_decoded->subjectHash, KEYID_SIZE);
    memcpy(context_out->issuer_key_hash, ca_cert_decoded->subjectKeyHash, KEYID_SIZE);

    // Pokús sa certifikátu priradiť certifikátovú skupinu
    unsigned char* cert_group_id = NULL;
    int cert_group_id_size = bf_extract_cert_group_id(client_cert, &cert_group_id);
    if (cert_group_id_size != BF_ERROR) {
        context_out->cert_group_id_size = cert_group_id_size;
        context_out->cert_group_id = (byte*)malloc(cert_group_id_size);
        memcpy(context_out->cert_group_id, cert_group_id, cert_group_id_size);
    }
    else {
        context_out->cert_group_id_size = 0;
        context_out->cert_group_id = NULL;
    }
    return context_out;
}


void bf_request_context_free(bf_request_context_t* context) {
    if (context->serial != NULL) {
        free(context->serial);
    }
    // Ak bola priradená skupina certifikátov uvoľni ju
    if (context->cert_group_id != NULL) {
        free(context->cert_group_id);
    }
    free(context);
}


WOLFSSL_X509* get_embeded_ca_cert(void) {
    const unsigned char* certPtr = ca_cert_start;
    int certificate_length = ca_cert_end - ca_cert_start;

    return wolfSSL_X509_load_certificate_buffer(certPtr, certificate_length, SSL_FILETYPE_PEM);
}

WOLFSSL_X509* get_embeded_client_cert(void) {
    const unsigned char* cert_ptr = client_cert_start;
    int certificate_length = client_cert_end - client_cert_start;

    return wolfSSL_X509_load_certificate_buffer(cert_ptr, certificate_length, SSL_FILETYPE_PEM);
}