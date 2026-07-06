#include "driver/gpio.h"
#include "driver/uart.h"
#include "esp_chip_info.h"
#include "esp_event.h"
#include "esp_flash.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "sdkconfig.h"
#include "wolfssl/ssl.h"
#include "wolfssl/wolfcrypt/settings.h"
#include <stdio.h>
#include <wolfssl/crl.h>
#include <wolfssl/ocsp.h>

#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <time.h>

#include "asn_utils.h"
#include "bloom_filter.h"
#include "certificates.h"
#include "constants.h"
#include "wifi_credentials.h"

#define TAG "OCSP"

/**
 * @brief Zásobník pre HTTP odpoveď
 */
typedef struct {
    unsigned char* data; /**< Bajty odpovede */
    int size;            /**< Veľkosť prijatej odpovede */
    int capacity;        /**< Maximálna kapacota zásobníka */
} Buffer;

/**
 * @brief Handler pre pripojenie k WiFi.
 * @param arg Args pre dané eventy.
 * @param event_base Ukazovateľ na subsystém eventov.
 * @param event_id Identifikátor eventu.
 * @param event_data Dáta eventu.
 */
static void wifi_handler(void* arg, esp_event_base_t event_base, int32_t event_id, void* event_data) {
    // Ak je event zapnutie wifi modulu v rezime "station" pokus sa pripojit k
    // wifi
    if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_START) {
        ESP_LOGI(TAG, "Pokusam sa pripojit k WiFi");
        esp_wifi_connect();
    }

    // Ak je event disconnect tak sa pokus opatovne pripojit
    else if (event_base == WIFI_EVENT && event_id == WIFI_EVENT_STA_DISCONNECTED) {
        ESP_LOGI(TAG, "Spojenie prerusene pokusam sa znovu pripojit");
        esp_wifi_connect();
    }

    // Ak je event priradenie IP tak logguj priradenu IP adresu
    else if (event_base == IP_EVENT && event_id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t* event = (ip_event_got_ip_t*)event_data;
        ESP_LOGI(TAG, "Dostal som priradene IP:" IPSTR, IP2STR(&event->ip_info.ip));
    }
}

/**
 * @brief Funkcia pre samotné pripojenie k WiFi
 */
void wifi_init_sta(void) {
    // Vykonaj inicializacne kroky
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    // Inicializuj WiFi konfiguraciu
    wifi_init_config_t init_config = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init_config));

    // Priradi funkciu wifi_handler() ako callback k jednotlivym eventom
    esp_event_handler_instance_t instance_any_id;
    esp_event_handler_instance_t instance_got_ip;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT, ESP_EVENT_ANY_ID, &wifi_handler, NULL, &instance_any_id));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT, IP_EVENT_STA_GOT_IP, &wifi_handler, NULL, &instance_got_ip));

    // Nastav konfiguraciu WiFi
    wifi_config_t wifi_config = {
        .sta =
            {
                .ssid = SSID,
                .password = PASSWORD,
                .threshold.authmode = WIFI_AUTH_WPA2_PSK,
            },
    };

    // Nastav spravny mod a spusti WiFi
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "WiFi Inicializacia ukoncena");
}

/**
 * @brief Handler pre OCSP event.
 * @param event Udalosť, ktorá je spracovávaná.
 * @return Chybu ak nejaká nastala.
 */
esp_err_t ocsp_event_handler(esp_http_client_event_t* event) {
    // Pri posielani sme nastavili user data na typ Buffer, teraz len castujeme
    // pointer spat na tento typ
    Buffer* buffer = (Buffer*)event->user_data;
    if (event->event_id == HTTP_EVENT_ON_DATA) {
        // Pozri ci sa data z eventu zmestia do bufferu, ak nie tak resizneme
        // buffer
        if (buffer->size + event->data_len > buffer->capacity) {
            buffer->capacity = (buffer->size + event->data_len) * 2;
            buffer->data = realloc(buffer->data, buffer->capacity);
        }
        // Prekopirujeme data z eventu do bufferu
        memcpy(buffer->data + buffer->size, event->data, event->data_len);
        buffer->size += event->data_len;
    }
    return ESP_OK;
}

/**
 * @brief Funkcia pre zaslanie POST requestu na danú adresu.
 * 
 * @param url Adresa, na ktorú zaslať POST request.
 * @param data Dáta tvoriace POST request.
 * @param data_size Veľkosť dát tvoriacich POST request.
 * @param response_out Výstupný parameter pre získanú odpoveď.
 * @param response_size_out Veľkosť prijatej odpovede.
 * @return int Chybový stav, ak nastal
 */
int send_http_post(const char* url, unsigned char* data, int data_size, unsigned char** response_out, int* response_size_out) {

    // Natav premenné pre opakovanie posielania - ukázalo sa potrebné pri cache testoch
    const int MAX_RETRIES = 5;
    const int RETRY_DELAY_MS = 2000;

    // Ak nebol vyčrpaný maximálny počet pokusov pošly dopyt
    for (int attempt = 0; attempt < MAX_RETRIES; attempt++) {
        if (attempt > 0) {
            ESP_LOGW(TAG, "Opakovaný pokus %d/%d", attempt, MAX_RETRIES - 1);
            vTaskDelay(RETRY_DELAY_MS / portTICK_PERIOD_MS);
        }

        Buffer buf = {.data = malloc(4096), .size = 0, .capacity = 4096};

        esp_http_client_config_t config = {
            .url = url,
            .method = HTTP_METHOD_POST,
            .event_handler = ocsp_event_handler,
            .user_data = &buf,
            .timeout_ms = 60000,
            .keep_alive_enable = false,
            .buffer_size = 512,
            .buffer_size_tx = 1024,
        };

        esp_http_client_handle_t client = esp_http_client_init(&config);
        esp_http_client_set_header(client, "Content-Type", "application/ocsp-request");
        esp_http_client_set_header(client, "Expect", "");
        esp_http_client_set_post_field(client, (const char*)data, data_size);

        esp_err_t err = esp_http_client_perform(client);
        int status = esp_http_client_get_status_code(client);

        ESP_LOGI(TAG, "HTTP Status: %d, Odpoveď: %d bytes", status, buf.size);

        esp_http_client_close(client);
        esp_http_client_cleanup(client);

        if (err == ESP_OK && status == 200 && buf.size > 0) {
            *response_out = buf.data;
            *response_size_out = buf.size;
            return 0;
        }

        free(buf.data);
        ESP_LOGW(TAG, "Dopyt zlyhal (err=%d, status=%d), skúšam znova...", err, status);
    }

    ESP_LOGE(TAG, "Všetkých %d pokusov zlyhalo", MAX_RETRIES);
    return -1;
}

/**
 * @brief Funkcia pre synchronizáciu času zariadenia
 */
void synchronize_time() {
    // Nastav SNTP mód na pollovanie
    esp_sntp_setoperatingmode(SNTP_OPMODE_POLL);
    // Nastav SNTP server 
    esp_sntp_setservername(0, "pool.ntp.org");
    // Inicializuj SNTP
    esp_sntp_init();

    // Kontroluj hodnotu premennej čas kým neprekoná 1.1.2026, teda kým nebude nastavený aktualny čas
    time_t now = 0;
    while (now < 1767225600) {
        time(&now);
        // Počkaj pol sekundy pred ďalším pokusom
        vTaskDelay(500 / portTICK_PERIOD_MS);
    }
}

/**
 * @brief Funckia pre overenie či je záznam vo vyrovnávacej pamäti expirovaný.
 * @param timestamp časová pečiatka, ktorú chceme validovať.
 * @return true ak je timestamp expirovaný, inak false
 */
bool is_cache_expired(const char* timestamp) {
    // Vytvor prázdny časový struct
    struct tm t = {0};
    // Rozdel časovú pečiatku na jednotlivé komponenty
    sscanf(timestamp, "%4d%2d%2d%2d%2d%2d", &t.tm_year, &t.tm_mon, &t.tm_mday, &t.tm_hour, &t.tm_min, &t.tm_sec);

    // Uprav timestamp tak aby bol rok rátaný od 1900 a mesiace indexované od 0
    t.tm_year -= 1900;
    t.tm_mon -= 1;

    time_t then = mktime(&t);
    time_t now = time(NULL);

    // Ak je čas v budúcnosti tak nesedia časové zóny. Uprav teda o ne čas
    if (then > now) {
        t.tm_hour -= 2;
        then = mktime(&t);
    }

    // Vráť či medzi časovými pečiatkami je rozdiel aspoň 10 min
    return difftime(now, then) >= 60;
}

#ifdef BLOOM_CACHE_TEST
static bf_bloom_response_t* bloom_ocsp_cache[10] = {0};
#elifdef OCSP_CACHE_TEST
static bf_ocsp_response_t* ocsp_cache[100] = {0};
#endif

/**
 * @brief Funkcia pre vypísanie technických parametrov zariadenia.
 */
void log_device_info() {
    esp_chip_info_t chip_info;
    esp_chip_info(&chip_info);

    ESP_LOGI(TAG, "--- Špecifikácia použitého zariadenia ---");
    ESP_LOGI(TAG, "Model čipu: %s", (chip_info.model == CHIP_ESP32) ? "ESP32" : "Iný");
    ESP_LOGI(TAG, "Počet jadier procesora: %d", chip_info.cores);
    ESP_LOGI(TAG, "Revízia: %d", chip_info.revision);
    ESP_LOGI(TAG, "Funkcie:\n - WiFi: %s\n - BT: %s\n - BLE: %s\n - 802.15.4: %s",
             (chip_info.features & CHIP_FEATURE_WIFI_BGN) ? "ÁNO" : "NIE", (chip_info.features & CHIP_FEATURE_BT) ? "ÁNO" : "NIE",
             (chip_info.features & CHIP_FEATURE_BLE) ? "ÁNO" : "NIE", (chip_info.features & CHIP_FEATURE_IEEE802154) ? "ÁNO" : "NIE");
    uint32_t flash_size;
    if (esp_flash_get_size(NULL, &flash_size) == ESP_OK) {
        ESP_LOGI(TAG, "Veľkosť flash pamäte je: %lu MB", flash_size / (1024 * 1024));
    }

    ESP_LOGI(TAG, "Minimálny volný heap: %lu bajtov", esp_get_minimum_free_heap_size());
    ESP_LOGI(TAG, "Aktuálny volný heap: %lu bajtov", esp_get_free_heap_size());

    uint8_t mac[6];
    esp_read_mac(mac, ESP_MAC_WIFI_STA);
    ESP_LOGI(TAG, "MAC adresa: %02x:%02x:%02x:%02x:%02x:%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    ESP_LOGI(TAG, "ESP-IDF verzia: %s", esp_get_idf_version());
    ESP_LOGI(TAG, "-----------------------------------------");
}

/**
 * @brief Hlavná funkcia celého programu.
 */
void app_main(void) {
    // Vypíš informácie o zariadení
    log_device_info();
    // Inicializuj WolfSSL
    if (wolfSSL_Init() != SSL_SUCCESS) {
        ESP_LOGE(TAG, "pri inicializacii WolfSSL nastala chyba");
    }
    ESP_LOGD(TAG, "úspešne inicializované WolfSSL");

    // Načítaj certifikáty embeded certifikáty
    WOLFSSL_X509* certificate_authority_cert = get_embeded_ca_cert();
    WOLFSSL_X509* client_cert = get_embeded_client_cert();
    if (client_cert != NULL && certificate_authority_cert != NULL) {
        ESP_LOGD(TAG, "načítané embeded certifikáty");
    } else {
        ESP_LOGE(TAG, "pri načítaní certifikátov došlo ku chybe");
        return;
    }

    // Dekóduj certifikáty
    DecodedCert decoded_ca_cert;
    DecodedCert decoded_client_cert;
    if (bf_decode_cert(certificate_authority_cert, &decoded_ca_cert) < 0) {
        ESP_LOGE(TAG, "CA certifikát nebolo možné dekódovať");
        return;
    }
    if (bf_decode_cert(client_cert, &decoded_client_cert) < 0) {
        ESP_LOGE(TAG, "Klientov certifikát nebolo možné dekódovať");
        return;
    }

    // Extrahuj URL adresu respondéra
    ESP_LOGD(TAG, "pokúšam sa extrahovať URL adresu respondéra");
    char url_buffer[256];
    bf_extract_responder_url(&decoded_client_cert, url_buffer, sizeof(url_buffer));

    // Vytvor nový kontext pre dopyty
    bf_request_context_t* request_context = bf_request_context_new(client_cert, &decoded_client_cert, &decoded_ca_cert);

    // Pripoj sa na WiFi
    ESP_ERROR_CHECK(nvs_flash_init());
    wifi_init_sta();

    // Synchronizuj čas
    synchronize_time();

    //Ak je spustené testovanie vyrovnávacej pamäte vytvor premenne pre uloženie výsledkov.
    // clang-format off
    #if defined(OCSP_CACHE_TEST) || defined(BLOOM_CACHE_TEST)
        uint32_t num_verifications = 0;
        uint32_t num_cache_hits = 0;
    #endif
    // clang-format on

    // Aktualizuj adresu respondera ak certifikat obsahuje informacie pre
    // Bloomov dopyt
    if (request_context->cert_group_id_size > 0 && USE_BLOOM) {
        strcat(url_buffer, "/bloom");
    }

    for (int i = 0; i < VERIFICATION_REQUEST_COUNT; i++) {

        int delay_ms = 10000 + (esp_random() % 5001);
        vTaskDelay(delay_ms / portTICK_PERIOD_MS);

        // clang-format off
        #if defined(OCSP_CACHE_TEST) || defined(BLOOM_CACHE_TEST)
            // Vygeneruj seriove cislo od 1 po 100
            int simulated_serial = (esp_random() % 100) + 1;
            *request_context->serial = (uint8_t)simulated_serial;
            request_context->serial_size = 1;
            ESP_LOGI(TAG, "simulované sériové číslo certifikátu: %d", simulated_serial);
            #ifdef BLOOM_CACHE_TEST
                // Ak je zapnute testovanie s bloomovym filtrom prepocitaj cislo skupiny
                uint8_t group_id = (uint8_t)((simulated_serial - 1) / 10 + 1);
                *request_context->cert_group_id = (uint8_t)group_id;
                request_context->cert_group_id_size = 1;
                ESP_LOGI(TAG, "simulované číslo skupiny certifikátov: %d", group_id);
            #endif
        #endif
        // clang-format on

        // Ak sú v certifikáte dáta o skupine a je povolené použitie Bloomovho filtra urob Bloom OCSP dopyt
        if (request_context->cert_group_id_size > 0 && USE_BLOOM) {
            bf_bloom_response_t* response_data = NULL;

            // clang-format off
            #ifdef BLOOM_CACHE_TEST
                // Ziskaj index pre cache 
                num_verifications++;
                int index = *request_context->cert_group_id - 1;
                ESP_LOGD(TAG, "cache index pre tento záznam je %d", index);
                // Pozri ci je v cache zaznam
                if (bloom_ocsp_cache[index] != NULL) {
                    ESP_LOGD(TAG, "bol najdený záznam v cache", index);
                    // Pozri je zazanam expriovany
                    if (!is_cache_expired(
                            bloom_ocsp_cache[index]->this_bitfield_update)) {
                        ESP_LOGD(TAG, "záznam nie je expirovaný - používam ho",
                                index);
                        response_data = bloom_ocsp_cache[index];
                        num_cache_hits++;
                    // Ak zaznam je zaznam expirovaný zmaž ho
                    } else {
                        ESP_LOGD(TAG, "záznam je expirovaný");
                        free(bloom_ocsp_cache[index]);
                        bloom_ocsp_cache[index] = NULL;
                    }
                // Ak v cache nie je zaznam pokracuj
                } else {
                    ESP_LOGD(TAG, "cache na indexe %d je prázdna", index);
                }
            #endif
            // clang-format on

            if (response_data == NULL) {
                // Zašli Bloom OCSP dopyt
                response_data = malloc(sizeof(bf_bloom_response_t));
                ESP_LOGI(TAG, "posieľam bloom OCSP dopyt");
                byte request_buffer[512];
                int request_len = bf_construct_request(BF_BCSP, request_context, request_buffer, sizeof(request_buffer));

                // Posli HTTP request a pockaj na odpoved
                unsigned char* resp_data = NULL;
                int resp_size = 0;

                if (send_http_post(url_buffer, request_buffer, request_len, &resp_data, &resp_size) != 0) {
                    ESP_LOGE(TAG, "HTTP request failed");
                    return;
                }
                ESP_LOG_BUFFER_HEX(TAG, resp_data, resp_size);

                ESP_LOGI(TAG, "Veľkosť prijatej odpovede: %d bajtov", resp_size);
                bf_parse_asn_response(resp_data, resp_size, response_data, NULL);
                free(resp_data);
                // clang-format off
                #ifdef BLOOM_CACHE_TEST
                    bloom_ocsp_cache[index] = response_data;
                #endif
                // clang-format on
            }

            ESP_LOGI(TAG, "počet hashov: %d", (word32)response_data->num_hashes);

            ESP_LOGD(TAG, "pokušam sa vytvoriť bloomov filter");
            bloom_filter_t* bloom =
                bf_create_bloom_filter((word32)response_data->bitfield_bit_len, response_data->bitfield, (word32)response_data->num_hashes);

            ESP_LOGI(TAG, "hexdump bitového poľa:");
            ESP_LOG_BUFFER_HEXDUMP(TAG, response_data->bitfield, (response_data->bitfield_bit_len + 7) / 8, ESP_LOG_INFO);
            ESP_LOGI(TAG, "dĺžka bitového poľa v bitoch: %d", response_data->bitfield_bit_len);

            ESP_LOGD(TAG, "overujem bloomov filter");
            bool revoked = bf_bloom_filter_verify(bloom, decoded_client_cert.serial, decoded_client_cert.serialSz);

            if (!revoked) {
                ESP_LOGI(TAG, "certifikát je OK");
            } else {
                ESP_LOGI(TAG, "certifikát je REVOKOVANÝ");
            }

            bf_free_bloom_filter(bloom);
            // clang-format off
            #ifndef BLOOM_CACHE_TEST
                // Ak sa netestuje cache zmaz priatu odpoved
                free(response_data);
            #endif
            #ifdef BLOOM_CACHE_TEST
                // Ak sa testuje cache vypis statistiky
                ESP_LOGI(TAG, "celkovo bolo overených: %d certifikátov", num_verifications);
                ESP_LOGI(TAG, "cache bol pouzity: %d krat", num_cache_hits);
            #endif
            // clang-format on  
        } else {
            bf_ocsp_response_t* response_data = NULL;
            // clang-format off
            #ifdef OCSP_CACHE_TEST
            num_verifications++;
            // Pozri ci sa v cache nenachadza zazanam
            int index = *request_context->serial - 1;
            ESP_LOGI(TAG, "overujem certifikat s ID: %d", index + 1);
            if (ocsp_cache[index] != NULL) {
                // Pozri ci je zaznam v cache expirovany
                if (!is_cache_expired(ocsp_cache[index]->this_update)) {
                    response_data = ocsp_cache[index];
                    num_cache_hits++;
                // Ak je zaznam v cache expirovany zmaz ho
                } else {
                    free(ocsp_cache[index]);
                    ocsp_cache[index] = NULL;
                }
            }
            #endif
            // clang-format on 

            if (response_data == NULL) {
                // Posli OCSP dopyt
                response_data = malloc(sizeof(bf_ocsp_response_t));
                ESP_LOGI(TAG, "posieľam štandardný OCSP dopyt");
                byte request_buffer[512];
                int request_len = bf_construct_request(BF_OCSP, request_context, request_buffer, sizeof(request_buffer));

                // Posli HTTP request a pockaj na odpoved
                unsigned char* resp_data = NULL;
                int resp_size = 0;

                if (send_http_post(url_buffer, request_buffer, request_len, &resp_data, &resp_size) != 0) {
                    ESP_LOGE(TAG, "HTTP request failed");
                    continue;
                }
                
                // clang-format off
                #ifdef OCSP_CACHE_TEST
                    // Ulož vysledok do cache
                    ocsp_cache[index] = response_data;
                #endif
                // clang-format on 

                ESP_LOG_BUFFER_HEX(TAG, resp_data, resp_size);

                ESP_LOGI(TAG, "Veľkosť prijatej odpovede: %d bajtov", resp_size);
                bf_parse_asn_response(resp_data, resp_size, NULL, response_data);
                free(resp_data);
            }
            // Vyhodnoť stav certifikátu
            if (!response_data->cert_status) {
                ESP_LOGI(TAG, "certifikát je OK");
            } else {
                ESP_LOGI(TAG, "certifikát je REVOKOVANÝ");
            }
        }
    }
    // clang-format off
    #ifdef OCSP_CACHE_TEST
        // Uvolni cache na zaver
        for (int i = 0; i < 100; i++) {
            if (ocsp_cache[i] != NULL) {
                free(ocsp_cache[i]);
                ocsp_cache[i] = NULL;
            }
        }

        ESP_LOGI(TAG, "celkovo bolo overených: %d certifikátov", num_verifications);
        ESP_LOGI(TAG, "cache bol pouzity: %d krat", num_cache_hits);
    #endif
    // clang-format on 
    bf_request_context_free(request_context);
    FreeDecodedCert(&decoded_ca_cert);
    FreeDecodedCert(&decoded_client_cert);
}
