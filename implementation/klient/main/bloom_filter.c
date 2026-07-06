#include "bloom_filter.h"
#include <wolfssl/wolfcrypt/types.h>
#include <wolfssl/wolfcrypt/md5.h>

#define BF_BIT_SIZE_TO_BYTE_SIZE(x) ((x + 7) / 8)

int _md5_hash_with_seed(const int seed, const byte* input, const word32 input_size, byte* output) {
    wc_Md5 md5;
    char seed_str[10];
    // Zmeň seed na char (potrebne kvôli python kompatibilite)
    sprintf(seed_str, "%d", seed);
    
    // Začni vytvárať heš 
    int result = wc_InitMd5(&md5);
    if (result != 0) return result;

    // Zahešuj seed
    result = wc_Md5Update(&md5, (const byte*)seed_str, strlen(seed_str));
    if (result != 0) return result;

    // Zahešuj vstup
    result = wc_Md5Update(&md5, input, input_size);
    if (result != 0) return result;

    // Dokonči hešovanie
    result = wc_Md5Final(&md5, output);
    return result;
}


bloom_filter_t* bf_create_bloom_filter(const word32 bloom_filter_bit_size, const byte* bloom_filter, const word32 hash_count) {
    const word32 bloom_filter_byte_size = BF_BIT_SIZE_TO_BYTE_SIZE(bloom_filter_bit_size);
    // Alokuj nový bloom filter struct a zapíš doň dáta
    bloom_filter_t* bf = (bloom_filter_t*)malloc(sizeof(bloom_filter_t));
    bf->bloom_filter = malloc(bloom_filter_byte_size * sizeof(byte));
    memcpy(bf->bloom_filter, bloom_filter, bloom_filter_byte_size);
    bf->bloom_filter_size = bloom_filter_byte_size;
    bf->bloom_filter_bits = bloom_filter_bit_size;
    bf->hash_count = hash_count;
    return bf;
}


void bf_free_bloom_filter(bloom_filter_t* bf) {
    free(bf->bloom_filter);
    free(bf);
}


bool bf_bloom_filter_verify(const bloom_filter_t* bf, const byte* serial, const word32 serial_size) {
    for (int i = 0; i < bf->hash_count; i++) {
        // Zahešuj sériové číslo s prvým hešom
        byte hash[MD5_DIGEST_SIZE] = {0};
        _md5_hash_with_seed(i, (const byte*)serial, serial_size, hash);

        // Postupne sa posúvaj hešom kým nezískaš posledné časti jeho číselnej hodnoty, tie moduluj aby si
        // ziskal index.
        uint64_t hash_index = 0;
        for (int j = 0; j < MD5_DIGEST_SIZE; j++) {
            hash_index = (hash_index * 256 + hash[j]) % bf->bloom_filter_bits;
        }
        // Prečítaj bit na danom indexe, ak je 0 vráť false
        printf("HASH INDEX: %lld\n", hash_index);
        if ((bf->bloom_filter[hash_index / 8] & (1 << (7 - hash_index % 8))) == 0) {
            return false;
        }
    }
    // Ak ani jeden bit nebol 0 vráť true
    return true;
}