#ifndef BLOOM_FILTER_H
#define BLOOM_FILTER_H

#include <stdbool.h>
#include <wolfssl/wolfcrypt/types.h>

/**
 * @brief Štruktúra držiaca dáta o Bloomovom filtri.
 *
 * @details
 * Štruktúra s dátami potrebnými pre dekódovanie Bloomovho filtra.
 */
typedef struct {
  byte* bloom_filter;       /**< Bitové pole Bloomovho filtra. */
  word32 bloom_filter_size; /**< Veľkosť bitového pola v bajtoch. */
  word32 bloom_filter_bits; /**< Veľkosť bitového pola v bitoch. */
  word32 hash_count;        /**< Počet heš funkcií aplikovaných pri hešovaní. */
} bloom_filter_t;

/**
 * @brief Over či dané sériové číslo je uvedené, ako revokované vo filtri.
 * @param bf Smerník na Bloomov filter.
 * @param serial Smerník na sériové číslo.
 * @param serial_size Veľkosť sériového čísla.
 * @return True ak je dané sériové číslo revokované, inak False.
 */
bool bf_bloom_filter_verify(const bloom_filter_t* bf,
                            const byte* serial,
                            word32 serial_size);

/**
 * @brief Vytvor nový Bloomov filter.
 * @param bloom_filter_bit_size Počet bitov tvoriacich bitové pole.
 * @param bloom_filter Smerník na bitové pole.
 * @param hash_count Počet hash funkcií, ktoré sú aplikované na vložené prvky.
 * @return Smerník na nový Bloomov filter.
 */
bloom_filter_t* bf_create_bloom_filter(word32 bloom_filter_bit_size,
                                       const byte* bloom_filter,
                                       word32 hash_count);

/**
 * @brief Uvoľni pamäť Bloomovho filtra.
 * @param bf Smerník na Bloomov filter.
 */
void bf_free_bloom_filter(bloom_filter_t* bf);

#endif