"""
@brief Implementácia Bloomovho filtra

Implementácia je založená na implementácii popísanej v článku:
„Implementing Bloom Filters in Python" (techtonics.medium.com).

Prístup uvedený na odkaze bol následne modifikovaný pre potreby tetjo práce.
"""

import math
import hashlib

class BloomFilter:
    """
    @brief Trieda implementujúca Bloomov filter.
    """
    def __init__(self, capacity, false_positive_rate):
        """
        @brief Konštruktor Bloomovho filtra.
        @param capacity Maximálny počet prvkov vložený do Bloomovho filtra.
        @param false_positive_rate Cielová miera falošných pozitívov vo vytvorenom filtri.
        """
        self.capacity = capacity
        self.fpr = false_positive_rate
        self.num_bits = self.get_num_bits()
        self.num_hashes = self.get_num_hashes()
        self.bitfield = [0] * self.num_bits

    def encode(self, value: str):
        """
        @brief Metóda pre zakódovanie certifikátu do Bloomovho filtra.
        @param value Numerická hodnota sériového čísla certifikátu.
        """
        for i in range(self.num_hashes):
            num = int(value)
            byte_length = (num.bit_length() + 7) // 8
            raw_bytes = num.to_bytes(byte_length, byteorder='big')

            to_hash = str(i).encode() + raw_bytes
            hashed = hashlib.md5(to_hash)
            hash_num = int(hashed.hexdigest(), 16) % self.num_bits

            self.bitfield[hash_num] = 1

    def verify(self, value: str):
        """
        @brief Metóda pre overenie stavu certifikátu v danom Bloomovom filtri.
        @param value Numerická hodnota sériového čísla certifikátu.
        @return Stav certifikátu dekódovaný z Bloomovho filtra
        """
        for i in range(self.num_hashes):
            num = int(value)
            byte_length = (num.bit_length() + 7) // 8
            raw_bytes = num.to_bytes(byte_length, byteorder='big')

            to_hash = str(i).encode() + raw_bytes
            hashed = hashlib.md5(to_hash)
            hash_num = int(hashed.hexdigest(), 16) % self.num_bits
            if self.bitfield[hash_num] == 0:
                return False
        return True

    def get_bitfield(self):
        """
        @brief Metóda pre získanie aktuálneho bitového poľa Bloomovho filtra.
        @return Bitové pole Bloomovho filtra.
        """
        return "".join(str(x) for x in self.bitfield)

    def get_num_bits(self):
        """
        @brief Metóda pre získanie počtu bitov nutného pre optimálne zakódovanie Bloomovho filtra.
        @return Optimálny počet bitov pre zakódovanie Bloomovho filtra.
        """
        num_bits = - (self.capacity * math.log(self.fpr)) / (math.log(2) ** 2)
        return int(num_bits)

    def get_num_hashes(self):
        """
        @brief Metóda pre získanie optimálneho počtu hešov pre zakódovanie Bloomovho filtra.
        @return Optimálny počet hešov
        """
        num_hashes = (self.num_bits / self.capacity) * math.log(2)
        return int(num_hashes)