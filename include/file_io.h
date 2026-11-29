/**
 * @file file_io.h
 * @brief RSA kulcsok mentese es betoltese szoveges (hexadecimalis) fajlokbol.
 */
#ifndef FILE_IO_H
#define FILE_IO_H

#include <stddef.h>
#include <stdbool.h>
#include "rsa.h"

/**
 * @brief Kimenti a kulcspart kulon publikus (.pub) es privat (.priv) fajlokba.
 *
 * Mindket fajl ket sorbol all hexadecimalis formatumban:
 * 1. sor: modulus (n)
 * 2. sor: kitevo (e vagy d)
 *
 * @param keys A mentendo kulcspar.
 * @param pub_filename A publikus kulcs fajlneve (pl. "key.pub").
 * @param priv_filename A privat kulcs fajlneve (pl. "key.priv").
 * @return true Ha mindket fajl irasa sikeres volt.
 * @return false Fajlmegnyitasi vagy irasi hiba eseten.
 */
bool save_keypair_to_files(const rsa_keypair *keys, const char *pub_filename, const char *priv_filename);

/**
 * @brief Betolt egy publikus kulcsot (.pub) fajlbol a memoriaba.
 *
 * @param filename A beolvasando fajl neve.
 * @param out_pub Kimeneti struktura a betoltott publikus kulcsnak.
 * @return true Sikeres betoltes eseten.
 * @return false Fajl- vagy formatumhiba eseten.
 */
bool load_public_key(const char *filename, rsa_public_key *out_pub);

/**
 * @brief Betolt egy privat kulcsot (.priv) fajlbol a memoriaba.
 *
 * @param filename A beolvasando fajl neve.
 * @param out_priv Kimeneti struktura a betoltott privat kulcsnak.
 * @return true Sikeres betoltes eseten.
 * @return false Fajl- vagy formatumhiba eseten.
 */
bool load_private_key(const char *filename, rsa_private_key *out_priv);

/**
 * @brief Egyszeresen lancolt lista csomopontja titkositott/visszafejtendo blokkokhoz.
 */
typedef struct encrypted_block {
    struct bn data;               // A blokk bignum erteke 
    struct encrypted_block *next; //< Mutato a kovetkezo elemre 
} encrypted_block;

/**
 * @brief Felszabaditja a teljes lancolt listat.
 */
void free_encrypted_list(encrypted_block *head);

/**
 * @brief Titkosit egy fajlt publikus kulccsal, lancolt lista hasznalataval.
 */
bool encrypt_file(const char *input_path, const char *output_path, const rsa_public_key *pub);

/**
 * @brief Visszafejt egy .enc fajlt privat kulccsal, lancolt lista hasznalataval.
 */
bool decrypt_file(const char *input_path, const char *output_path, const rsa_private_key *priv);

#endif // FILE_IO_H