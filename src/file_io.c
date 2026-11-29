#include <stdio.h>
#include <string.h>
#include "file_io.h"
#include "debugmalloc.h"

/* 256 bajtos bignum = max 512 hex karakter + sorvege + null terminator */
#define HEX_BUF_SIZE ((BN_ARRAY_SIZE * WORD_SIZE * 2) + 16)

/**
 * @brief Beolvas egy hex sort a fajlbol es bignumma alakitja.
 *
 * A tiny-bignum-c bignum_from_string() fuggvenye megkoveteli, hogy a bemeneti
 * string hossza oszthato legyen (2 * WORD_SIZE)-zal, ezert szukseg eseten
 * balrol '0' karakterekkel egesziti ki.
 */
static bool read_bignum_line(FILE *fp, struct bn *out) {
    char raw[HEX_BUF_SIZE];
    if (fgets(raw, sizeof(raw), fp) == NULL) {
        return false;
    }

    /* Sorvegi \r es \n eltavolitasa */
    size_t len = strcspn(raw, "\r\n");
    raw[len] = '\0';
    if (len == 0) {
        return false;
    }

    size_t align = 2 * WORD_SIZE;
    size_t rem = len % align;
    size_t pad = (rem == 0) ? 0 : (align - rem);

    if (len + pad >= HEX_BUF_SIZE) {
        return false;
    }

    char padded[HEX_BUF_SIZE];
    memset(padded, '0', pad);
    memcpy(padded + pad, raw, len + 1);

    bignum_from_string(out, padded, (int)(len + pad));
    return true;
}

/**
 * @brief Kiir egy bignumot hexadecimalis stringkent egy sorba.
 */
static bool write_bignum_line(FILE *fp, const struct bn *num) {
    char buf[HEX_BUF_SIZE];
    /* bignum_to_string nem const pointert var a bn.h-ban, ezert masolunk */
    struct bn copy = *num;
    bignum_to_string(&copy, buf, BN_ARRAY_SIZE * WORD_SIZE * 2);
    return fprintf(fp, "%s\n", buf) > 0;
}

bool save_keypair_to_files(const rsa_keypair *keys, const char *pub_filename, const char *priv_filename) {
    if (keys == NULL || pub_filename == NULL || priv_filename == NULL) {
        return false;
    }

    FILE *f_pub = fopen(pub_filename, "w");
    if (f_pub == NULL) {
        return false;
    }
    bool pub_ok = write_bignum_line(f_pub, &keys->n) && write_bignum_line(f_pub, &keys->e);
    fclose(f_pub);
    if (!pub_ok) {
        return false;
    }

    FILE *f_priv = fopen(priv_filename, "w");
    if (f_priv == NULL) {
        return false;
    }
    bool priv_ok = write_bignum_line(f_priv, &keys->n) && write_bignum_line(f_priv, &keys->d);
    fclose(f_priv);

    return priv_ok;
}

bool load_public_key(const char *filename, rsa_public_key *out_pub) {
    if (filename == NULL || out_pub == NULL) {
        return false;
    }

    FILE *fp = fopen(filename, "r");
    if (fp == NULL) {
        return false;
    }

    bool ok = read_bignum_line(fp, &out_pub->n) && read_bignum_line(fp, &out_pub->e);
    fclose(fp);
    return ok;
}

bool load_private_key(const char *filename, rsa_private_key *out_priv) {
    if (filename == NULL || out_priv == NULL) {
        return false;
    }

    FILE *fp = fopen(filename, "r");
    if (fp == NULL) {
        return false;
    }

    bool ok = read_bignum_line(fp, &out_priv->n) && read_bignum_line(fp, &out_priv->d);
    fclose(fp);
    return ok;
}