#include <stdio.h>
#include <string.h>
#include "file_io.h"
#include "debugmalloc.h"
#include "rsa.h"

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
    if (buf[0] == '\0') {
        buf[0] = '0';
        buf[1] = '\0';
    }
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

/**
 * @brief Felszabaditja a teljes lancolt listat.
 */
static void free_encrypted_list(encrypted_block *head) {
    encrypted_block *curr = head;
    while (curr != NULL) {
        encrypted_block *next = curr->next;
        free(curr);
        curr = next;
    }
}

static bool append_block(encrypted_block **head, encrypted_block **tail, const struct bn *data) {
    encrypted_block *node = (encrypted_block *)malloc(sizeof(encrypted_block));
    if (node == NULL) {
        return false;
    }
    node->data = *data;
    node->next = NULL;

    if (*head == NULL) {
        *head = node;
        *tail = node;
    } else {
        (*tail)->next = node;
        *tail = node;
    }
    return true;
}

static void bytes_to_bignum(const unsigned char *buf, size_t len, struct bn *out) {
    bignum_init(out);
    for (size_t i = 0; i < len; i++) {
        struct bn shifted, byte_bn, added;
        bignum_lshift(out, &shifted, 8);
        bignum_from_int(&byte_bn, buf[i]);
        bignum_add(&shifted, &byte_bn, &added);
        bignum_assign(out, &added);
    }
}

static void bignum_to_bytes(const struct bn *in, unsigned char *buf, size_t len) {
    struct bn tmp = *in;
    for (size_t i = len; i > 0; i--) {
        buf[i - 1] = (unsigned char)(tmp.array[0] & 0xFF);
        struct bn shifted;
        bignum_rshift(&tmp, &shifted, 8);
        bignum_assign(&tmp, &shifted);
    }
}

bool encrypt_file(const char *input_path, const char *output_path, const rsa_public_key *pub) {
    if (input_path == NULL || pub == NULL) {
        fprintf(stderr, "[Hiba] Hianyzo bemeneti parameter a titkositashoz.\n");
        return false;
    }

    size_t block_size = rsa_get_block_size(&pub->n);
    if (block_size == 0) {
        fprintf(stderr, "[Hiba] Ervenytelen vagy tul kicsi publikus kulcs.\n");
        return false;
    }

    FILE *fin = fopen(input_path, "rb");
    if (fin == NULL) {
        fprintf(stderr, "[Hiba] Nem sikerult megnyitni a bemeneti fajlt: %s\n", input_path);
        return false;
    }

    unsigned char *buf = (unsigned char *)malloc(block_size);
    if (buf == NULL) {
        fprintf(stderr, "[Hiba] Memoriafoglalasi hiba a titkositas soran.\n");
        fclose(fin);
        return false;
    }

    encrypted_block *head = NULL;
    encrypted_block *tail = NULL;
    size_t total_size = 0;
    bool ok = true;

    struct bn n_copy = pub->n;
    struct bn e_copy = pub->e;

    size_t bytes_read;
    while ((bytes_read = fread(buf, 1, block_size, fin)) > 0) {
        total_size += bytes_read;
        struct bn plain_bn, cipher_bn;
        bytes_to_bignum(buf, bytes_read, &plain_bn);
        rsa_pow_mod(&plain_bn, &e_copy, &n_copy, &cipher_bn);

        if (!append_block(&head, &tail, &cipher_bn)) {
            fprintf(stderr, "[Hiba] Memoriafoglalasi hiba a lancolt listanal.\n");
            ok = false;
            break;
        }
    }

    free(buf);
    fclose(fin);

    if (!ok) {
        free_encrypted_list(head);
        return false;
    }

    FILE *fout = (output_path != NULL) ? fopen(output_path, "w") : stdout;
    if (fout == NULL) {
        fprintf(stderr, "[Hiba] Nem sikerult megnyitni a kimeneti fajlt irasra: %s\n", output_path);
        free_encrypted_list(head);
        return false;
    }

    if (fprintf(fout, "%zu\n", total_size) <= 0) {
        fprintf(stderr, "[Hiba] Irasi hiba a kimeneti fejlecnel.\n");
        ok = false;
    }

    for (encrypted_block *curr = head; ok && curr != NULL; curr = curr->next) {
        if (!write_bignum_line(fout, &curr->data)) {
            fprintf(stderr, "[Hiba] Irasi hiba a titkositott blokk kiirasakor.\n");
            ok = false;
        }
    }

    if (output_path != NULL) {
        fclose(fout);
    }
    free_encrypted_list(head);
    return ok;
}

bool decrypt_file(const char *input_path, const char *output_path, const rsa_private_key *priv) {
    if (input_path == NULL || priv == NULL) {
        fprintf(stderr, "[Hiba] Hianyzo bemeneti parameter a visszafejteshez.\n");
        return false;
    }

    size_t block_size = rsa_get_block_size(&priv->n);
    if (block_size == 0) {
        fprintf(stderr, "[Hiba] Ervenytelen vagy tul kicsi privat kulcs.\n");
        return false;
    }

    FILE *fin = fopen(input_path, "r");
    if (fin == NULL) {
        fprintf(stderr, "[Hiba] Nem sikerult megnyitni a titkositott fajlt: %s\n", input_path);
        return false;
    }

    size_t original_size = 0;
    if (fscanf(fin, "%zu", &original_size) != 1) {
        fprintf(stderr, "[Hiba] Serult vagy ervenytelen .enc fejlec: %s\n", input_path);
        fclose(fin);
        return false;
    }
    int c;
    while ((c = fgetc(fin)) != '\n' && c != EOF);

    encrypted_block *head = NULL;
    encrypted_block *tail = NULL;
    struct bn block_bn;

    while (read_bignum_line(fin, &block_bn)) {
        if (!append_block(&head, &tail, &block_bn)) {
            fprintf(stderr, "[Hiba] Memoriafoglalasi hiba a lancolt listanal.\n");
            fclose(fin);
            free_encrypted_list(head);
            return false;
        }
    }
    fclose(fin);

    FILE *fout = (output_path != NULL) ? fopen(output_path, "wb") : stdout;
    if (fout == NULL) {
        fprintf(stderr, "[Hiba] Nem sikerult megnyitni a kimeneti fajlt irasra: %s\n", output_path);
        free_encrypted_list(head);
        return false;
    }

    unsigned char *buf = (unsigned char *)malloc(block_size);
    if (buf == NULL) {
        fprintf(stderr, "[Hiba] Memoriafoglalasi hiba a visszafejtes soran.\n");
        if (output_path != NULL) {
            fclose(fout);
        }
        free_encrypted_list(head);
        return false;
    }

    struct bn n_copy = priv->n;
    struct bn d_copy = priv->d;
    size_t remaining = original_size;
    bool ok = true;

    for (encrypted_block *curr = head; curr != NULL && remaining > 0; curr = curr->next) {
        struct bn plain_bn;
        rsa_pow_mod(&curr->data, &d_copy, &n_copy, &plain_bn);

        size_t chunk_len = (remaining < block_size) ? remaining : block_size;
        bignum_to_bytes(&plain_bn, buf, chunk_len);

        if (fwrite(buf, 1, chunk_len, fout) != chunk_len) {
            fprintf(stderr, "[Hiba] Irasi hiba a visszafejtett adat kiirasakor.\n");
            ok = false;
            break;
        }
        remaining -= chunk_len;
    }

    free(buf);
    if (output_path != NULL) {
        fclose(fout);
    }
    free_encrypted_list(head);

    if (ok && remaining != 0) {
        fprintf(stderr, "[Hiba] Hianyos .enc fajl: kevesebb adatblokk volt a varhatonal.\n");
        return false;
    }
    return ok;
}