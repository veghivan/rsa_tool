#include <stdlib.h>
#include <stdio.h>
#include "rsa.h"
#include "debugmalloc.h"

/**
 * @brief Legeneral egy veletlenszeru, adott bithosszusagu primszamot.
 *
 * @param prime_out A generalt primszam kimeneti parametere.
 * @param bits A kivant bithossz (az RSA kulcsmeret fele).
 */
static void generate_large_prime(struct bn *prime_out, int bits);

/**
 * @brief Kiszamitja a modularis inverzet (res = a^-1 mod m).
 *
 * A Kiterjesztett Euklideszi algoritmust hasznalja unsigned alulcsordulas
 * elleni vedelemmel. Ha nincs inverz, res erteke 0 lesz.
 *
 * @param res Eredmeny (az inverz).
 * @param a Az invertalando ertek.
 * @param m A modulus.
 */
static void bignum_mod_inverse(struct bn *res, struct bn *a, struct bn *m);

/**
 * @brief Modularis gyorshatvanyozas (res = base^exp % mod).
 */
void rsa_pow_mod(struct bn *base, struct bn *exp, struct bn *mod, struct bn *res);

/**
 * @brief Miller-Rabin primteszt algoritmusa.
 *
 * @param n A tesztelendo szam.
 * @param k A teszt iteracioinak szama.
 * @return true ha valoszinuleg prim, false ha biztosan osszetett.
 */
static bool miller_rabin(struct bn *n, int k);

bool generate_rsa_keypair(int bit_length, rsa_keypair **out_keypair) {
    if (bit_length < 16 || bit_length > 1024 || (bit_length % 2) != 0) {
        printf("[Hiba] A bitmeret legyen 16 es 1024 kozotti paros szam!\n");
        return false;
    }

    *out_keypair = (rsa_keypair*)malloc(sizeof(rsa_keypair));
    if (*out_keypair == NULL) return false;

    (*out_keypair)->bit_length = bit_length;
    bignum_init(&(*out_keypair)->n);
    bignum_init(&(*out_keypair)->e);
    bignum_init(&(*out_keypair)->d);

    struct bn p, q, p_minus_1, q_minus_1, phi_n, egy;
    bignum_from_int(&egy, 1);

    // Kis bitmeretnel (pl. 16 bit) a 65537 tul nagy, ott 17-et hasznalunk
    int e_val = (bit_length >= 32) ? 65537 : 17;
    bignum_from_int(&(*out_keypair)->e, e_val);

    printf("-> [Matek] %d bites primek keresese...\n", bit_length / 2);

    do {
        generate_large_prime(&p, bit_length / 2);
        do {
            generate_large_prime(&q, bit_length / 2);
        } while (bignum_cmp(&p, &q) == EQUAL);

        // n = p * q
        bignum_mul(&p, &q, &(*out_keypair)->n);

        // phi(n) = (p - 1) * (q - 1)
        bignum_sub(&p, &egy, &p_minus_1);
        bignum_sub(&q, &egy, &q_minus_1);
        bignum_mul(&p_minus_1, &q_minus_1, &phi_n);

        // d = e^-1 mod phi(n)
        bignum_mod_inverse(&(*out_keypair)->d, &(*out_keypair)->e, &phi_n);
    } while (bignum_is_zero(&(*out_keypair)->d));

    printf("-> [Matek] Privat kitevo (d) kiszamitva.\n");
    return true;
}

void free_rsa_keypair(rsa_keypair *keypair) {
    if (keypair != NULL) {
        free(keypair);
    }
}

void rsa_pow_mod(struct bn *base, struct bn *exp, struct bn *mod, struct bn *res) {
    struct bn base_copy, exp_copy, res_tmp, mul_tmp, mod_tmp;

    bignum_mod(base, mod, &base_copy);
    bignum_assign(&exp_copy, exp);
    bignum_from_int(&res_tmp, 1);

    while (!bignum_is_zero(&exp_copy)) {
        // Ha az aktualis kitevo paratlan (LSB == 1)
        if (exp_copy.array[0] & 1) {
            bignum_mul(&res_tmp, &base_copy, &mul_tmp);
            bignum_mod(&mul_tmp, mod, &res_tmp);
        }

        // exp_copy >>= 1 (gyors felezes osztas helyett)
        struct bn shifted;
        bignum_rshift(&exp_copy, &shifted, 1);
        bignum_assign(&exp_copy, &shifted);

        // base_copy = (base_copy * base_copy) % mod
        bignum_mul(&base_copy, &base_copy, &mul_tmp);
        bignum_mod(&mul_tmp, mod, &mod_tmp);
        bignum_assign(&base_copy, &mod_tmp);
    }

    bignum_assign(res, &res_tmp);
}

static bool miller_rabin(struct bn *n, int k) {
    struct bn egy, kettes, n_minus_1, d, x, a;
    bignum_from_int(&egy, 1);
    bignum_from_int(&kettes, 2);

    if (bignum_cmp(n, &kettes) == SMALLER) return false;
    if (bignum_cmp(n, &kettes) == EQUAL) return true;
    if ((n->array[0] & 1) == 0) return false;

    // n - 1 = 2^s * d
    bignum_sub(n, &egy, &n_minus_1);
    bignum_assign(&d, &n_minus_1);
    int s = 0;

    while ((d.array[0] & 1) == 0) {
        struct bn shifted;
        bignum_rshift(&d, &shifted, 1);
        bignum_assign(&d, &shifted);
        s++;
    }

    const int prime_bases[] = {2, 3, 5, 7, 11, 13, 17, 19, 23, 29};
    int limit = (k > 10) ? 10 : k;

    for (int i = 0; i < limit; i++) {
        bignum_from_int(&a, prime_bases[i]);
        if (bignum_cmp(&a, n) != SMALLER) continue;

        // x = a^d % n
        rsa_pow_mod(&a, &d, n, &x);

        if (bignum_cmp(&x, &egy) == EQUAL || bignum_cmp(&x, &n_minus_1) == EQUAL) {
            continue;
        }

        bool pass = false;
        for (int r = 1; r < s; r++) {
            // x = (x * x) % n
            struct bn sq_tmp, mod_tmp;
            bignum_mul(&x, &x, &sq_tmp);
            bignum_mod(&sq_tmp, n, &mod_tmp);
            bignum_assign(&x, &mod_tmp);

            if (bignum_cmp(&x, &n_minus_1) == EQUAL) {
                pass = true;
                break;
            }
        }

        if (!pass) return false;
    }

    return true;
}

static void generate_large_prime(struct bn *prime_out, int bits) {
    struct bn egy, kettes;
    bignum_from_int(&egy, 1);
    bignum_from_int(&kettes, 2);
    bignum_init(prime_out);

    // Kezdo veletlen szam felepitese bitenkent (MSB=1, LSB=1)
    for (int i = 0; i < bits; i++) {
        struct bn shifted;
        bignum_lshift(prime_out, &shifted, 1);
        bignum_assign(prime_out, &shifted);

        if (i == 0 || i == bits - 1 || (rand() & 1)) {
            struct bn added;
            bignum_add(prime_out, &egy, &added);
            bignum_assign(prime_out, &added);
        }
    }

    const int small_primes[] = {3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97};
    int num_small_primes = (int)(sizeof(small_primes) / sizeof(small_primes[0]));
    struct bn sp_bn[24];
    for (int i = 0; i < num_small_primes; i++) {
        bignum_from_int(&sp_bn[i], small_primes[i]);
    }

    while (true) {
        bool passed = true;
        for (int i = 0; i < num_small_primes; i++) {
            if (bignum_cmp(prime_out, &sp_bn[i]) == EQUAL) {
                return;
            }
            struct bn rem;
            bignum_mod(prime_out, &sp_bn[i], &rem);
            if (bignum_is_zero(&rem)) {
                passed = false;
                break;
            }
        }

        if (passed && miller_rabin(prime_out, 5)) {
            return;
        }

        // Kovetkezo paratlan szamra leptetes (+2)
        struct bn next;
        bignum_add(prime_out, &kettes, &next);
        bignum_assign(prime_out, &next);
    }
}

static void bignum_mod_inverse(struct bn *res, struct bn *a, struct bn *m) {
    struct bn t, newt, r, newr, q, tmp, egy;

    bignum_init(&t);
    bignum_from_int(&newt, 1);
    bignum_assign(&r, m);
    bignum_assign(&newr, a);
    bignum_from_int(&egy, 1);

    while (!bignum_is_zero(&newr)) {
        // q = r / newr, r_next = r % newr
        struct bn r_next;
        bignum_divmod(&r, &newr, &q, &r_next);
        bignum_assign(&r, &newr);
        bignum_assign(&newr, &r_next);

        // tmp_mod = (q * newt) % m
        bignum_mul(&q, &newt, &tmp);
        struct bn tmp_mod;
        bignum_mod(&tmp, m, &tmp_mod);

        // t_next = (t - tmp_mod) mod m (unsigned alulcsordulas elleni vedelem)
        if (bignum_cmp(&t, &tmp_mod) == SMALLER) {
            struct bn t_plus_m;
            bignum_add(&t, m, &t_plus_m);
            bignum_assign(&t, &t_plus_m);
        }

        struct bn t_next;
        bignum_sub(&t, &tmp_mod, &t_next);
        bignum_assign(&t, &newt);
        bignum_assign(&newt, &t_next);
    }

    if (bignum_cmp(&r, &egy) == LARGER) {
        bignum_init(res);
        return;
    }

    bignum_assign(res, &t);
}

size_t rsa_get_block_size(const struct bn *n) {
    int bits = 0;
    for (int i = BN_ARRAY_SIZE - 1; i >= 0; --i) {
        if (n->array[i] != 0) {
            DTYPE val = n->array[i];
            int highest_bit = 0;
            while (val > 0) {
                val >>= 1;
                highest_bit++;
            }
            bits = i * (WORD_SIZE * 8) + highest_bit;
            break;
        }
    }
    if (bits <= 8) return 0;
    return (size_t)((bits - 1) / 8);
}