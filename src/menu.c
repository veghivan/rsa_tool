#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

#include "menu.h"
#include "debugmalloc.h"
#include "rsa.h"
#include "file_io.h"

/**
 * @brief Beolvas egy sort stdin-rol; ures Enter eseten az alapertelmezett erteket adja.
 */
static void read_line_with_default(const char *prompt, const char *default_val, char *out_buf, size_t buf_size) {
    printf("%s [Alapertelmezett: %s]: ", prompt, default_val);

    if (fgets(out_buf, (int)buf_size, stdin) != NULL) {
        size_t len = strcspn(out_buf, "\r\n");
        out_buf[len] = '\0';
        if (len > 0) {
            return;
        }
    }

    strncpy(out_buf, default_val, buf_size - 1);
    out_buf[buf_size - 1] = '\0';
}

void run_interactive_menu(void) {
    bool fut = true;
    int valasztas;

    while (fut) {
        printf("\n=== RSA Titkosito Rendszer ===\n\n");

        printf("1. Uj kulcspar generalasa\n");
        printf("2. Fajl titkositasa\n");
        printf("3. Fajl visszafejtese\n");
        printf("4. Kilepes\n\n");

        printf("Valassz egy funkciot: ");

        if (scanf("%d", &valasztas) != 1) {
            int c;
            while ((c = getchar()) != '\n' && c != EOF);
            printf("[Hiba] Ervenytelen bemenet, szamot kerek!\n");
            continue;
        }

        /* A scanf altal hatrahagyott sorvege (\n) uritese */
        int c;
        while ((c = getchar()) != '\n' && c != EOF);

        switch (valasztas) {
            case 1: {
                printf("\n-> Kulcsgeneralas\n");

                int bit_length = 1024;
                char buffer[32];

                printf("Add meg a bitmeretet [Alapertelmezett: 1024]: ");
                if (fgets(buffer, sizeof(buffer), stdin) != NULL && buffer[0] != '\n') {
                    if (sscanf(buffer, "%d", &bit_length) != 1 || bit_length <= 0) {
                        printf("[Hiba] Ervenytelen szam! Visszateres a fomenube...\n");
                        break;
                    }
                }

                char pub_file[256];
                char priv_file[256];
                read_line_with_default("Publikus kulcs fajlneve", "id_rsa.pub", pub_file, sizeof(pub_file));
                read_line_with_default("Privat kulcs fajlneve", "id_rsa.priv", priv_file, sizeof(priv_file));

                rsa_keypair *keys = NULL;

                if (generate_rsa_keypair(bit_length, &keys)) {
                    printf("[Siker] %d bites RSA kulcspar legeneralva!\n", keys->bit_length);

                    if (save_keypair_to_files(keys, pub_file, priv_file)) {
                        printf("[Siker] Kulcsok elmentve: %s es %s\n", pub_file, priv_file);
                    } else {
                        printf("[Hiba] Nem sikerult kiirni a kulcsokat a fajlokba!\n");
                    }

                    free_rsa_keypair(keys);
                    printf("[Kesz] Memoria biztonsagosan felszabaditva.\n");
                } else {
                    printf("[Hiba] Nem sikerult elkesziteni a kulcspart!\n");
                }
                break;
            }
            case 2: {
                printf("\n-> Fajl titkositasa\n");

                char pub_file[256];
                char in_file[256];
                char out_file[256];

                read_line_with_default("Publikus kulcs fajlneve", "id_rsa.pub", pub_file, sizeof(pub_file));
                read_line_with_default("Titkositando fajl neve", "teszt.txt", in_file, sizeof(in_file));
                read_line_with_default("Kimeneti (.enc) fajl neve", "teszt.enc", out_file, sizeof(out_file));

                rsa_public_key pub_key;
                if (!load_public_key(pub_file, &pub_key)) {
                    printf("[Hiba] Nem sikerult betolteni a publikus kulcsot: %s\n", pub_file);
                    break;
                }

                printf("-> [Matek] Titkositas folyamatban...\n");
                if (encrypt_file(in_file, out_file, &pub_key)) {
                    printf("[Siker] A fajl sikeresen titkositva: %s\n", out_file);
                } else {
                    printf("[Hiba] A titkositas sikertelen (ellenorizd a bemeneti fajlt)!\n");
                }
                break;
            }
            case 3: {
                printf("\n-> Fajl visszafejtese\n");

                char priv_file[256];
                char in_file[256];
                char out_file[256];

                read_line_with_default("Privat kulcs fajlneve", "id_rsa.priv", priv_file, sizeof(priv_file));
                read_line_with_default("Titkositott (.enc) fajl neve", "teszt.enc", in_file, sizeof(in_file));
                read_line_with_default("Visszafejtett fajl neve", "teszt_dec.txt", out_file, sizeof(out_file));

                rsa_private_key priv_key;
                if (!load_private_key(priv_file, &priv_key)) {
                    printf("[Hiba] Nem sikerult betolteni a privat kulcsot: %s\n", priv_file);
                    break;
                }

                printf("-> [Matek] Visszafejtes folyamatban...\n");
                if (decrypt_file(in_file, out_file, &priv_key)) {
                    printf("[Siker] A fajl sikeresen visszafejtve: %s\n", out_file);
                } else {
                    printf("[Hiba] A visszafejtes sikertelen (hibas kulcs vagy serult .enc fajl)!\n");
                }
                break;
            }
            case 4:
                fut = false;
                printf("\nKilepes...\n");
                break;
            default:
                printf("\n[Hiba] Ervenytelen opcio. Valassz 1 es 4 kozott!\n");
                break;
        }
    }
}