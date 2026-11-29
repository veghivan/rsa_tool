#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "debugmalloc.h"
#include "menu.h"
#include "rsa.h"
#include "file_io.h"

static void print_usage(const char *prog_name) {
    fprintf(stderr,
            "Hasznalat:\n"
            "  Interaktiv mod: %s\n"
            "  Kulcsgeneralas: %s -g [public_key_file private_key_file [bit_hossz]]\n"
            "  Titkositas:     %s -e <public_key_file> <bemenet> [kimenet.enc]\n"
            "  Visszafejtes:   %s -d <private_key_file> <bemenet.enc> [kimenet]\n",
            prog_name, prog_name, prog_name, prog_name);
}

static int process_cli_arguments(int argc, char *argv[]) {
    const char *mode = argv[1];

    if (strcmp(mode, "-g") == 0) {
        const char *pub_file = "rsa.pub";
        const char *priv_file = "rsa.priv";
        int bit_length = 1024;

        if (argc == 4 || argc == 5) {
            pub_file = argv[2];
            priv_file = argv[3];
            if (argc == 5) {
                char *endptr = NULL;
                long val = strtol(argv[4], &endptr, 10);
                if (*endptr != '\0' || val <= 0) {
                    fprintf(stderr, "[Hiba] Ervenytelen bitmeret: %s\n", argv[4]);
                    return EXIT_FAILURE;
                }
                bit_length = (int)val;
            }
        } else if (argc != 2) {
            fprintf(stderr, "[Hiba] Hibas parameterezes a -g opciohoz.\n");
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }

        rsa_keypair *keys = NULL;
        if (!generate_rsa_keypair(bit_length, &keys)) {
            return EXIT_FAILURE;
        }

        bool saved = save_keypair_to_files(keys, pub_file, priv_file);
        free_rsa_keypair(keys);

        if (!saved) {
            fprintf(stderr, "[Hiba] Nem sikerult elmenteni a kulcsfajlokat: %s, %s\n", pub_file, priv_file);
            return EXIT_FAILURE;
        }

        printf("[Siker] %d bites kulcspar elmentve: %s, %s\n", bit_length, pub_file, priv_file);
        return EXIT_SUCCESS;
    }

    if (strcmp(mode, "-e") == 0) {
        if (argc != 4 && argc != 5) {
            fprintf(stderr, "[Hiba] Hibas parameterezes a -e opciohoz.\n");
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }

        const char *pub_file = argv[2];
        const char *in_file = argv[3];
        const char *out_file = (argc == 5) ? argv[4] : NULL;

        rsa_public_key pub_key;
        if (!load_public_key(pub_file, &pub_key)) {
            fprintf(stderr, "[Hiba] Nem sikerult betolteni a publikus kulcsot: %s\n", pub_file);
            return EXIT_FAILURE;
        }

        return encrypt_file(in_file, out_file, &pub_key) ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (strcmp(mode, "-d") == 0) {
        if (argc != 4 && argc != 5) {
            fprintf(stderr, "[Hiba] Hibas parameterezes a -d opciohoz.\n");
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }

        const char *priv_file = argv[2];
        const char *in_file = argv[3];
        const char *out_file = (argc == 5) ? argv[4] : NULL;

        rsa_private_key priv_key;
        if (!load_private_key(priv_file, &priv_key)) {
            fprintf(stderr, "[Hiba] Nem sikerult betolteni a privat kulcsot: %s\n", priv_file);
            return EXIT_FAILURE;
        }

        return decrypt_file(in_file, out_file, &priv_key) ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    fprintf(stderr, "[Hiba] Ismeretlen opcio: %s\n", mode);
    print_usage(argv[0]);
    return EXIT_FAILURE;
}

int main(int argc, char *argv[]) {
    srand((unsigned int)time(NULL));

    if (argc == 1) {
        run_interactive_menu();
        return EXIT_SUCCESS;
    }

    return process_cli_arguments(argc, argv);
}