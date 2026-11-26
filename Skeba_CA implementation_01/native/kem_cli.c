/* Binary-pipe adapter for the official LightSaber reference implementation.
 * No secrets in argv, temporary files, or logs. One operation per process.
 * The upstream deterministic test RNG is deliberately NOT linked.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "rng.h"
#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#include <io.h>
#include <fcntl.h>
#endif

int randombytes(unsigned char *out, unsigned long long len) {
#ifdef _WIN32
    if (len > 0xffffffffULL || BCryptGenRandom(NULL, out, (ULONG)len,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        fputs("OS randomness failed\n", stderr); exit(4);
    }
#else
    FILE *f = fopen("/dev/urandom", "rb");
    if (!f || fread(out, 1, (size_t)len, f) != (size_t)len) {
        fputs("OS randomness failed\n", stderr); exit(4);
    }
    fclose(f);
#endif
    return 0;
}

static void read_exact(unsigned char *buf, size_t len) {
    if (fread(buf, 1, len, stdin) != len) exit(2);
}
static void write_exact(const unsigned char *buf, size_t len) {
    if (fwrite(buf, 1, len, stdout) != len) exit(3);
}
static void end_input(void) { if (fgetc(stdin) != EOF) exit(2); }

int main(int argc, char **argv) {
    unsigned char pk[CRYPTO_PUBLICKEYBYTES], sk[CRYPTO_SECRETKEYBYTES];
    unsigned char ct[CRYPTO_CIPHERTEXTBYTES], ss[CRYPTO_BYTES];
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    if (argc != 2) return 2;
    if (!strcmp(argv[1], "keypair")) {
        end_input();
        if (crypto_kem_keypair(pk, sk)) return 4;
        write_exact(pk, sizeof(pk)); write_exact(sk, sizeof(sk));
    } else if (!strcmp(argv[1], "encaps")) {
        read_exact(pk, sizeof(pk)); end_input();
        if (crypto_kem_enc(ct, ss, pk)) return 4;
        write_exact(ct, sizeof(ct)); write_exact(ss, sizeof(ss));
    } else if (!strcmp(argv[1], "decaps")) {
        read_exact(sk, sizeof(sk)); read_exact(ct, sizeof(ct)); end_input();
        if (crypto_kem_dec(ss, ct, sk)) return 4;
        write_exact(ss, sizeof(ss));
    } else return 2;
    return fflush(stdout) ? 3 : 0;
}
