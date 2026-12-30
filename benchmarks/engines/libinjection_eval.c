/*
 * Standalone pinned libinjection v4.0.2 SQLi + XSS baseline scorer.
 * Reads base64-encoded values (one per line) on stdin, writes `1` (blocked) or
 * `0` (passed) per line on stdout. Compiled with `cc -O2` against pinned
 * libinjection/src/{libinjection_sqli,libinjection_xss,libinjection_html5}.c.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "libinjection.h"
#include "libinjection_sqli.h"
#include "libinjection_xss.h"

static int b64_val(int c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static size_t b64_decode(const char *in, size_t in_len, char *out) {
    size_t j = 0;
    int val = 0, valb = -8;
    for (size_t i = 0; i < in_len; i++) {
        int d = b64_val((unsigned char)in[i]);
        if (d < 0) continue;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out[j++] = (char)((val >> valb) & 0xFF);
            valb -= 8;
        }
    }
    out[j] = '\0';
    return j;
}

int main(void) {
    char *line = NULL;
    size_t cap = 0;
    ssize_t nread;
    char *decoded = NULL;
    size_t dec_cap = 0;

    while ((nread = getline(&line, &cap, stdin)) != -1) {
        while (nread > 0 && (line[nread - 1] == '\n' || line[nread - 1] == '\r')) {
            nread--;
        }
        if ((size_t)nread + 8 > dec_cap) {
            dec_cap = (size_t)nread + 4096;
            decoded = (char *)realloc(decoded, dec_cap);
            if (!decoded) return 2;
        }
        size_t len = b64_decode(line, (size_t)nread, decoded);
        char fp[8] = {0};
        int hit = 0;
        if (len > 0) {
            if (libinjection_sqli(decoded, len, fp) || libinjection_xss(decoded, len)) {
                hit = 1;
            }
        }
        putchar(hit ? '1' : '0');
        putchar('\n');
    }
    free(decoded);
    free(line);
    return 0;
}
