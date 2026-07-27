/*
 * main.c -- safe handling of user-controlled command line arguments.
 *
 * Everything in argv is attacker-controlled: arbitrary length, arbitrary bytes.
 * This example shows how to get that data into fixed-size storage without ever
 * writing out of bounds.
 *
 * Demonstrated:
 *   1. Validating argc before touching argv, and not trusting argv[0].
 *   2. Bounded copy into a fixed buffer that *rejects* over-long input
 *      instead of silently truncating it.
 *   3. Allowlist validation of the character set.
 *   4. Integer parsing with strtol (not atoi) including range checks.
 *   5. Bounded string composition with snprintf.
 *   6. An overflow-checked heap copy for when the length is not known up front.
 *
 * Build with hardening enabled:
 *   gcc -std=c11 -Wall -Wextra -Werror -O2 \
 *       -D_FORTIFY_SOURCE=2 -fstack-protector-strong \
 *       main.c -o argsafe
 *
 * Never used here, and worth avoiding generally: gets, strcpy, strcat,
 * sprintf, alloca, atoi -- none of them can tell you the input did not fit.
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Usable characters, excluding the NUL terminator. */
#define USERNAME_MAX 32

/* Defensive ceiling on any single argument we are willing to duplicate. */
#define ARG_HARD_MAX 4096

/*
 * Copy src into dst, whose total capacity (terminator included) is dst_size.
 *
 * snprintf always NUL-terminates and never writes beyond dst_size, so the
 * write itself is safe no matter how long src is. Its return value is the
 * length the *full* string would have needed, which is how we detect that the
 * input did not fit.
 *
 * Truncation is reported as failure on purpose. Silently shortening
 * attacker-controlled data is its own vulnerability class: a truncated path,
 * hostname or identifier can pass a check that the full value would have
 * failed. Let the caller decide, and here the caller rejects.
 *
 * Returns true only if the whole of src was copied.
 */
static bool copy_bounded(char *dst, size_t dst_size, const char *src)
{
    if (dst == NULL || src == NULL || dst_size == 0) {
        return false;
    }

    int needed = snprintf(dst, dst_size, "%s", src);
    if (needed < 0) {
        return false; /* output error */
    }

    return (size_t)needed < dst_size; /* false => src was too long */
}

/*
 * Allowlist check: [A-Za-z0-9_-], at least one character.
 *
 * Allowlisting beats blocklisting -- you cannot enumerate every byte an
 * attacker might send, but you can enumerate the ones you accept. The cast to
 * unsigned char matters: char may be signed, and comparing negative values
 * from high bytes (0x80-0xFF) leads to surprises.
 */
static bool is_valid_username(const char *s)
{
    if (s == NULL || *s == '\0') {
        return false;
    }

    for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
        bool ok = (*p >= 'a' && *p <= 'z') ||
                  (*p >= 'A' && *p <= 'Z') ||
                  (*p >= '0' && *p <= '9') ||
                  *p == '_' || *p == '-';
        if (!ok) {
            return false;
        }
    }

    return true;
}

/*
 * Parse a base-10 integer from s, requiring the value to land in [min, max].
 *
 * atoi cannot be used safely here: it has no way to report "not a number" and
 * its behaviour on overflow is undefined. strtol reports both, but only if all
 * four of these conditions are checked.
 */
static bool parse_long_in_range(const char *s, long min, long max, long *out)
{
    if (s == NULL || *s == '\0' || out == NULL) {
        return false;
    }

    char *end = NULL;
    errno = 0;
    long value = strtol(s, &end, 10);

    if (end == s) {
        return false; /* no digits consumed */
    }
    if (*end != '\0') {
        return false; /* trailing garbage, e.g. "12abc" */
    }
    if (errno == ERANGE) {
        return false; /* outside long */
    }
    if (value < min || value > max) {
        return false; /* outside the range this program accepts */
    }

    *out = value;
    return true;
}

/*
 * Length of src, giving up once limit bytes have been inspected.
 *
 * This is strnlen, written out because strnlen is POSIX rather than ISO C and
 * is not declared under a strict -std=c11. memchr is ISO C and is specified to
 * stop at the first match, so it never reads past the terminator.
 */
static size_t length_bounded(const char *src, size_t limit)
{
    const char *nul = memchr(src, '\0', limit);
    return (nul != NULL) ? (size_t)(nul - src) : limit;
}

/*
 * Heap copy for when the acceptable length is not known at compile time.
 *
 * Two things make this safe: a hard cap, so a huge argument cannot force a huge
 * allocation, and `len + 1` computed only after that cap is applied, so it
 * cannot wrap around SIZE_MAX. Caller owns the result and must free() it.
 */
static char *dup_bounded(const char *src, size_t max_len)
{
    if (src == NULL) {
        return NULL;
    }

    /* Inspect at most max_len + 1 bytes, so an enormous argument is never
       walked to its end just to find out it is too long. */
    size_t len = length_bounded(src, max_len + 1);
    if (len > max_len) {
        return NULL; /* too long */
    }

    char *copy = malloc(len + 1); /* len <= max_len, so len + 1 cannot wrap */
    if (copy == NULL) {
        return NULL;
    }

    memcpy(copy, src, len);
    copy[len] = '\0';
    return copy;
}

int main(int argc, char *argv[])
{
    /* argv[0] is caller-controlled and may be NULL or empty when the process
       was started via execve directly. Always have a fallback. */
    const char *prog = (argc > 0 && argv[0] != NULL && argv[0][0] != '\0')
                           ? argv[0]
                           : "argsafe";

    /* Check argc before indexing argv -- argv[1] on a bare invocation is NULL,
       and handing that to strlen or printf is a crash at best. */
    if (argc != 3) {
        fprintf(stderr, "usage: %s <username> <repeat-count>\n", prog);
        fprintf(stderr, "  username:     1-%d chars from [A-Za-z0-9_-]\n",
                USERNAME_MAX);
        fprintf(stderr, "  repeat-count: 1-10\n");
        return EXIT_FAILURE;
    }

    /* +1 for the NUL terminator. sizeof is used at every use site below, so the
       buffer and its bound can never drift apart. */
    char username[USERNAME_MAX + 1];

    if (!copy_bounded(username, sizeof username, argv[1])) {
        fprintf(stderr, "%s: error: username exceeds %d characters\n",
                prog, USERNAME_MAX);
        return EXIT_FAILURE;
    }

    /* Validate after the copy: from here on we work only with the bounded,
       NUL-terminated local copy, never with argv[1] again. */
    if (!is_valid_username(username)) {
        fprintf(stderr,
                "%s: error: username must be 1-%d chars from [A-Za-z0-9_-]\n",
                prog, USERNAME_MAX);
        return EXIT_FAILURE;
    }

    long repeat = 0;
    if (!parse_long_in_range(argv[2], 1, 10, &repeat)) {
        fprintf(stderr, "%s: error: repeat-count must be an integer 1-10\n",
                prog);
        return EXIT_FAILURE;
    }

    /*
     * Compose a message in a fixed buffer. snprintf bounds the write; the
     * return value is still checked, because a caller-supplied component can
     * always turn out longer than the destination.
     *
     * Note that the user data is a printf *argument*, never the format string.
     * printf(username) would be a format string vulnerability -- a "%n" in the
     * argument could write to memory.
     */
    char greeting[USERNAME_MAX + 64];
    int written = snprintf(greeting, sizeof greeting, "Hello, %s!", username);
    if (written < 0 || (size_t)written >= sizeof greeting) {
        fprintf(stderr, "%s: error: greeting did not fit\n", prog);
        return EXIT_FAILURE;
    }

    for (long i = 0; i < repeat; i++) {
        puts(greeting);
    }

    /* The heap path, for comparison. */
    char *owned = dup_bounded(argv[1], ARG_HARD_MAX);
    if (owned == NULL) {
        fprintf(stderr, "%s: error: could not duplicate argument\n", prog);
        return EXIT_FAILURE;
    }
    printf("argument length: %zu\n", strlen(owned));
    free(owned);

    return EXIT_SUCCESS;
}
