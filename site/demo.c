/* The demo file the site's report is made from: a small program, compiled by scripts/site.sh. It is never run.
   It has a little of everything the report shows: code reached from the entry point and from an init array, a
   function table, constants in .rodata, a table in .data, a buffer in .bss, ASCII and UTF-16LE strings. */
#include <stdio.h>
#include <string.h>

static const char *const greetings[] = {"hello", "bonjour", "hola", "ciao", "hallo"};
/* UTF-16 text as plain 16-bit values, so the file builds with any compiler (no <uchar.h> needed) */
static const unsigned short title[] = {'p','r','o','s','e','c','t','o','r',' ','d','e','m','o',' ','f','i','l','e',0};
static int counts[8] = {1, 2, 3, 5, 8, 13, 21, 34};
static char buffer[4096];
static int ready;

__attribute__((constructor)) static void prepare(void) { ready = 1; }

static int add(int a, int b) { return a + b; }
static int mul(int a, int b) { return a * b; }
static int (*const ops[])(int, int) = {add, mul};

static unsigned checksum(const char *s) {
    unsigned h = 2166136261u;
    while (*s) h = (h ^ (unsigned char)*s++) * 16777619u;
    return h;
}

int main(int argc, char **argv) {
    const char *word = argc > 1 ? argv[1] : greetings[argc % 5];
    snprintf(buffer, sizeof buffer, "%s, %u", word, checksum(word));
    int total = 0;
    for (int i = 0; i < 8; i++) total = ops[i & 1](total, counts[i]);
    printf("%s (%d, %zu, ready %d, %zu)\n", buffer, total, strlen(word), ready, sizeof title);
    return 0;
}
