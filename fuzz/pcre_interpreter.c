/* Deterministic bounded fuzz driver for the C/Rust bridge boundary. */
#include <assert.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void *cauce_pcre_compile(const uint8_t *, size_t, int);
extern void cauce_pcre_free(void *);
extern unsigned cauce_pcre_capture_count(const void *);
extern void *cauce_pcre_scratch_new(void);
extern void cauce_pcre_scratch_free(void *);
extern int cauce_pcre_match_scratch(void *, const void *, const uint8_t *, size_t, uint32_t *, size_t *);

static uint32_t next(uint32_t *state) {
    uint32_t value = *state;
    value ^= value << 13;
    value ^= value >> 17;
    value ^= value << 5;
    return *state = value;
}

int main(void) {
    void *scratch = cauce_pcre_scratch_new();
    if (scratch == NULL) abort();
    const char symbols[] = "abcABC012.*?^$+()|[]{}<>!:-\\/=";
    const char *seeds[] = {
        "(*NO_START_OPT)^(a+)+$", "(?<word>[a-c]+)\\k<word>",
        "(?<=ab)c", "^(?-i:a)(?i:b)$", "([^A-C]*?)()", "(?:a|aa)+$"
    };
    uint32_t state = 0x7d19a36bu;
    unsigned compiled = 0, limited = 0;
    for (unsigned attempt = 0; attempt < 100000; ++attempt) {
        uint8_t pattern[64], subject[260];
        size_t pattern_len = 1 + next(&state) % sizeof(pattern);
        size_t subject_len = next(&state) % sizeof(subject);
        for (size_t i = 0; i < pattern_len; ++i)
            pattern[i] = symbols[next(&state) % (sizeof(symbols) - 1)];
        for (size_t i = 0; i < subject_len; ++i)
            subject[i] = next(&state) % 3 == 0 ? next(&state) % 256 : 'a' + next(&state) % 3;
        if (attempt % 8 == 0) {
            const char *seed = seeds[(attempt / 8) % (sizeof(seeds) / sizeof(seeds[0]))];
            pattern_len = strlen(seed);
            memcpy(pattern, seed, pattern_len);
            if (attempt % 48 == 0) {
                memset(subject, 'a', sizeof(subject));
                subject[sizeof(subject) - 1] = '!';
                subject_len = sizeof(subject);
            }
        }
        void *code = cauce_pcre_compile(pattern, pattern_len, attempt % 2);
        if (code == NULL) continue;
        ++compiled;
        uint32_t steps = 16384;
        size_t ranges[34];
        for (size_t i = 0; i < 34; ++i) ranges[i] = SIZE_MAX;
        int status = cauce_pcre_match_scratch(scratch, code, subject, subject_len, &steps, ranges);
        assert(status >= -2 && status <= 1 && steps <= 16384);
        if (status == -2) ++limited;
        if (status == 1) {
            assert(ranges[0] != SIZE_MAX && cauce_pcre_capture_count(code) <= 16);
            for (size_t i = 0; i < 34; i += 2)
                assert(ranges[i] == SIZE_MAX || (ranges[i] <= ranges[i + 1] && ranges[i + 1] <= subject_len));
        }
        cauce_pcre_free(code);
    }
    cauce_pcre_scratch_free(scratch);
    assert(compiled > 1000 && limited > 0);
    printf("attempts=100000 compiled=%u resource_limits=%u\n", compiled, limited);
}
