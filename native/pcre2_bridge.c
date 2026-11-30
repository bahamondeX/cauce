#include "pcre2.h"
#include <stdlib.h>

enum { CAUCE_CAPTURE_COUNT = 17 };

void *cauce_pcre_compile(const uint8_t *pattern, size_t length, int caseless) {
    pcre2_compile_context *ctx = pcre2_compile_context_create(NULL);
    if (ctx == NULL) return NULL;
    pcre2_set_max_pattern_length(ctx, 256);
    pcre2_set_max_pattern_compiled_length(ctx, 32 * 1024);
    pcre2_set_parens_nest_limit(ctx, 32);
    int error;
    size_t offset;
    uint32_t options = PCRE2_AUTO_CALLOUT | PCRE2_NEVER_UTF | PCRE2_NEVER_UCP;
    if (caseless) options |= PCRE2_CASELESS;
    pcre2_code *code = pcre2_compile(pattern, length, options, &error, &offset, ctx);
    pcre2_compile_context_free(ctx);
    if (code != NULL) {
        uint32_t groups;
        if (pcre2_pattern_info(code, PCRE2_INFO_CAPTURECOUNT, &groups) != 0 ||
            groups >= CAUCE_CAPTURE_COUNT) {
            pcre2_code_free(code);
            return NULL;
        }
    }
    return code;
}

void cauce_pcre_free(void *code) {
    pcre2_code_free(code);
}

unsigned cauce_pcre_capture_count(const void *code) {
    uint32_t groups = 0;
    pcre2_pattern_info(code, PCRE2_INFO_CAPTURECOUNT, &groups);
    return groups;
}

const uint8_t *cauce_pcre_name(const void *code, unsigned index, unsigned *group) {
    uint32_t count, width;
    PCRE2_SPTR names;
    if (pcre2_pattern_info(code, PCRE2_INFO_NAMECOUNT, &count) != 0 || index >= count ||
        pcre2_pattern_info(code, PCRE2_INFO_NAMEENTRYSIZE, &width) != 0 ||
        pcre2_pattern_info(code, PCRE2_INFO_NAMETABLE, &names) != 0) return NULL;
    names += index * width;
    *group = (unsigned)names[0] * 256 + names[1];
    return names + 2;
}

static int tick(pcre2_callout_block *event, void *state) {
    (void)event;
    uint32_t *steps = state;
    if (*steps == 0) return PCRE2_ERROR_CALLOUT;
    --*steps;
    return 0;
}

struct cauce_pcre_scratch {
    pcre2_match_context *context;
    pcre2_match_data *data;
};

void cauce_pcre_scratch_free(void *opaque) {
    struct cauce_pcre_scratch *scratch = opaque;
    if (scratch == NULL) return;
    pcre2_match_data_free(scratch->data);
    pcre2_match_context_free(scratch->context);
    free(scratch);
}

void *cauce_pcre_scratch_new(void) {
    struct cauce_pcre_scratch *scratch = malloc(sizeof(*scratch));
    if (scratch == NULL) return NULL;
    scratch->context = pcre2_match_context_create(NULL);
    scratch->data = pcre2_match_data_create(CAUCE_CAPTURE_COUNT, NULL);
    if (scratch->context == NULL || scratch->data == NULL) {
        cauce_pcre_scratch_free(scratch);
        return NULL;
    }
    pcre2_set_match_limit(scratch->context, 8192);
    pcre2_set_depth_limit(scratch->context, 96);
    pcre2_set_heap_limit(scratch->context, 128);
    return scratch;
}

int cauce_pcre_match_scratch(void *opaque, const void *code, const uint8_t *subject,
                             size_t length, uint32_t *steps, size_t *ranges) {
    struct cauce_pcre_scratch *scratch = opaque;
    pcre2_set_callout(scratch->context, tick, steps);
    int result = pcre2_match(code, subject, length, 0, PCRE2_NO_JIT, scratch->data,
                             scratch->context);
    pcre2_set_callout(scratch->context, NULL, NULL);
    if (result > 0) {
        const size_t *matched = pcre2_get_ovector_pointer(scratch->data);
        for (int i = 0; i < result * 2; i++) ranges[i] = matched[i];
        return 1;
    }
    if (result == PCRE2_ERROR_NOMATCH) return 0;
    if (result == PCRE2_ERROR_CALLOUT || result == PCRE2_ERROR_MATCHLIMIT ||
        result == PCRE2_ERROR_DEPTHLIMIT || result == PCRE2_ERROR_HEAPLIMIT) return -2;
    return -1;
}
