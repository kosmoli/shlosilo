#ifndef SHLOSILO_REVIEW_WRAP_H
#define SHLOSILO_REVIEW_WRAP_H

#include <stddef.h>
#include <string.h>

/* ForgeBox's 8x16 font at scale 1 fits 56 columns across the 480 px panel.
 * Forms keeps semantic review lines intact; the carrier only splits those
 * lines into physical rows after forms has chosen the semantic page span. */
#define REVIEW_WRAP_COLS 56u

/* Number of fixed-width chunks needed for one NUL-terminated semantic line. */
static inline unsigned review_wrap_count(const char *text, unsigned cols)
{
    size_t len;

    if (text == NULL || cols == 0u) {
        return 0u;
    }
    len = strlen(text);
    return (unsigned)(len / cols + ((len % cols) != 0u ? 1u : 0u));
}

/* Copy chunk `index` into `out` as a NUL-terminated string. Returns 0 for an
 * invalid index/width or an undersized output buffer; no bytes are written on
 * refusal. */
static inline int review_wrap_chunk(const char *text, unsigned cols,
                                    unsigned index, char *out, size_t out_cap)
{
    unsigned count;
    size_t start;
    size_t len;

    if (text == NULL || out == NULL || cols == 0u || out_cap == 0u) {
        return 0;
    }
    count = review_wrap_count(text, cols);
    if (index >= count) {
        return 0;
    }
    start = (size_t)index * (size_t)cols;
    len = strlen(text) - start;
    if (len > (size_t)cols) {
        len = (size_t)cols;
    }
    if (len >= out_cap) {
        return 0;
    }
    memcpy(out, text + start, len);
    out[len] = '\0';
    return 1;
}

#endif
