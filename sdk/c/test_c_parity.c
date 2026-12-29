/*
 * Direct C11 shared parity runner for libcipherrep_ffi.
 *
 * Parses tests/sdk-parity/vectors.json directly in C11 (zero third-party
 * dependencies), executes every shared typed-operation vector against the
 * portable C ABI, and cross-checks all 5 legacy non-_ex functions against
 * their *_ex counterparts on every compatible case.
 *
 * Designed to compile cleanly with:
 *   gcc -std=c11 -Wall -Wextra -Werror
 * and run leak-free under AddressSanitizer and UndefinedBehaviorSanitizer.
 */

#include "cipherrep.h"

#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ---- Fatal diagnostic helpers ----------------------------------------- */

static void die_msg(const char *case_id, const char *msg) {
    fprintf(stderr, "FAIL [%s]: %s\n", case_id ? case_id : "runner", msg);
    exit(1);
}

static void *xmalloc(size_t size) {
    if (size == 0) {
        return NULL;
    }
    void *p = malloc(size);
    if (p == NULL) {
        die_msg(NULL, "out of memory");
    }
    return p;
}

static void *xcalloc(size_t count, size_t elem_size) {
    if (count == 0 || elem_size == 0) {
        return NULL;
    }
    void *p = calloc(count, elem_size);
    if (p == NULL) {
        die_msg(NULL, "out of memory");
    }
    return p;
}

static void *xrealloc(void *ptr, size_t size) {
    void *p = realloc(ptr, size);
    if (p == NULL && size != 0) {
        die_msg(NULL, "out of memory");
    }
    return p;
}

/* ---- Minimal strict recursive-descent JSON parser (C11) --------------- */

typedef enum {
    JSON_NULL,
    JSON_BOOL,
    JSON_INT,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} JsonType;

typedef struct JsonValue JsonValue;

typedef struct {
    char *key;
    size_t key_len;
    JsonValue *val;
} JsonMember;

struct JsonValue {
    JsonType type;
    const char *raw_start;
    size_t raw_len;
    union {
        bool boolean;
        int64_t integer;
        struct {
            char *data;
            size_t len;
        } str;
        struct {
            JsonValue **items;
            size_t len;
        } arr;
        struct {
            JsonMember *members;
            size_t len;
        } obj;
    } u;
};

typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    int depth;
} JsonParser;

#define JSON_MAX_DEPTH 64

static void json_free(JsonValue *v) {
    if (v == NULL) {
        return;
    }
    switch (v->type) {
    case JSON_STRING:
        free(v->u.str.data);
        break;
    case JSON_ARRAY:
        for (size_t i = 0; i < v->u.arr.len; i++) {
            json_free(v->u.arr.items[i]);
        }
        free(v->u.arr.items);
        break;
    case JSON_OBJECT:
        for (size_t i = 0; i < v->u.obj.len; i++) {
            free(v->u.obj.members[i].key);
            json_free(v->u.obj.members[i].val);
        }
        free(v->u.obj.members);
        break;
    case JSON_NULL:
    case JSON_BOOL:
    case JSON_INT:
        break;
    }
    free(v);
}

static void json_skip_ws(JsonParser *p) {
    while (p->pos < p->len) {
        char c = p->src[p->pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            p->pos++;
        } else {
            break;
        }
    }
}

static void strbuf_push(char **buf, size_t *len, size_t *cap, char ch) {
    if (*len + 2 > *cap) {
        size_t next = (*cap == 0) ? 32 : (*cap * 2);
        *buf = (char *)xrealloc(*buf, next);
        *cap = next;
    }
    (*buf)[(*len)++] = ch;
    (*buf)[*len] = '\0';
}

static int parse_hex4(JsonParser *p, uint32_t *out) {
    if (p->pos + 4 > p->len) {
        return -1;
    }
    uint32_t val = 0;
    for (int i = 0; i < 4; i++) {
        char c = p->src[p->pos++];
        val <<= 4;
        if (c >= '0' && c <= '9') {
            val |= (uint32_t)(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            val |= (uint32_t)(10 + c - 'a');
        } else if (c >= 'A' && c <= 'F') {
            val |= (uint32_t)(10 + c - 'A');
        } else {
            return -1;
        }
    }
    *out = val;
    return 0;
}

static void emit_utf8(char **buf, size_t *len, size_t *cap, uint32_t cp) {
    if (cp <= 0x7Fu) {
        strbuf_push(buf, len, cap, (char)cp);
    } else if (cp <= 0x7FFu) {
        strbuf_push(buf, len, cap, (char)(0xC0u | (cp >> 6)));
        strbuf_push(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
        strbuf_push(buf, len, cap, (char)(0xE0u | (cp >> 12)));
        strbuf_push(buf, len, cap, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        strbuf_push(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    } else {
        strbuf_push(buf, len, cap, (char)(0xF0u | (cp >> 18)));
        strbuf_push(buf, len, cap, (char)(0x80u | ((cp >> 12) & 0x3Fu)));
        strbuf_push(buf, len, cap, (char)(0x80u | ((cp >> 6) & 0x3Fu)));
        strbuf_push(buf, len, cap, (char)(0x80u | (cp & 0x3Fu)));
    }
}

static char *parse_string_raw(JsonParser *p, size_t *out_len) {
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        die_msg("json", "expected '\"'");
    }
    p->pos++;
    char *buf = (char *)xmalloc(16);
    size_t len = 0;
    size_t cap = 16;
    buf[0] = '\0';

    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            *out_len = len;
            return buf;
        }
        if (c < 0x20u) {
            free(buf);
            die_msg("json", "unescaped control character in string");
        }
        if (c != '\\') {
            strbuf_push(&buf, &len, &cap, (char)c);
            continue;
        }
        if (p->pos >= p->len) {
            free(buf);
            die_msg("json", "unterminated escape in string");
        }
        char esc = p->src[p->pos++];
        switch (esc) {
        case '"':  strbuf_push(&buf, &len, &cap, '"');  break;
        case '\\': strbuf_push(&buf, &len, &cap, '\\'); break;
        case '/':  strbuf_push(&buf, &len, &cap, '/');  break;
        case 'b':  strbuf_push(&buf, &len, &cap, '\b'); break;
        case 'f':  strbuf_push(&buf, &len, &cap, '\f'); break;
        case 'n':  strbuf_push(&buf, &len, &cap, '\n'); break;
        case 'r':  strbuf_push(&buf, &len, &cap, '\r'); break;
        case 't':  strbuf_push(&buf, &len, &cap, '\t'); break;
        case 'u': {
            uint32_t hi = 0;
            if (parse_hex4(p, &hi) != 0) {
                free(buf);
                die_msg("json", "invalid \\uXXXX escape");
            }
            if (hi >= 0xD800u && hi <= 0xDBFFu) {
                if (p->pos + 2 > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1] != 'u') {
                    free(buf);
                    die_msg("json", "lone high surrogate in string");
                }
                p->pos += 2;
                uint32_t lo = 0;
                if (parse_hex4(p, &lo) != 0 || lo < 0xDC00u || lo > 0xDFFFu) {
                    free(buf);
                    die_msg("json", "invalid low surrogate in string");
                }
                uint32_t cp = 0x10000u + (((hi - 0xD800u) << 10) | (lo - 0xDC00u));
                emit_utf8(&buf, &len, &cap, cp);
            } else if (hi >= 0xDC00u && hi <= 0xDFFFu) {
                free(buf);
                die_msg("json", "lone low surrogate in string");
            } else {
                emit_utf8(&buf, &len, &cap, hi);
            }
            break;
        }
        default:
            free(buf);
            die_msg("json", "unknown escape in string");
        }
    }
    free(buf);
    die_msg("json", "unterminated JSON string");
    return NULL;
}

static JsonValue *parse_value(JsonParser *p);

static JsonValue *parse_array(JsonParser *p) {
    if (++p->depth > JSON_MAX_DEPTH) {
        die_msg("json", "JSON nesting depth exceeded");
    }
    size_t start = p->pos;
    p->pos++; /* '[' */
    JsonValue **items = NULL;
    size_t len = 0;
    size_t cap = 0;

    json_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
    } else {
        for (;;) {
            JsonValue *item = parse_value(p);
            if (len == cap) {
                size_t next = (cap == 0) ? 8 : (cap * 2);
                items = (JsonValue **)xrealloc(items, next * sizeof(JsonValue *));
                cap = next;
            }
            items[len++] = item;
            json_skip_ws(p);
            if (p->pos < p->len && p->src[p->pos] == ',') {
                p->pos++;
                continue;
            }
            if (p->pos < p->len && p->src[p->pos] == ']') {
                p->pos++;
                break;
            }
            die_msg("json", "expected ',' or ']' in array");
        }
    }
    p->depth--;

    JsonValue *v = (JsonValue *)xcalloc(1, sizeof(JsonValue));
    v->type = JSON_ARRAY;
    v->raw_start = p->src + start;
    v->raw_len = p->pos - start;
    v->u.arr.items = items;
    v->u.arr.len = len;
    return v;
}

static JsonValue *parse_object(JsonParser *p) {
    if (++p->depth > JSON_MAX_DEPTH) {
        die_msg("json", "JSON nesting depth exceeded");
    }
    size_t start = p->pos;
    p->pos++; /* '{' */
    JsonMember *members = NULL;
    size_t len = 0;
    size_t cap = 0;

    json_skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
    } else {
        for (;;) {
            json_skip_ws(p);
            size_t key_len = 0;
            char *key = parse_string_raw(p, &key_len);
            for (size_t i = 0; i < len; i++) {
                if (members[i].key_len == key_len && memcmp(members[i].key, key, key_len) == 0) {
                    free(key);
                    die_msg("json", "duplicate key in JSON object");
                }
            }
            json_skip_ws(p);
            if (p->pos >= p->len || p->src[p->pos] != ':') {
                free(key);
                die_msg("json", "expected ':' in object");
            }
            p->pos++;
            JsonValue *val = parse_value(p);
            if (len == cap) {
                size_t next = (cap == 0) ? 8 : (cap * 2);
                members = (JsonMember *)xrealloc(members, next * sizeof(JsonMember));
                cap = next;
            }
            members[len].key = key;
            members[len].key_len = key_len;
            members[len].val = val;
            len++;

            json_skip_ws(p);
            if (p->pos < p->len && p->src[p->pos] == ',') {
                p->pos++;
                continue;
            }
            if (p->pos < p->len && p->src[p->pos] == '}') {
                p->pos++;
                break;
            }
            die_msg("json", "expected ',' or '}' in object");
        }
    }
    p->depth--;

    JsonValue *v = (JsonValue *)xcalloc(1, sizeof(JsonValue));
    v->type = JSON_OBJECT;
    v->raw_start = p->src + start;
    v->raw_len = p->pos - start;
    v->u.obj.members = members;
    v->u.obj.len = len;
    return v;
}

static JsonValue *parse_int(JsonParser *p) {
    size_t start = p->pos;
    bool neg = false;
    if (p->pos < p->len && p->src[p->pos] == '-') {
        neg = true;
        p->pos++;
    }
    if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
        die_msg("json", "expected digit in integer");
    }
    if (p->src[p->pos] == '0' && p->pos + 1 < p->len &&
        p->src[p->pos + 1] >= '0' && p->src[p->pos + 1] <= '9') {
        die_msg("json", "leading zero in integer");
    }
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    uint64_t acc = 0;
    while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
        uint64_t d = (uint64_t)(p->src[p->pos++] - '0');
        if (acc > (limit - d) / 10u) {
            die_msg("json", "integer out of int64_t range");
        }
        acc = acc * 10u + d;
    }
    if (p->pos < p->len && (p->src[p->pos] == '.' || p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        die_msg("json", "unexpected float literal in vectors.json");
    }
    int64_t result;
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1u) {
            result = INT64_MIN;
        } else {
            result = -(int64_t)acc;
        }
    } else {
        result = (int64_t)acc;
    }

    JsonValue *v = (JsonValue *)xcalloc(1, sizeof(JsonValue));
    v->type = JSON_INT;
    v->raw_start = p->src + start;
    v->raw_len = p->pos - start;
    v->u.integer = result;
    return v;
}

static JsonValue *parse_value(JsonParser *p) {
    json_skip_ws(p);
    if (p->pos >= p->len) {
        die_msg("json", "unexpected end of JSON input");
    }
    size_t start = p->pos;
    char c = p->src[p->pos];
    if (c == '{') {
        return parse_object(p);
    }
    if (c == '[') {
        return parse_array(p);
    }
    if (c == '"') {
        size_t slen = 0;
        char *s = parse_string_raw(p, &slen);
        JsonValue *v = (JsonValue *)xcalloc(1, sizeof(JsonValue));
        v->type = JSON_STRING;
        v->raw_start = p->src + start;
        v->raw_len = p->pos - start;
        v->u.str.data = s;
        v->u.str.len = slen;
        return v;
    }
    if (c == 't' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "true", 4) == 0) {
        p->pos += 4;
        JsonValue *v = (JsonValue *)xcalloc(1, sizeof(JsonValue));
        v->type = JSON_BOOL;
        v->raw_start = p->src + start;
        v->raw_len = 4;
        v->u.boolean = true;
        return v;
    }
    if (c == 'f' && p->pos + 5 <= p->len && memcmp(p->src + p->pos, "false", 5) == 0) {
        p->pos += 5;
        JsonValue *v = (JsonValue *)xcalloc(1, sizeof(JsonValue));
        v->type = JSON_BOOL;
        v->raw_start = p->src + start;
        v->raw_len = 5;
        v->u.boolean = false;
        return v;
    }
    if (c == 'n' && p->pos + 4 <= p->len && memcmp(p->src + p->pos, "null", 4) == 0) {
        p->pos += 4;
        JsonValue *v = (JsonValue *)xcalloc(1, sizeof(JsonValue));
        v->type = JSON_NULL;
        v->raw_start = p->src + start;
        v->raw_len = 4;
        return v;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return parse_int(p);
    }
    die_msg("json", "unexpected token in JSON");
    return NULL;
}

static JsonValue *parse_json_doc(const char *src, size_t len) {
    JsonParser p = {.src = src, .len = len, .pos = 0, .depth = 0};
    JsonValue *root = parse_value(&p);
    json_skip_ws(&p);
    if (p.pos != p.len) {
        json_free(root);
        die_msg("json", "trailing data after JSON document");
    }
    return root;
}

/* ---- Strict JSON accessors & member checks ---------------------------- */

static const JsonValue *obj_get(const JsonValue *obj, const char *key) {
    if (obj == NULL || obj->type != JSON_OBJECT) {
        return NULL;
    }
    size_t klen = strlen(key);
    for (size_t i = 0; i < obj->u.obj.len; i++) {
        if (obj->u.obj.members[i].key_len == klen &&
            memcmp(obj->u.obj.members[i].key, key, klen) == 0) {
            return obj->u.obj.members[i].val;
        }
    }
    return NULL;
}

static void check_members(const JsonValue *obj, const char *const *allowed, size_t n_allowed,
                          const char *ctx) {
    if (obj == NULL || obj->type != JSON_OBJECT) {
        die_msg(ctx, "expected JSON object");
    }
    for (size_t i = 0; i < obj->u.obj.len; i++) {
        const char *k = obj->u.obj.members[i].key;
        size_t klen = obj->u.obj.members[i].key_len;
        bool ok = false;
        for (size_t j = 0; j < n_allowed; j++) {
            if (strlen(allowed[j]) == klen && memcmp(allowed[j], k, klen) == 0) {
                ok = true;
                break;
            }
        }
        if (!ok) {
            fprintf(stderr, "FAIL [%s]: unknown JSON member '%.*s'\n", ctx, (int)klen, k);
            exit(1);
        }
    }
}

static const JsonValue *req_field(const JsonValue *obj, const char *key, JsonType want,
                                  const char *ctx) {
    const JsonValue *v = obj_get(obj, key);
    if (v == NULL || v->type != want) {
        fprintf(stderr, "FAIL [%s]: missing or wrong-type member '%s'\n", ctx, key);
        exit(1);
    }
    return v;
}

static const char *req_cstr(const JsonValue *obj, const char *key, const char *ctx) {
    const JsonValue *v = req_field(obj, key, JSON_STRING, ctx);
    if (memchr(v->u.str.data, '\0', v->u.str.len) != NULL) {
        fprintf(stderr, "FAIL [%s]: unexpected embedded NUL in '%s'\n", ctx, key);
        exit(1);
    }
    return v->u.str.data;
}

static cr_str_t req_cr_str(const JsonValue *obj, const char *key, const char *ctx) {
    const JsonValue *v = req_field(obj, key, JSON_STRING, ctx);
    cr_str_t out = {.data = (const uint8_t *)v->u.str.data, .len = v->u.str.len};
    return out;
}

static int64_t req_int(const JsonValue *obj, const char *key, const char *ctx) {
    return req_field(obj, key, JSON_INT, ctx)->u.integer;
}

static bool req_bool(const JsonValue *obj, const char *key, const char *ctx) {
    return req_field(obj, key, JSON_BOOL, ctx)->u.boolean;
}

static const char **alloc_cstr_array(const JsonValue *arr, size_t *out_len, const char *ctx) {
    if (arr == NULL || arr->type != JSON_ARRAY) {
        die_msg(ctx, "expected JSON array of strings");
    }
    *out_len = arr->u.arr.len;
    const char **out = (const char **)xcalloc(arr->u.arr.len, sizeof(const char *));
    for (size_t i = 0; i < arr->u.arr.len; i++) {
        const JsonValue *item = arr->u.arr.items[i];
        if (item->type != JSON_STRING) {
            die_msg(ctx, "expected string element in array");
        }
        if (memchr(item->u.str.data, '\0', item->u.str.len) != NULL) {
            die_msg(ctx, "unexpected embedded NUL in string array element");
        }
        out[i] = item->u.str.data;
    }
    return out;
}

static cr_str_t *alloc_cr_str_array(const JsonValue *arr, size_t *out_len, const char *ctx) {
    if (arr == NULL || arr->type != JSON_ARRAY) {
        die_msg(ctx, "expected JSON array of strings");
    }
    *out_len = arr->u.arr.len;
    cr_str_t *out = (cr_str_t *)xcalloc(arr->u.arr.len, sizeof(cr_str_t));
    for (size_t i = 0; i < arr->u.arr.len; i++) {
        const JsonValue *item = arr->u.arr.items[i];
        if (item->type != JSON_STRING) {
            die_msg(ctx, "expected string element in array");
        }
        out[i].data = (const uint8_t *)item->u.str.data;
        out[i].len = item->u.str.len;
    }
    return out;
}

static int64_t *alloc_int_array(const JsonValue *arr, size_t *out_len, const char *ctx) {
    if (arr == NULL || arr->type != JSON_ARRAY) {
        die_msg(ctx, "expected JSON array of integers");
    }
    *out_len = arr->u.arr.len;
    int64_t *out = (int64_t *)xcalloc(arr->u.arr.len, sizeof(int64_t));
    for (size_t i = 0; i < arr->u.arr.len; i++) {
        const JsonValue *item = arr->u.arr.items[i];
        if (item->type != JSON_INT) {
            die_msg(ctx, "expected integer element in array");
        }
        out[i] = item->u.integer;
    }
    return out;
}

/* ---- C ABI string getter helpers -------------------------------------- */

typedef int32_t (*policy_str_getter_fn)(const cr_policy_t *, char *, size_t, size_t *);

static char *read_policy_str(const cr_policy_t *policy, policy_str_getter_fn fn, const char *ctx) {
    size_t needed = 0;
    int32_t rc = fn(policy, NULL, 0, &needed);
    if (rc != CR_ERR_BUFFER_TOO_SMALL || needed == 0) {
        die_msg(ctx, "policy string probe failed");
    }
    char *buf = (char *)xmalloc(needed);
    size_t written = 0;
    rc = fn(policy, buf, needed, &written);
    if (rc != CR_OK || written + 1 != needed || buf[written] != '\0') {
        free(buf);
        die_msg(ctx, "policy string copy failed");
    }
    return buf;
}

static char *read_policy_suite(const cr_policy_t *policy, size_t idx, const char *ctx) {
    size_t needed = 0;
    int32_t rc = cr_policy_allowed_suite(policy, idx, NULL, 0, &needed);
    if (rc != CR_ERR_BUFFER_TOO_SMALL || needed == 0) {
        die_msg(ctx, "policy allowed_suite probe failed");
    }
    char *buf = (char *)xmalloc(needed);
    size_t written = 0;
    rc = cr_policy_allowed_suite(policy, idx, buf, needed, &written);
    if (rc != CR_OK || written + 1 != needed || buf[written] != '\0') {
        free(buf);
        die_msg(ctx, "policy allowed_suite copy failed");
    }
    return buf;
}

/* ---- Assertion helpers ------------------------------------------------ */

static void assert_str_eq(const char *actual, const char *expected, const char *field,
                          const char *case_id) {
    if (actual == NULL || strcmp(actual, expected) != 0) {
        fprintf(stderr, "FAIL [%s]: %s mismatch: got '%s', want '%s'\n",
                case_id, field, actual ? actual : "(null)", expected);
        exit(1);
    }
}

static void assert_reason_matches(int32_t actual_reason, const JsonValue *expect,
                                  const char *case_id) {
    const JsonValue *want = obj_get(expect, "reason");
    if (want == NULL) {
        die_msg(case_id, "expect missing 'reason'");
    }
    if (want->type == JSON_NULL) {
        if (actual_reason != 0) {
            fprintf(stderr, "FAIL [%s]: expected null reason, got %s\n",
                    case_id, cr_error_code_str(actual_reason));
            exit(1);
        }
    } else if (want->type == JSON_STRING) {
        if (actual_reason == 0) {
            fprintf(stderr, "FAIL [%s]: expected reason '%s', got 0\n",
                    case_id, want->u.str.data);
            exit(1);
        }
        assert_str_eq(cr_error_code_str(actual_reason), want->u.str.data, "reason", case_id);
    } else {
        die_msg(case_id, "expect.reason must be null or string");
    }
}

static void assert_opt_buf_matches(cr_buffer_t buf, const JsonValue *expect, const char *field,
                                   const char *case_id) {
    const JsonValue *want = obj_get(expect, field);
    if (want == NULL) {
        fprintf(stderr, "FAIL [%s]: expect missing '%s'\n", case_id, field);
        exit(1);
    }
    if (want->type == JSON_NULL) {
        if (buf.data != NULL || buf.len != 0) {
            fprintf(stderr, "FAIL [%s]: expected null %s, got '%.*s'\n",
                    case_id, field, (int)buf.len, (const char *)buf.data);
            exit(1);
        }
    } else if (want->type == JSON_STRING) {
        if (buf.data == NULL || buf.len != want->u.str.len ||
            memcmp(buf.data, want->u.str.data, buf.len) != 0 || buf.data[buf.len] != '\0') {
            fprintf(stderr, "FAIL [%s]: %s mismatch: got '%s', want '%s'\n",
                    case_id, field, buf.data ? (const char *)buf.data : "(null)", want->u.str.data);
            exit(1);
        }
    } else {
        fprintf(stderr, "FAIL [%s]: expect.%s must be null or string\n", case_id, field);
        exit(1);
    }
}

static void check_error_expect(const JsonValue *expect, int32_t rc, const char *op,
                               const char *case_id) {
    static const char *const ERR_KEYS[] = {"error", "blockedBy"};
    check_members(expect, ERR_KEYS, sizeof(ERR_KEYS) / sizeof(ERR_KEYS[0]), case_id);
    const char *want_err = req_cstr(expect, "error", case_id);
    if (rc == CR_OK) {
        fprintf(stderr, "FAIL [%s]: expected error '%s', got CR_OK\n", case_id, want_err);
        exit(1);
    }
    assert_str_eq(cr_error_code_str(rc), want_err, "error", case_id);

    const JsonValue *blocked = obj_get(expect, "blockedBy");
    if (blocked != NULL) {
        if (rc != CR_ERR_CAPABILITY_UNAVAILABLE) {
            die_msg(case_id, "blockedBy only valid on CAPABILITY_UNAVAILABLE");
        }
        if (blocked->type != JSON_ARRAY) {
            die_msg(case_id, "blockedBy must be array");
        }
        if (strcmp(op, "verify_presentation") == 0 || strcmp(op, "validate_credential") == 0) {
            if (blocked->u.arr.len != 2 ||
                blocked->u.arr.items[0]->type != JSON_STRING ||
                strcmp(blocked->u.arr.items[0]->u.str.data, "D3") != 0 ||
                blocked->u.arr.items[1]->type != JSON_STRING ||
                strcmp(blocked->u.arr.items[1]->u.str.data, "D4") != 0) {
                die_msg(case_id, "unexpected blockedBy for D3/D4 operation");
            }
        } else if (strcmp(op, "lifecycle_apply_event") == 0 ||
                   strcmp(op, "lifecycle_replay") == 0 ||
                   strcmp(op, "evaluate_pipeline") == 0) {
            if (blocked->u.arr.len != 1 ||
                blocked->u.arr.items[0]->type != JSON_STRING ||
                strcmp(blocked->u.arr.items[0]->u.str.data, "B15") != 0) {
                die_msg(case_id, "unexpected blockedBy for B15 lifecycle operation");
            }
        } else {
            die_msg(case_id, "unexpected blockedBy on non-blocked operation");
        }
    }
}

static void assert_checks_passed(uint32_t bits, const JsonValue *expect, const char *case_id) {
    static const struct {
        uint32_t bit;
        const char *label;
    } CHECK_TABLE[] = {
        {CR_CHECK_VERSION_GATE, "version_gate"},
        {CR_CHECK_POLICY_BINDING, "policy_binding"},
        {CR_CHECK_FRESHNESS, "freshness"},
        {CR_CHECK_LIFECYCLE, "lifecycle"},
        {CR_CHECK_MOCK_R0, "mock_r0_arithmetic"},
    };
    const uint32_t known_mask = CR_CHECK_VERSION_GATE | CR_CHECK_POLICY_BINDING |
                                CR_CHECK_FRESHNESS | CR_CHECK_LIFECYCLE | CR_CHECK_MOCK_R0;
    if ((bits & ~known_mask) != 0u) {
        fprintf(stderr, "FAIL [%s]: unknown checks_passed bits 0x%x\n", case_id, bits);
        exit(1);
    }
    const JsonValue *want = req_field(expect, "checksPassed", JSON_ARRAY, case_id);
    const char *actual[5];
    size_t n_actual = 0;
    for (size_t i = 0; i < sizeof(CHECK_TABLE) / sizeof(CHECK_TABLE[0]); i++) {
        if ((bits & CHECK_TABLE[i].bit) != 0u) {
            actual[n_actual++] = CHECK_TABLE[i].label;
        }
    }
    if (n_actual != want->u.arr.len) {
        fprintf(stderr, "FAIL [%s]: checksPassed length mismatch: got %zu, want %zu\n",
                case_id, n_actual, want->u.arr.len);
        exit(1);
    }
    for (size_t i = 0; i < n_actual; i++) {
        const JsonValue *item = want->u.arr.items[i];
        if (item->type != JSON_STRING || strcmp(actual[i], item->u.str.data) != 0) {
            fprintf(stderr, "FAIL [%s]: checksPassed[%zu] mismatch: got '%s'\n",
                    case_id, i, actual[i]);
            exit(1);
        }
    }
}

static cr_verification_detail_t poisoned_detail(void) {
    cr_verification_detail_t d;
    memset(&d, 0xAA, sizeof(d));
    d.struct_size = sizeof(d);
    return d;
}

static cr_verification_result_t poisoned_result(void) {
    cr_verification_result_t r;
    memset(&r, 0xAA, sizeof(r));
    r.struct_size = sizeof(r);
    return r;
}

static void verify_dual_verdict(const JsonValue *expect, const cr_policy_t *policy,
                                int32_t rc_ex, const cr_verification_detail_t *detail,
                                int32_t rc_legacy, const cr_verification_result_t *legacy,
                                const char *op, const char *case_id) {
    if (rc_ex != rc_legacy) {
        fprintf(stderr, "FAIL [%s]: _ex rc (%d) != legacy rc (%d)\n", case_id, rc_ex, rc_legacy);
        exit(1);
    }
    if (obj_get(expect, "error") != NULL) {
        check_error_expect(expect, rc_ex, op, case_id);
        if (detail->status != 0 || detail->reason != 0 || detail->checks_passed != 0 ||
            detail->mock || detail->reserved[0] != 0 || detail->reserved[1] != 0) {
            die_msg(case_id, "detail struct not zero-cleared on error");
        }
        if (legacy->status != 0 || legacy->reason != 0 || legacy->mock) {
            die_msg(case_id, "legacy result struct not zero-cleared on error");
        }
        return;
    }

    static const char *const VERDICT_KEYS[] = {"status", "reason", "checksPassed", "policyId"};
    check_members(expect, VERDICT_KEYS, sizeof(VERDICT_KEYS) / sizeof(VERDICT_KEYS[0]), case_id);
    if (rc_ex != CR_OK) {
        fprintf(stderr, "FAIL [%s]: expected CR_OK, got %s (%d)\n",
                case_id, cr_error_code_str(rc_ex), rc_ex);
        exit(1);
    }
    if (!detail->mock || !legacy->mock) {
        die_msg(case_id, "noncryptographic verdict must set mock=true");
    }
    if (detail->reserved[0] != 0 || detail->reserved[1] != 0) {
        die_msg(case_id, "detail.reserved must be zeroed");
    }
    if (detail->status != legacy->status || detail->reason != legacy->reason) {
        fprintf(stderr, "FAIL [%s]: _ex (%d/%d) != legacy (%d/%d)\n",
                case_id, detail->status, detail->reason, legacy->status, legacy->reason);
        exit(1);
    }
    if (strcmp(op, "evaluate_pipeline") == 0 && detail->status == CR_STATUS_VALID) {
        die_msg(case_id, "evaluate_pipeline must never emit CR_STATUS_VALID");
    }
    assert_str_eq(cr_status_str(detail->status), req_cstr(expect, "status", case_id), "status", case_id);
    assert_reason_matches(detail->reason, expect, case_id);
    assert_checks_passed(detail->checks_passed, expect, case_id);

    const JsonValue *want_pid = obj_get(expect, "policyId");
    if (want_pid == NULL) {
        die_msg(case_id, "expect missing policyId");
    }
    if (policy == NULL) {
        if (want_pid->type != JSON_NULL) {
            die_msg(case_id, "expected null policyId for policy-free operation");
        }
    } else {
        if (want_pid->type != JSON_STRING) {
            die_msg(case_id, "expected string policyId for policy-bound operation");
        }
        char *got_pid = read_policy_str(policy, cr_policy_id, case_id);
        assert_str_eq(got_pid, want_pid->u.str.data, "policyId", case_id);
        free(got_pid);
    }
}

/* ---- Client builder --------------------------------------------------- */

static cr_client_t *make_case_client(const JsonValue *cfg_json, const char *case_id) {
    static const char *const CLIENT_KEYS[] = {
        "supportedMajor", "knownCriticalFields", "capabilities", "maxInputBytes", "maxListLength"
    };
    check_members(cfg_json, CLIENT_KEYS, sizeof(CLIENT_KEYS) / sizeof(CLIENT_KEYS[0]), case_id);

    size_t known_len = 0;
    const char **known = alloc_cstr_array(
        req_field(cfg_json, "knownCriticalFields", JSON_ARRAY, case_id), &known_len, case_id);
    size_t caps_len = 0;
    const char **caps = alloc_cstr_array(
        req_field(cfg_json, "capabilities", JSON_ARRAY, case_id), &caps_len, case_id);

    cr_init_config_t cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = req_int(cfg_json, "supportedMajor", case_id),
        .max_input_bytes = req_int(cfg_json, "maxInputBytes", case_id),
        .max_list_length = req_int(cfg_json, "maxListLength", case_id),
        .known_critical_fields = known,
        .known_critical_count = known_len,
        .capabilities = caps,
        .capabilities_count = caps_len,
    };
    cr_client_t *client = NULL;
    int32_t rc = cr_init(&cfg, &client);
    free(known);
    free(caps);
    if (rc != CR_OK || client == NULL) {
        fprintf(stderr, "FAIL [%s]: cr_init failed with %s (%d)\n",
                case_id, cr_error_code_str(rc), rc);
        exit(1);
    }
    return client;
}

/* ---- Per-operation executors ------------------------------------------ */

static void run_case(const cr_client_t *handle, const cr_policy_t *policy, const char *op,
                     const JsonValue *input, const JsonValue *expect, const char *case_id,
                     size_t *non_ex_checks) {
    if (strcmp(op, "negotiate_version") == 0) {
        static const char *const KEYS[] = {"major", "minor", "criticalFields"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        int64_t major = req_int(input, "major", case_id);
        int64_t minor = req_int(input, "minor", case_id);
        size_t crit_len = 0;
        const char **crit = alloc_cstr_array(
            req_field(input, "criticalFields", JSON_ARRAY, case_id), &crit_len, case_id);

        cr_verification_detail_t detail = poisoned_detail();
        int32_t rc_ex = cr_negotiate_version_ex(handle, major, minor, crit, crit_len, &detail);
        cr_verification_result_t legacy = poisoned_result();
        int32_t rc_legacy = cr_negotiate_version(handle, major, minor, crit, crit_len, &legacy);
        free(crit);

        (*non_ex_checks)++;
        verify_dual_verdict(expect, NULL, rc_ex, &detail, rc_legacy, &legacy, op, case_id);
        return;
    }

    if (strcmp(op, "load_policy") == 0) {
        static const char *const KEYS[] = {"document"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        const JsonValue *doc = req_field(input, "document", JSON_STRING, case_id);
        cr_policy_t *loaded = NULL;
        int32_t rc = cr_policy_load(handle, (const uint8_t *)doc->u.str.data, doc->u.str.len, &loaded);
        if (obj_get(expect, "error") != NULL) {
            check_error_expect(expect, rc, op, case_id);
            if (loaded != NULL) {
                cr_policy_free(loaded);
                die_msg(case_id, "loaded policy must be NULL on error");
            }
            return;
        }
        static const char *const POL_KEYS[] = {
            "policyId", "domainId", "audienceId", "allowedSuites",
            "threshold", "minimumCount", "maxSnapshotAge"
        };
        check_members(expect, POL_KEYS, sizeof(POL_KEYS) / sizeof(POL_KEYS[0]), case_id);
        if (rc != CR_OK || loaded == NULL) {
            fprintf(stderr, "FAIL [%s]: cr_policy_load failed with %s (%d)\n",
                    case_id, cr_error_code_str(rc), rc);
            exit(1);
        }
        cr_policy_info_t info;
        memset(&info, 0xAA, sizeof(info));
        info.struct_size = sizeof(info);
        if (cr_policy_info(loaded, &info) != CR_OK) {
            cr_policy_free(loaded);
            die_msg(case_id, "cr_policy_info failed");
        }
        char *pid = read_policy_str(loaded, cr_policy_id, case_id);
        char *did = read_policy_str(loaded, cr_policy_domain_id, case_id);
        char *aid = read_policy_str(loaded, cr_policy_audience_id, case_id);
        assert_str_eq(pid, req_cstr(expect, "policyId", case_id), "policyId", case_id);
        assert_str_eq(did, req_cstr(expect, "domainId", case_id), "domainId", case_id);
        assert_str_eq(aid, req_cstr(expect, "audienceId", case_id), "audienceId", case_id);
        free(pid);
        free(did);
        free(aid);

        const JsonValue *want_suites = req_field(expect, "allowedSuites", JSON_ARRAY, case_id);
        if (info.allowed_suite_count != want_suites->u.arr.len) {
            cr_policy_free(loaded);
            die_msg(case_id, "allowed_suite_count mismatch");
        }
        for (size_t i = 0; i < info.allowed_suite_count; i++) {
            const JsonValue *item = want_suites->u.arr.items[i];
            if (item->type != JSON_STRING) {
                cr_policy_free(loaded);
                die_msg(case_id, "expect.allowedSuites element must be string");
            }
            char *suite = read_policy_suite(loaded, i, case_id);
            assert_str_eq(suite, item->u.str.data, "allowedSuites", case_id);
            free(suite);
        }
        if (info.threshold != req_int(expect, "threshold", case_id) ||
            info.minimum_count != req_int(expect, "minimumCount", case_id) ||
            info.max_snapshot_age != (uint64_t)req_int(expect, "maxSnapshotAge", case_id)) {
            cr_policy_free(loaded);
            die_msg(case_id, "policy numeric metadata mismatch");
        }
        cr_policy_free(loaded);
        return;
    }

    if (strcmp(op, "evaluate_policy") == 0) {
        static const char *const KEYS[] = {"ratings"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        size_t ratings_len = 0;
        int64_t *ratings = alloc_int_array(
            req_field(input, "ratings", JSON_ARRAY, case_id), &ratings_len, case_id);

        cr_verification_detail_t detail = poisoned_detail();
        int32_t rc_ex = cr_evaluate_policy_ex(handle, policy, ratings, ratings_len, &detail);
        cr_verification_result_t legacy = poisoned_result();
        int32_t rc_legacy = cr_evaluate_policy(handle, policy, ratings, ratings_len, &legacy);
        free(ratings);

        (*non_ex_checks)++;
        verify_dual_verdict(expect, policy, rc_ex, &detail, rc_legacy, &legacy, op, case_id);
        return;
    }

    if (strcmp(op, "check_policy_binding") == 0) {
        static const char *const KEYS[] = {"policyId", "domainId", "suiteId", "audienceId"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        cr_presented_binding_t binding = {
            .struct_size = sizeof(cr_presented_binding_t),
            .policy_id = req_cstr(input, "policyId", case_id),
            .domain_id = req_cstr(input, "domainId", case_id),
            .suite_id = req_cstr(input, "suiteId", case_id),
            .audience_id = req_cstr(input, "audienceId", case_id),
        };

        cr_verification_detail_t detail = poisoned_detail();
        int32_t rc_ex = cr_check_policy_binding_ex(handle, policy, &binding, &detail);
        cr_verification_result_t legacy = poisoned_result();
        int32_t rc_legacy = cr_check_policy_binding(handle, policy, &binding, &legacy);

        (*non_ex_checks)++;
        verify_dual_verdict(expect, policy, rc_ex, &detail, rc_legacy, &legacy, op, case_id);
        return;
    }

    if (strcmp(op, "check_freshness") == 0) {
        static const char *const KEYS[] = {"presentation", "now", "seenChallenges"};
        static const char *const PRES_KEYS[] = {"issuedAt", "expiresAt", "snapshotTime", "challengeId"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        const JsonValue *pjson = req_field(input, "presentation", JSON_OBJECT, case_id);
        check_members(pjson, PRES_KEYS, sizeof(PRES_KEYS) / sizeof(PRES_KEYS[0]), case_id);
        cr_freshness_presentation_t pres = {
            .struct_size = sizeof(cr_freshness_presentation_t),
            .issued_at = req_int(pjson, "issuedAt", case_id),
            .expires_at = req_int(pjson, "expiresAt", case_id),
            .snapshot_time = req_int(pjson, "snapshotTime", case_id),
            .challenge_id = req_cstr(pjson, "challengeId", case_id),
        };
        int64_t now = req_int(input, "now", case_id);
        size_t seen_len = 0;
        const char **seen = alloc_cstr_array(
            req_field(input, "seenChallenges", JSON_ARRAY, case_id), &seen_len, case_id);

        cr_verification_detail_t detail = poisoned_detail();
        int32_t rc_ex = cr_check_freshness_ex(handle, policy, &pres, now, seen, seen_len, &detail);
        cr_verification_result_t legacy = poisoned_result();
        int32_t rc_legacy = cr_check_freshness(handle, policy, &pres, now, seen, seen_len, &legacy);
        free(seen);

        (*non_ex_checks)++;
        verify_dual_verdict(expect, policy, rc_ex, &detail, rc_legacy, &legacy, op, case_id);
        return;
    }

    if (strcmp(op, "lifecycle_apply_event") == 0) {
        static const char *const KEYS[] = {"machine", "currentState", "event"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        cr_lifecycle_event_t ev = {
            .struct_size = sizeof(cr_lifecycle_event_t),
            .machine = req_cstr(input, "machine", case_id),
            .current_state = req_cstr(input, "currentState", case_id),
            .event = req_cstr(input, "event", case_id),
        };
        cr_lifecycle_result_t lres;
        memset(&lres, 0xAA, sizeof(lres));
        lres.struct_size = sizeof(lres);
        int32_t rc = cr_lifecycle_apply_event(handle, &ev, &lres);
        if (obj_get(expect, "error") != NULL) {
            check_error_expect(expect, rc, op, case_id);
            if (lres.next_state.data != NULL || lres.next_state.len != 0 || lres.idempotent_replay) {
                cr_free_buffer(lres.next_state);
                die_msg(case_id, "lifecycle_result not zero-cleared on error");
            }
            return;
        }
        static const char *const RES_KEYS[] = {"nextState", "idempotentReplay"};
        check_members(expect, RES_KEYS, sizeof(RES_KEYS) / sizeof(RES_KEYS[0]), case_id);
        if (rc != CR_OK) {
            cr_free_buffer(lres.next_state);
            fprintf(stderr, "FAIL [%s]: cr_lifecycle_apply_event failed with %s (%d)\n",
                    case_id, cr_error_code_str(rc), rc);
            exit(1);
        }
        assert_opt_buf_matches(lres.next_state, expect, "nextState", case_id);
        bool want_idem = req_bool(expect, "idempotentReplay", case_id);
        if (lres.idempotent_replay != want_idem) {
            cr_free_buffer(lres.next_state);
            die_msg(case_id, "idempotentReplay mismatch");
        }
        cr_free_buffer(lres.next_state);
        return;
    }

    if (strcmp(op, "lifecycle_replay") == 0) {
        static const char *const KEYS[] = {"machine", "events"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        cr_str_t machine = req_cr_str(input, "machine", case_id);
        size_t ev_len = 0;
        cr_str_t *events = alloc_cr_str_array(
            req_field(input, "events", JSON_ARRAY, case_id), &ev_len, case_id);

        cr_lifecycle_replay_result_t rres;
        memset(&rres, 0xAA, sizeof(rres));
        rres.struct_size = sizeof(rres);
        int32_t rc = cr_lifecycle_replay(handle, machine, events, ev_len, &rres);
        free(events);

        if (obj_get(expect, "error") != NULL) {
            check_error_expect(expect, rc, op, case_id);
            if (rres.status != 0 || rres.reason != 0 || rres.final_state.data != NULL) {
                cr_free_buffer(rres.final_state);
                die_msg(case_id, "lifecycle_replay_result not zero-cleared on error");
            }
            return;
        }
        static const char *const RES_KEYS[] = {"status", "reason", "finalState"};
        check_members(expect, RES_KEYS, sizeof(RES_KEYS) / sizeof(RES_KEYS[0]), case_id);
        if (rc != CR_OK) {
            cr_free_buffer(rres.final_state);
            fprintf(stderr, "FAIL [%s]: cr_lifecycle_replay failed with %s (%d)\n",
                    case_id, cr_error_code_str(rc), rc);
            exit(1);
        }
        if (rres.status == CR_STATUS_VALID) {
            cr_free_buffer(rres.final_state);
            die_msg(case_id, "lifecycle_replay must never emit CR_STATUS_VALID");
        }
        assert_str_eq(cr_status_str(rres.status), req_cstr(expect, "status", case_id), "status", case_id);
        assert_reason_matches(rres.reason, expect, case_id);
        assert_opt_buf_matches(rres.final_state, expect, "finalState", case_id);
        cr_free_buffer(rres.final_state);
        return;
    }

    if (strcmp(op, "evaluate_pipeline") == 0) {
        static const char *const OUTER_KEYS[] = {"input", "seenChallenges"};
        static const char *const IN_KEYS[] = {
            "version", "presentedBinding", "presentation", "now", "lifecycleTraces", "ratings"
        };
        static const char *const VER_KEYS[] = {"major", "minor", "criticalFields"};
        static const char *const BIND_KEYS[] = {"policyId", "domainId", "suiteId", "audienceId"};
        static const char *const PRES_KEYS[] = {"issuedAt", "expiresAt", "snapshotTime", "challengeId"};
        static const char *const TRACE_KEYS[] = {"machine", "events"};

        check_members(input, OUTER_KEYS, sizeof(OUTER_KEYS) / sizeof(OUTER_KEYS[0]), case_id);
        const JsonValue *pin = req_field(input, "input", JSON_OBJECT, case_id);
        check_members(pin, IN_KEYS, sizeof(IN_KEYS) / sizeof(IN_KEYS[0]), case_id);

        const JsonValue *ver = req_field(pin, "version", JSON_OBJECT, case_id);
        check_members(ver, VER_KEYS, sizeof(VER_KEYS) / sizeof(VER_KEYS[0]), case_id);
        const JsonValue *bind = req_field(pin, "presentedBinding", JSON_OBJECT, case_id);
        check_members(bind, BIND_KEYS, sizeof(BIND_KEYS) / sizeof(BIND_KEYS[0]), case_id);
        const JsonValue *pres = req_field(pin, "presentation", JSON_OBJECT, case_id);
        check_members(pres, PRES_KEYS, sizeof(PRES_KEYS) / sizeof(PRES_KEYS[0]), case_id);

        size_t crit_len = 0;
        cr_str_t *crits = alloc_cr_str_array(
            req_field(ver, "criticalFields", JSON_ARRAY, case_id), &crit_len, case_id);
        size_t seen_len = 0;
        cr_str_t *seen = alloc_cr_str_array(
            req_field(input, "seenChallenges", JSON_ARRAY, case_id), &seen_len, case_id);
        size_t ratings_len = 0;
        int64_t *ratings = alloc_int_array(
            req_field(pin, "ratings", JSON_ARRAY, case_id), &ratings_len, case_id);

        const JsonValue *traces_json = req_field(pin, "lifecycleTraces", JSON_ARRAY, case_id);
        size_t traces_len = traces_json->u.arr.len;
        cr_lifecycle_trace_t *traces = (cr_lifecycle_trace_t *)xcalloc(
            traces_len, sizeof(cr_lifecycle_trace_t));
        cr_str_t **trace_event_bufs = (cr_str_t **)xcalloc(traces_len, sizeof(cr_str_t *));
        for (size_t i = 0; i < traces_len; i++) {
            const JsonValue *tj = traces_json->u.arr.items[i];
            check_members(tj, TRACE_KEYS, sizeof(TRACE_KEYS) / sizeof(TRACE_KEYS[0]), case_id);
            size_t ev_len = 0;
            trace_event_bufs[i] = alloc_cr_str_array(
                req_field(tj, "events", JSON_ARRAY, case_id), &ev_len, case_id);
            traces[i].struct_size = sizeof(cr_lifecycle_trace_t);
            traces[i].machine = req_cr_str(tj, "machine", case_id);
            traces[i].events = trace_event_bufs[i];
            traces[i].events_count = ev_len;
        }

        cr_pipeline_input_t pipe = {
            .struct_size = sizeof(cr_pipeline_input_t),
            .version_major = req_int(ver, "major", case_id),
            .version_minor = req_int(ver, "minor", case_id),
            .critical_fields = crits,
            .critical_count = crit_len,
            .policy_id = req_cr_str(bind, "policyId", case_id),
            .domain_id = req_cr_str(bind, "domainId", case_id),
            .suite_id = req_cr_str(bind, "suiteId", case_id),
            .audience_id = req_cr_str(bind, "audienceId", case_id),
            .issued_at = req_int(pres, "issuedAt", case_id),
            .expires_at = req_int(pres, "expiresAt", case_id),
            .snapshot_time = req_int(pres, "snapshotTime", case_id),
            .challenge_id = req_cr_str(pres, "challengeId", case_id),
            .now = req_int(pin, "now", case_id),
            .lifecycle_traces = traces,
            .lifecycle_traces_count = traces_len,
            .ratings = ratings,
            .ratings_len = ratings_len,
        };

        cr_verification_detail_t detail = poisoned_detail();
        int32_t rc_ex = cr_evaluate_pipeline_ex(handle, policy, &pipe, seen, seen_len, &detail);
        cr_verification_result_t legacy = poisoned_result();
        int32_t rc_legacy = cr_evaluate_pipeline(handle, policy, &pipe, seen, seen_len, &legacy);

        for (size_t i = 0; i < traces_len; i++) {
            free(trace_event_bufs[i]);
        }
        free(trace_event_bufs);
        free(traces);
        free(ratings);
        free(seen);
        free(crits);

        (*non_ex_checks)++;
        verify_dual_verdict(expect, policy, rc_ex, &detail, rc_legacy, &legacy, op, case_id);
        return;
    }

    if (strcmp(op, "evaluate_retention") == 0) {
        static const char *const KEYS[] = {
            "recordClass", "policy", "sentAt", "readAt", "now", "requestedAction"
        };
        static const char *const POL_KEYS[] = {"mode", "ttl"};
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        const JsonValue *pol = req_field(input, "policy", JSON_OBJECT, case_id);
        check_members(pol, POL_KEYS, sizeof(POL_KEYS) / sizeof(POL_KEYS[0]), case_id);

        const char *mode = req_cstr(pol, "mode", case_id);
        int32_t policy_mode = -1;
        int64_t policy_ttl = 0;
        if (strcmp(mode, "no_expiry") == 0) {
            if (obj_get(pol, "ttl") != NULL) {
                die_msg(case_id, "unexpected ttl under no_expiry");
            }
            policy_mode = CR_EXPIRY_NO_EXPIRY;
        } else if (strcmp(mode, "after_send") == 0) {
            policy_mode = CR_EXPIRY_AFTER_SEND;
            policy_ttl = req_int(pol, "ttl", case_id);
        } else if (strcmp(mode, "after_read") == 0) {
            policy_mode = CR_EXPIRY_AFTER_READ;
            policy_ttl = req_int(pol, "ttl", case_id);
        } else {
            die_msg(case_id, "unknown retention policy mode");
        }

        const JsonValue *read_at_v = obj_get(input, "readAt");
        bool has_read_at = false;
        int64_t read_at = 0;
        if (read_at_v != NULL && read_at_v->type != JSON_NULL) {
            if (read_at_v->type != JSON_INT) {
                die_msg(case_id, "readAt must be null or integer");
            }
            has_read_at = true;
            read_at = read_at_v->u.integer;
        }

        cr_retention_input_t rin = {
            .struct_size = sizeof(cr_retention_input_t),
            .record_class = req_cr_str(input, "recordClass", case_id),
            .policy_mode = policy_mode,
            .policy_ttl = policy_ttl,
            .sent_at = req_int(input, "sentAt", case_id),
            .has_read_at = has_read_at,
            .read_at = read_at,
            .now = req_int(input, "now", case_id),
            .requested_action = req_cr_str(input, "requestedAction", case_id),
        };
        cr_retention_result_t rres;
        memset(&rres, 0xAA, sizeof(rres));
        rres.struct_size = sizeof(rres);
        int32_t rc = cr_evaluate_retention(handle, &rin, &rres);

        if (obj_get(expect, "error") != NULL) {
            check_error_expect(expect, rc, op, case_id);
            if (rres.status != 0 || rres.reason != 0 || rres.final_state.data != NULL || rres.mock) {
                cr_free_buffer(rres.final_state);
                die_msg(case_id, "retention_result not zero-cleared on error");
            }
            return;
        }
        static const char *const RES_KEYS[] = {"status", "reason", "state"};
        check_members(expect, RES_KEYS, sizeof(RES_KEYS) / sizeof(RES_KEYS[0]), case_id);
        if (rc != CR_OK) {
            cr_free_buffer(rres.final_state);
            fprintf(stderr, "FAIL [%s]: cr_evaluate_retention failed with %s (%d)\n",
                    case_id, cr_error_code_str(rc), rc);
            exit(1);
        }
        if (!rres.mock || rres.status == CR_STATUS_VALID) {
            cr_free_buffer(rres.final_state);
            die_msg(case_id, "retention result must be mock and never CR_STATUS_VALID");
        }
        assert_str_eq(cr_status_str(rres.status), req_cstr(expect, "status", case_id), "status", case_id);
        assert_reason_matches(rres.reason, expect, case_id);
        assert_opt_buf_matches(rres.final_state, expect, "state", case_id);
        cr_free_buffer(rres.final_state);
        return;
    }

    if (strcmp(op, "evaluate_diversity") == 0) {
        static const char *const KEYS[] = {"contributions", "policy"};
        static const char *const ROW_KEYS[] = {"counterpartyId", "rating", "provenance"};
        static const char *const POL_KEYS[] = {
            "minUniqueCounterparties", "repeatK", "minRepeatCounterparties",
            "perCounterpartyCap", "minSaturatedDepth", "minTotalRatings"
        };
        check_members(input, KEYS, sizeof(KEYS) / sizeof(KEYS[0]), case_id);
        const JsonValue *rows_json = req_field(input, "contributions", JSON_ARRAY, case_id);
        const JsonValue *pol = req_field(input, "policy", JSON_OBJECT, case_id);
        check_members(pol, POL_KEYS, sizeof(POL_KEYS) / sizeof(POL_KEYS[0]), case_id);

        size_t rows_len = rows_json->u.arr.len;
        cr_diversity_contribution_t *rows = (cr_diversity_contribution_t *)xcalloc(
            rows_len, sizeof(cr_diversity_contribution_t));
        for (size_t i = 0; i < rows_len; i++) {
            const JsonValue *rj = rows_json->u.arr.items[i];
            check_members(rj, ROW_KEYS, sizeof(ROW_KEYS) / sizeof(ROW_KEYS[0]), case_id);
            rows[i].struct_size = sizeof(cr_diversity_contribution_t);
            rows[i].counterparty_id = req_cr_str(rj, "counterpartyId", case_id);
            rows[i].rating = req_int(rj, "rating", case_id);
            rows[i].provenance = req_cr_str(rj, "provenance", case_id);
        }

        cr_diversity_input_t din = {
            .struct_size = sizeof(cr_diversity_input_t),
            .contributions = rows,
            .contributions_count = rows_len,
            .min_unique_counterparties = req_int(pol, "minUniqueCounterparties", case_id),
            .repeat_k = req_int(pol, "repeatK", case_id),
            .min_repeat_counterparties = req_int(pol, "minRepeatCounterparties", case_id),
            .per_counterparty_cap = req_int(pol, "perCounterpartyCap", case_id),
            .min_saturated_depth = req_int(pol, "minSaturatedDepth", case_id),
            .min_total_ratings = req_int(pol, "minTotalRatings", case_id),
        };
        cr_diversity_result_t dres;
        memset(&dres, 0xAA, sizeof(dres));
        dres.struct_size = sizeof(dres);
        int32_t rc = cr_evaluate_diversity(handle, &din, &dres);
        free(rows);

        if (obj_get(expect, "error") != NULL) {
            check_error_expect(expect, rc, op, case_id);
            if (dres.status != 0 || dres.reason != 0 || dres.mock ||
                dres.unique_counterparties != 0 || dres.repeat_counterparties != 0 ||
                dres.saturated_depth != 0 || dres.total_ratings != 0) {
                die_msg(case_id, "diversity_result not zero-cleared on error");
            }
            return;
        }
        static const char *const RES_KEYS[] = {
            "status", "reason", "uniqueCounterparties", "repeatCounterparties",
            "saturatedDepth", "totalRatings"
        };
        check_members(expect, RES_KEYS, sizeof(RES_KEYS) / sizeof(RES_KEYS[0]), case_id);
        if (rc != CR_OK) {
            fprintf(stderr, "FAIL [%s]: cr_evaluate_diversity failed with %s (%d)\n",
                    case_id, cr_error_code_str(rc), rc);
            exit(1);
        }
        if (!dres.mock || dres.status == CR_STATUS_VALID) {
            die_msg(case_id, "diversity result must be mock and never CR_STATUS_VALID");
        }
        assert_str_eq(cr_status_str(dres.status), req_cstr(expect, "status", case_id), "status", case_id);
        assert_reason_matches(dres.reason, expect, case_id);

        uint64_t want_u = (uint64_t)req_int(expect, "uniqueCounterparties", case_id);
        uint64_t want_rk = (uint64_t)req_int(expect, "repeatCounterparties", case_id);
        uint64_t want_d = (uint64_t)req_int(expect, "saturatedDepth", case_id);
        uint64_t want_t = (uint64_t)req_int(expect, "totalRatings", case_id);
        if (dres.unique_counterparties != want_u || dres.repeat_counterparties != want_rk ||
            dres.saturated_depth != want_d || dres.total_ratings != want_t) {
            fprintf(stderr,
                    "FAIL [%s]: diversity metrics got (U=%" PRIu64 ", Rk=%" PRIu64
                    ", D=%" PRIu64 ", T=%" PRIu64 ") want (%" PRIu64 ", %" PRIu64
                    ", %" PRIu64 ", %" PRIu64 ")\n",
                    case_id, dres.unique_counterparties, dres.repeat_counterparties,
                    dres.saturated_depth, dres.total_ratings, want_u, want_rk, want_d, want_t);
            exit(1);
        }
        return;
    }

    if (strcmp(op, "verify_presentation") == 0) {
        check_members(input, NULL, 0, case_id);
        const uint8_t zero[1] = {0};
        cr_presentation_input_t pin = {
            .struct_size = sizeof(cr_presentation_input_t),
            .presentation_bytes = zero,
            .presentation_len = sizeof(zero),
            .challenge_bytes = zero,
            .challenge_len = sizeof(zero),
            .audience = "a",
            .snapshot_id = "s",
            .snapshot_epoch = 0,
            .snapshot_policy_version = "v",
            .now_unix_seconds = 0,
        };
        cr_verification_result_t vres = poisoned_result();
        int32_t rc = cr_verify_presentation(handle, policy, &pin, &vres);
        check_error_expect(expect, rc, op, case_id);
        if (vres.status != 0 || vres.reason != 0 || vres.mock) {
            die_msg(case_id, "verify_presentation out_result not zero-cleared");
        }
        return;
    }

    if (strcmp(op, "validate_credential") == 0) {
        check_members(input, NULL, 0, case_id);
        const uint8_t zero[1] = {0};
        cr_credential_input_t cin = {
            .struct_size = sizeof(cr_credential_input_t),
            .credential_bytes = zero,
            .credential_len = sizeof(zero),
        };
        cr_verification_result_t vres = poisoned_result();
        int32_t rc = cr_validate_credential(handle, &cin, &vres);
        check_error_expect(expect, rc, op, case_id);
        if (vres.status != 0 || vres.reason != 0 || vres.mock) {
            die_msg(case_id, "validate_credential out_result not zero-cleared");
        }
        return;
    }

    fprintf(stderr, "FAIL [%s]: unknown op '%s'\n", case_id, op);
    exit(1);
}

/* ---- File loader & main ----------------------------------------------- */

static char *read_file_all(const char *path, size_t *out_len) {
    FILE *f = fopen(path, "rb");
    if (f == NULL) {
        return NULL;
    }
    if (fseek(f, 0, SEEK_END) != 0) {
        fclose(f);
        return NULL;
    }
    long sz = ftell(f);
    if (sz < 0) {
        fclose(f);
        return NULL;
    }
    rewind(f);
    size_t len = (size_t)sz;
    char *buf = (char *)xmalloc(len + 1);
    if (len > 0 && fread(buf, 1, len, f) != len) {
        free(buf);
        fclose(f);
        return NULL;
    }
    buf[len] = '\0';
    fclose(f);
    *out_len = len;
    return buf;
}

int main(int argc, char **argv) {
    size_t raw_len = 0;
    char *raw = NULL;
    const char *used_path = NULL;
    if (argc > 1) {
        used_path = argv[1];
        raw = read_file_all(used_path, &raw_len);
    } else {
        used_path = "tests/sdk-parity/vectors.json";
        raw = read_file_all(used_path, &raw_len);
        if (raw == NULL) {
            used_path = "../../tests/sdk-parity/vectors.json";
            raw = read_file_all(used_path, &raw_len);
        }
    }
    if (raw == NULL) {
        fprintf(stderr, "FAIL: unable to read %s\n", used_path);
        return 1;
    }

    JsonValue *doc = parse_json_doc(raw, raw_len);
    static const char *const TOP_KEYS[] = {"format", "status", "caseCount", "cases"};
    check_members(doc, TOP_KEYS, sizeof(TOP_KEYS) / sizeof(TOP_KEYS[0]), "root");
    assert_str_eq(req_cstr(doc, "format", "root"), "cipherrep.sdk-parity.v0", "format", "root");
    int64_t expected_count = req_int(doc, "caseCount", "root");
    const JsonValue *cases = req_field(doc, "cases", JSON_ARRAY, "root");

    /* Loads case policies with generous limits so case limits apply only to the op under test. */
    const cr_init_config_t loader_cfg = {
        .struct_size = sizeof(cr_init_config_t),
        .supported_major = 1,
        .max_input_bytes = 65536,
        .max_list_length = 256,
    };
    cr_client_t *loader = NULL;
    if (cr_init(&loader_cfg, &loader) != CR_OK || loader == NULL) {
        json_free(doc);
        free(raw);
        die_msg("loader", "cr_init failed for policy loader");
    }

    static const char *const CASE_KEYS[] = {
        "id", "op", "client", "policy", "input", "expect", "notExpressible"
    };
    static const char *const TARGET_KEYS[] = {"rust", "c", "python", "go", "wasm"};

    size_t executed = 0;
    size_t skipped = 0;
    size_t non_ex_checks = 0;

    for (size_t i = 0; i < cases->u.arr.len; i++) {
        const JsonValue *tc = cases->u.arr.items[i];
        check_members(tc, CASE_KEYS, sizeof(CASE_KEYS) / sizeof(CASE_KEYS[0]), "case");
        const char *case_id = req_cstr(tc, "id", "case");
        const JsonValue *skips = obj_get(tc, "notExpressible");
        if (skips != NULL) {
            check_members(skips, TARGET_KEYS, sizeof(TARGET_KEYS) / sizeof(TARGET_KEYS[0]), case_id);
            if (obj_get(skips, "c") != NULL) {
                skipped++;
                continue;
            }
        }
        const char *op = req_cstr(tc, "op", case_id);
        const JsonValue *client_json = req_field(tc, "client", JSON_OBJECT, case_id);
        const JsonValue *input_json = req_field(tc, "input", JSON_OBJECT, case_id);
        const JsonValue *expect_json = req_field(tc, "expect", JSON_OBJECT, case_id);

        cr_client_t *handle = make_case_client(client_json, case_id);
        cr_policy_t *policy = NULL;
        const JsonValue *policy_json = obj_get(tc, "policy");
        if (policy_json != NULL) {
            if (policy_json->type != JSON_OBJECT) {
                cr_handle_free(handle);
                die_msg(case_id, "case.policy must be a JSON object");
            }
            int32_t prc = cr_policy_load(
                loader, (const uint8_t *)policy_json->raw_start, policy_json->raw_len, &policy);
            if (prc != CR_OK || policy == NULL) {
                cr_handle_free(handle);
                fprintf(stderr, "FAIL [%s]: loader cr_policy_load failed with %s (%d)\n",
                        case_id, cr_error_code_str(prc), prc);
                return 1;
            }
        }

        run_case(handle, policy, op, input_json, expect_json, case_id, &non_ex_checks);
        executed++;

        cr_policy_free(policy);
        cr_handle_free(handle);
    }

    cr_handle_free(loader);
    json_free(doc);
    free(raw);

    if (expected_count < 0 || (uint64_t)(executed + skipped) != (uint64_t)expected_count) {
        fprintf(stderr, "FAIL: executed %zu + skipped %zu != caseCount %" PRId64 "\n",
                executed, skipped, expected_count);
        return 1;
    }

    printf("PASS: sdk/c/test_c_parity.c executed %zu/%" PRId64
           " shared parity vectors (%zu skipped) and %zu legacy non-_ex cross-checks\n",
           executed, expected_count, skipped, non_ex_checks);
    return 0;
}
