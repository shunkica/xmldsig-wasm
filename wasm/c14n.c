/*
 * Streaming Canonical XML 1.0 and 1.1 (https://www.w3.org/TR/xml-c14n11/), and Exclusive XML Canonicalization 1.0
 * (https://www.w3.org/TR/xml-exc-c14n/).
 *
 * An event goes to every canonicalizer that is active: nested elements can each be signed. What doesn't depend on the canonicalizer is
 * only done once, such as sorting the attributes.
 */
#include "c14n.h"
#include "platform.h"
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wasm_simd128.h>

#define IMPORT(name) __attribute__((import_module("canonicalizer"), import_name(#name)))

/** Output a chunk. @returns whether to stop */
IMPORT(output) int report_output(int id, const char *data, int length);
/** Report how much work was done, in the unit of src/budget.ts. @returns whether that is too much */
IMPORT(work) int report_work(int amount);
/** C14N has to fail with relative namespace URIs. */
IMPORT(relativeUri) void report_relative_uri(const xmlChar *uri);

#define OUTPUT_SIZE (32 * 1024)

/** From this length on, data is output directly instead of being copied to the buffer. */
#define LONG 4096

/** Width of a vector, which put_escaped() writes at a time. */
#define STEP 16

/** Work is reported when there is this much of it. */
#define WORK_SIZE (1024 * 1024)

/** Work of a small step: to pass an event on to a canonicalizer, to compare two names, or to look up a namespace. */
#define WORK_STEP 10

/** The previous URI of a prefix, to be restored after the element at this depth. */
typedef struct {
    const xmlChar *prefix, *uri;
    int depth;
} Change;

struct Canonicalizer {
    Canonicalizer *next;
    int id;
    Method method;
    /** Whether the in-scope namespaces of the apex are checked although it is exclusive. */
    int checks_in_scope;
    int with_comments;
    const xmlChar *xml;
    /** Depth of the element that it starts with, or 0 for the whole document. */
    int apex;
    /** Depth of the element being left out, or 0. */
    int skipped;
    /** The PrefixList. */
    Table listed;
    /** Prefixes whose in-scope namespaces of the apex are checked, but not output. */
    Table checked;
    /** The URIs of the prefixes that are declared in the output. */
    Table rendered;
    Change *changes;
    int change_count, change_size;
    /** What the apex gets from its ancestors, sorted. */
    Attribute *inherited;
    int inherited_count;
    int length;
    char *output;
};

/** Those that have begun and not ended yet. */
static Canonicalizer *active;

/** Whether the parser has to stop. */
static int has_failed;

static int is_after_root;

/** For the current start tag: the sorted attributes, and the namespaces to declare. */
static const Attribute **sorted;
static Namespace *declared;
static int sorted_size, declared_count, declared_size;

/** For the current start tag: the first namespace URI that is relative, or NULL. */
static const xmlChar *relative_uri;

static void spend(int amount) {
    static int work;
    work += amount;
    if (work >= WORK_SIZE) {
        has_failed |= report_work(work);
        work = 0;
    }
}

void *allocate(void *old, size_t size) {
    void *new = realloc(old, size);
    if (!new) {
        out_of_memory();
    }
    return new;
}

/* ---- Table ---- */

/** Random factor of the hash. */
static uint32_t multiplier;

static Entry *find_entry(const Table *self, const xmlChar *name) {
    uint32_t i = ((uint32_t)(uintptr_t)name * multiplier) >> (__builtin_clz(self->size) + 1);
    while (self->entries[i].name && self->entries[i].name != name) {
        i = (i + 1) & (self->size - 1);
    }
    return &self->entries[i];
}

const xmlChar **table_at(Table *self, const xmlChar *name) {
    if (self->count * 2 >= self->size) {
        Table old = *self;
        uint32_t used = 0;
        for (uint32_t i = 0; i < old.size; i++) {
            used += old.entries[i].value != NULL;
        }
        if (!multiplier) {
            getentropy(&multiplier, sizeof multiplier);
            multiplier |= 1;
        }
        self->size = 16;
        while (self->size < used * 4) {
            self->size *= 2;
        }
        self->count = used;
        self->entries = calloc(self->size, sizeof *self->entries);
        // LCOV_EXCL_START: out of memory
        if (!self->entries) {
            out_of_memory();
        }
        // LCOV_EXCL_STOP
        for (uint32_t i = 0; i < old.size; i++) {
            if (old.entries[i].value) {
                *find_entry(self, old.entries[i].name) = old.entries[i];
            }
        }
        free(old.entries);
    }
    Entry *entry = find_entry(self, name);
    if (!entry->name) {
        entry->name = name;
        self->count++;
    }
    return &entry->value;
}

int table_has(const Table *self, const xmlChar *name) { return self->count > 0 && find_entry(self, name)->value; }

/** Stands for the default namespace, because NULL marks a free entry. */
static const xmlChar DEFAULT_PREFIX[1];

static const xmlChar *key_of(const xmlChar *prefix) { return prefix ? prefix : DEFAULT_PREFIX; }

/* ---- Output ---- */

static void output(Canonicalizer *self, const char *data, int length) {
    has_failed |= report_output(self->id, data, length);
    // decoding base64 takes longer than hashing
    spend(self->method == TEXT_ONLY ? length * 8 : length);
}

static void flush(Canonicalizer *self) {
    if (self->length > 0) {
        output(self, self->output, self->length);
        self->length = 0;
    }
}

static void put_bytes(Canonicalizer *self, const void *data, size_t length) {
    if (length >= LONG) {
        flush(self);
        output(self, data, length);
        return;
    }
    if (length > (size_t)(OUTPUT_SIZE - self->length)) {
        flush(self);
    }
    memcpy(self->output + self->length, data, length);
    self->length += length;
}

static inline void put_byte(Canonicalizer *self, char byte) {
    if (self->length == OUTPUT_SIZE) {
        flush(self);
    }
    self->output[self->length++] = byte;
}

static inline void put_string(Canonicalizer *self, const void *string) {
    const char *in = string;
    char *out = self->output + self->length;
    const char *end = self->output + OUTPUT_SIZE;
    while (*in && out < end) {
        *out++ = *in++;
    }
    self->length = out - self->output;
    if (*in) {
        put_bytes(self, in, strlen(in));
    }
}

static inline void put_name(Canonicalizer *self, const xmlChar *prefix, const xmlChar *local_name) {
    if (prefix) {
        put_string(self, prefix);
        put_byte(self, ':');
    }
    put_string(self, local_name);
}

/** @returns the replacement for a character, or NULL */
static inline const char *text_entity(xmlChar c) {
    if (c > '>') {
        return NULL;
    }
    return c == '&' ? "&amp;" : c == '<' ? "&lt;" : c == '>' ? "&gt;" : c == '\r' ? "&#xD;" : NULL;
}

static inline const char *attribute_entity(xmlChar c) {
    if (c > '<') {
        return NULL;
    }
    return c == '&' ? "&amp;" : c == '<' ? "&lt;" : c == '"' ? "&quot;" : c == '\t' ? "&#x9;" : c == '\n' ? "&#xA;" : c == '\r' ? "&#xD;" : NULL;
}

static inline v128_t is(v128_t characters, char c) { return wasm_i8x16_eq(characters, wasm_i8x16_splat(c)); }

/*
 * These return a mask of the characters to escape. Don't use wasm_i8x16_swizzle() with a lookup table instead: on x64 processors without AVX,
 * V8 12.4 (Node.js 22) can overwrite the table, and then nothing is escaped, so that text can pass for a signed element. "escapes long text"
 * in test/regression/fixed-bugs.test.ts tests it.
 */
static inline v128_t find_in_text(v128_t characters) {
    // '<' and '>' only differ in this bit
    v128_t brackets = is(wasm_v128_or(characters, wasm_i8x16_splat('<' ^ '>')), '>');
    return wasm_v128_or(brackets, wasm_v128_or(is(characters, '&'), is(characters, '\r')));
}

static inline v128_t find_in_attribute(v128_t characters) {
    // '"' and '&' only differ in this bit, and so do '\t' and '\r'
    v128_t pairs = wasm_v128_or(characters, wasm_i8x16_splat('"' ^ '&'));
    return wasm_v128_or(wasm_v128_or(is(pairs, '&'), is(pairs, '\r')), wasm_v128_or(is(characters, '<'), is(characters, '\n')));
}

#define BLOCK (4 * STEP)

/** @returns the length of the whole blocks before the first one with something to escape */
static inline size_t measure_plain(const xmlChar *in, const xmlChar *end, v128_t (*find)(v128_t)) {
    const xmlChar *start = in;
    for (; end - in >= BLOCK; in += BLOCK) {
        v128_t first = wasm_v128_or(find(wasm_v128_load(in)), find(wasm_v128_load(in + STEP)));
        v128_t second = wasm_v128_or(find(wasm_v128_load(in + 2 * STEP)), find(wasm_v128_load(in + 3 * STEP)));
        if (wasm_v128_any_true(wasm_v128_or(first, second))) {
            break;
        }
    }
    return in - start;
}

static inline void put_escaped(Canonicalizer *self, const xmlChar *in, const xmlChar *end, v128_t (*find)(v128_t),
                               const char *(*entity)(xmlChar)) {
    while (in < end) {
        if (end - in >= BLOCK) {
            size_t plain = measure_plain(in, end, find);
            put_bytes(self, in, plain);
            in += plain;
        }
        const xmlChar *stop = end - in > BLOCK ? in + BLOCK : end;
        while (in < stop) {
            if (OUTPUT_SIZE - self->length < STEP) {
                flush(self);
            }
            char *out = self->output + self->length;
            int count = 0;
            if (end - in >= STEP) {
                v128_t characters = wasm_v128_load(in);
                wasm_v128_store(out, characters);
                uint32_t escaped = wasm_i8x16_bitmask(find(characters));
                count = escaped ? __builtin_ctz(escaped) : STEP;
            } else {
                while (in + count < end && !entity(in[count])) {
                    out[count] = in[count];
                    count++;
                }
            }
            in += count;
            self->length += count;
            if (in < end) {
                const char *replacement = entity(*in);
                if (replacement) {
                    put_string(self, replacement);
                    in++;
                }
            }
        }
    }
}

static void put_text(Canonicalizer *self, const xmlChar *data, const xmlChar *end) { put_escaped(self, data, end, find_in_text, text_entity); }

static void put_value(Canonicalizer *self, const xmlChar *value, const xmlChar *end) {
    put_string(self, "=\"");
    put_escaped(self, value, end, find_in_attribute, attribute_entity);
    put_byte(self, '"');
}

/** The content of a comment or processing instruction. */
static void put_content(Canonicalizer *self, const xmlChar *text) {
    for (; *text; text++) {
        if (*text == '\r') {
            put_string(self, "&#xD;");
        } else {
            put_byte(self, *text);
        }
    }
}

/* ---- Namespaces and attributes ---- */

/** Whether a URI starts with a scheme, or is empty (no namespace). */
static int is_absolute(const xmlChar *uri) {
    const xmlChar *c = uri;
    if (!*c) {
        return 1;
    }
    if (!((*c | 0x20) >= 'a' && (*c | 0x20) <= 'z')) {
        return 0;
    }
    while (((*c | 0x20) >= 'a' && (*c | 0x20) <= 'z') || (*c >= '0' && *c <= '9') || *c == '+' || *c == '.' || *c == '-') {
        c++;
    }
    return *c == ':';
}

static void reject_relative_uri(const xmlChar *uri) {
    if (uri && !has_failed && !is_absolute(uri)) {
        report_relative_uri(uri);
        has_failed = 1;
    }
}

static void add_declared(const xmlChar *prefix, const xmlChar *uri) {
    if (declared_count == declared_size) {
        declared_size = declared_size * 2 + 8;
        declared = allocate(declared, declared_size * sizeof *declared);
    }
    declared[declared_count++] = (Namespace){prefix, uri};
}

/** No namespace is NULL. */
static const xmlChar *normalize(const xmlChar *uri) { return uri && *uri ? uri : NULL; }

/** Declare a namespace, unless it is already declared in the output. */
static void declare(Canonicalizer *self, const xmlChar *prefix, const xmlChar *uri, int depth) {
    if (prefix == self->xml) {
        return;
    }
    uri = normalize(uri);
    const xmlChar **rendered = table_at(&self->rendered, key_of(prefix));
    if (*rendered == uri) {
        return;
    }
    if (self->change_count == self->change_size) {
        self->change_size = self->change_size * 2 + 16;
        self->changes = allocate(self->changes, self->change_size * sizeof *self->changes);
    }
    self->changes[self->change_count++] = (Change){prefix, *rendered, depth};
    *rendered = uri;
    add_declared(prefix, uri);
}

/** Whether a namespace is declared where the document does it, used or not. */
static int is_inclusive(const Canonicalizer *self, const xmlChar *prefix) {
    return self->method != EXCLUSIVE || table_has(&self->listed, key_of(prefix));
}

/** Declare what is in scope at the apex. A copy doesn't, but only has what differs from that. */
static void declare_in_scope(Canonicalizer *self, const Element *apex) {
    if (self->method == EXCLUSIVE && self->listed.count + self->checked.count == 0 && !self->checks_in_scope) {
        return;
    }
    int is_copy = self->method == COPY, inherited_count = apex->in_scope_count, count = inherited_count + (is_copy ? 0 : apex->namespace_count);
    spend(count * WORK_STEP);
    for (int i = 0; i < count; i++) {
        const Namespace *namespace = i < inherited_count ? apex->in_scope + i : apex->namespaces + i - inherited_count;
        if (self->checks_in_scope || is_inclusive(self, namespace->prefix) || table_has(&self->checked, key_of(namespace->prefix))) {
            *table_at(&self->rendered, key_of(namespace->prefix)) = normalize(namespace->uri);
        }
    }
    for (uint32_t i = 0; !is_copy && i < self->rendered.size; i++) {
        Entry *entry = self->rendered.entries + i;
        const xmlChar *prefix = entry->name == DEFAULT_PREFIX ? NULL : entry->name;
        if (self->method == EXCLUSIVE) {
            reject_relative_uri(entry->value);
            entry->value = is_inclusive(self, prefix) ? entry->value : NULL;
        }
        if (entry->value) {
            add_declared(prefix, entry->value);
        }
    }
}

/** C14N orders by code point, which is the order of the UTF-8 bytes. */
static int compare_strings(const xmlChar *a, const xmlChar *b) {
    return a == b ? 0 : !a ? -1 : !b ? 1 : strcmp((const char *)a, (const char *)b);
}

/** The same for what can be long and only differ at the end. Skips what is the same 16 bytes at a time. */
static int compare_long_strings(const xmlChar *a, const xmlChar *b, int is_counted) {
    if (a && b && a != b) {
        const xmlChar *start = a;
        // reading beyond the end of a string is harmless, except beyond the memory
        const xmlChar *last = (const xmlChar *)(__builtin_wasm_memory_size(0) * 65536 - STEP);
        while (a <= last && b <= last) { // LCOV_EXCL_LINE: false only for strings in the last bytes of the memory
            v128_t characters = wasm_v128_load(a);
            v128_t equal = wasm_i8x16_eq(characters, wasm_v128_load(b));
            // the end of the string is 0
            if (!wasm_i8x16_all_true(wasm_v128_and(characters, equal))) {
                break;
            }
            a += STEP;
            b += STEP;
        }
        spend(is_counted ? (a - start) / STEP : 0);
    }
    return compare_strings(a, b);
}

static int compare_namespaces(const void *a, const void *b) {
    return compare_long_strings(((const Namespace *)a)->prefix, ((const Namespace *)b)->prefix, 0);
}

/** Counts the work by the number of namespaces, not of comparisons: that is random, like the order in a table. */
static void sort_declared(void) {
    int work = 0;
    for (int i = 0; i < declared_count; i++) {
        work += WORK_STEP + (declared[i].prefix ? strlen((const char *)declared[i].prefix) / STEP : 0);
    }
    for (int count = declared_count; count > 0; count /= 2) {
        spend(2 * work);
    }
    qsort(declared, declared_count, sizeof *declared, compare_namespaces);
}

static int compare_attributes(const void *a, const void *b) {
    const Attribute *left = a, *right = b;
    int order = compare_long_strings(left->uri, right->uri, 1);
    return order ? order : compare_long_strings(left->local_name, right->local_name, 1);
}

static int compare_pointers(const void *a, const void *b) {
    spend(WORK_STEP);
    return compare_attributes(*(const Attribute *const *)a, *(const Attribute *const *)b);
}

static void sort_attributes(const Attribute *attributes, int count) {
    if (count > sorted_size) {
        sorted_size = count + 8;
        sorted = allocate(sorted, sorted_size * sizeof *sorted);
    }
    // insertion sort is faster for a few
    int is_short = count <= 16;
    for (int i = 0; i < count; i++) {
        int position = i;
        for (; is_short && position > 0 && compare_attributes(attributes + i, sorted[position - 1]) < 0; position--) {
            sorted[position] = sorted[position - 1];
        }
        sorted[position] = attributes + i;
    }
    if (!is_short) {
        qsort(sorted, count, sizeof *sorted, compare_pointers);
    }
}

/* ---- Canonicalizers ---- */

Canonicalizer *canonicalizer_create(int id, Method method, int with_comments, const xmlChar *xml) {
    Canonicalizer *self = allocate(NULL, sizeof *self);
    int checks_in_scope = method == INCLUSIVE_THEN_EXCLUSIVE;
    *self = (Canonicalizer){
        .id = id, .method = checks_in_scope ? EXCLUSIVE : method, .checks_in_scope = checks_in_scope, .with_comments = with_comments, .xml = xml};
    return self;
}

void canonicalizer_add_prefix(Canonicalizer *self, const xmlChar *prefix, int only_checked) {
    *table_at(only_checked ? &self->checked : &self->listed, key_of(prefix)) = DEFAULT_PREFIX;
}

void canonicalizer_inherit(Canonicalizer *self, const Attribute *attribute) {
    self->inherited = allocate(self->inherited, (self->inherited_count + 1) * sizeof *self->inherited);
    self->inherited[self->inherited_count++] = *attribute;
}

void canonicalizer_begin(Canonicalizer *self, int depth) {
    self->apex = depth;
    self->output = allocate(NULL, OUTPUT_SIZE);
    self->next = active;
    active = self;
}

void canonicalizer_skip(Canonicalizer *self, int depth) { self->skipped = depth; }

/** Write what is left and free everything. A canonicalizer is only used once. */
static void finish(Canonicalizer *self) {
    flush(self);
    free(self->listed.entries);
    free(self->checked.entries);
    free(self->rendered.entries);
    free(self->changes);
    free(self->inherited);
    free(self->output);
    free(self);
}

static void put_start_tag(Canonicalizer *self, const Element *element, int depth) {
    int is_apex = depth == self->apex;
    declared_count = 0;
    if (is_apex) {
        declare_in_scope(self, element);
        qsort(self->inherited, self->inherited_count, sizeof *self->inherited, compare_attributes);
    }
    reject_relative_uri(relative_uri);
    spend(element->namespace_count * WORK_STEP);
    for (int i = 0; i < element->namespace_count; i++) {
        const Namespace *namespace = element->namespaces + i;
        if (is_inclusive(self, namespace->prefix)) {
            declare(self, namespace->prefix, namespace->uri, depth);
        }
    }
    if (self->method == EXCLUSIVE) {
        declare(self, element->prefix, element->uri, depth);
        for (int i = 0; i < element->attribute_count; i++) {
            if (element->attributes[i].prefix) {
                declare(self, element->attributes[i].prefix, element->attributes[i].uri, depth);
            }
        }
    }
    if (declared_count > 1) {
        sort_declared();
    }

    put_byte(self, '<');
    put_name(self, element->prefix, element->local_name);
    for (int i = 0; i < declared_count; i++) {
        const xmlChar *prefix = declared[i].prefix, *uri = declared[i].uri ? declared[i].uri : (const xmlChar *)"";
        reject_relative_uri(uri);
        put_string(self, " xmlns");
        if (prefix) {
            put_byte(self, ':');
            put_string(self, prefix);
        }
        put_value(self, uri, uri + strlen((const char *)uri));
    }
    const Attribute *inherited = self->inherited, *inherited_end = inherited + (is_apex ? self->inherited_count : 0);
    for (int i = 0; i < element->attribute_count || inherited < inherited_end;) {
        int order = inherited == inherited_end ? -1 : i == element->attribute_count ? 1 : compare_attributes(sorted[i], inherited);
        const Attribute *attribute = order < 0 ? sorted[i] : inherited++;
        i += order <= 0;
        if (!attribute->value) {
            continue;
        }
        put_byte(self, ' ');
        put_name(self, attribute->prefix, attribute->local_name);
        put_value(self, attribute->value, attribute->value_end);
    }
    put_byte(self, '>');
    if (is_apex) {
        for (int i = 0; i < self->inherited_count; i++) {
            free((void *)self->inherited[i].value);
        }
    }
}

static void put_end_tag(Canonicalizer *self, const xmlChar *local_name, const xmlChar *prefix, int depth) {
    put_string(self, "</");
    put_name(self, prefix, local_name);
    put_byte(self, '>');
    while (self->change_count > 0 && self->changes[self->change_count - 1].depth == depth) {
        const Change *change = &self->changes[--self->change_count];
        *table_at(&self->rendered, key_of(change->prefix)) = change->uri;
    }
}

/* ---- Events ---- */

/** Go through the active canonicalizers, and count that. */
#define FOR_EACH_ACTIVE(self) for (Canonicalizer *self = active; self && !has_failed; spend(WORK_STEP), self = self->next)

int canonicalize_start_element(const Element *element, int depth) {
    if (active) {
        sort_attributes(element->attributes, element->attribute_count);
        relative_uri = NULL;
        for (int i = 0; i < element->namespace_count && !relative_uri; i++) {
            relative_uri = is_absolute(element->namespaces[i].uri) ? NULL : element->namespaces[i].uri;
        }
    }
    FOR_EACH_ACTIVE(self) {
        if (!self->skipped && self->method != TEXT_ONLY) {
            put_start_tag(self, element, depth);
        }
    }
    return has_failed;
}

int canonicalize_end_element(const xmlChar *local_name, const xmlChar *prefix, int depth) {
    FOR_EACH_ACTIVE(self) {
        if (!self->skipped && self->method != TEXT_ONLY) {
            put_end_tag(self, local_name, prefix, depth);
        } else if (self->skipped == depth) {
            self->skipped = 0;
        }
    }
    // the latest are the first
    while (active && active->apex == depth && !has_failed) {
        Canonicalizer *next = active->next;
        finish(active);
        active = next;
    }
    // what follows the document element comes after it, even if the element is left out
    is_after_root = depth == 1;
    return has_failed;
}

int canonicalize_text(const xmlChar *data, int length) {
    FOR_EACH_ACTIVE(self) {
        if (!self->skipped) {
            if (self->method == TEXT_ONLY) {
                put_bytes(self, data, length);
            } else {
                put_text(self, data, data + length);
            }
        }
    }
    return has_failed;
}

/** A comment, which has no target, or a processing instruction. */
int canonicalize_miscellaneous(const xmlChar *target, const xmlChar *data, int depth) {
    FOR_EACH_ACTIVE(self) {
        if (self->skipped || self->method == TEXT_ONLY || (!target && !self->with_comments)) {
            continue;
        }
        // outside the document element, these go on a line of their own
        if (depth == 0 && is_after_root) {
            put_byte(self, '\n');
        }
        put_string(self, target ? "<?" : "<!--");
        if (target) {
            put_string(self, target);
            if (data && *data) {
                put_byte(self, ' ');
            }
        }
        if (data) {
            put_content(self, data);
        }
        put_string(self, target ? "?>" : "-->");
        if (depth == 0 && !is_after_root) {
            put_byte(self, '\n');
        }
    }
    return has_failed;
}

int canonicalize_end_document(void) {
    while (active && !has_failed) {
        Canonicalizer *next = active->next;
        finish(active);
        active = next;
    }
    return has_failed;
}
