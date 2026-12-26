/* The canonicalizers of c14n.c, which parser.c passes the events on to. */
#ifndef C14N_H
#define C14N_H

#include <libxml/parser.h>
#include <stdint.h>

/** These have the layout of libxml2. Names, prefixes and URIs are interned, so equal ones have the same address. */
typedef struct {
    const xmlChar *prefix, *uri;
} Namespace;

typedef struct {
    const xmlChar *local_name, *prefix, *uri, *value, *value_end;
} Attribute;

typedef struct {
    const xmlChar *local_name, *prefix, *uri;
    /** Declared on this element. */
    const Namespace *namespaces;
    const Attribute *attributes;
    /** Declared on its ancestors, from the document element down. */
    const Namespace *in_scope;
    int namespace_count, attribute_count, in_scope_count;
} Element;

/** Reports that the document takes too much memory, and traps, which throws in JavaScript. */
_Noreturn void out_of_memory(void);

/** realloc() that never fails. */
void *allocate(void *old, size_t size);

/** Hash table from interned names to interned strings. */
typedef struct {
    const xmlChar *name, *value;
} Entry;

typedef struct {
    Entry *entries;
    uint32_t size, count;
} Table;

/** @returns the address of the value, which is NULL if there is none. Without one, the name is forgotten at some point. */
const xmlChar **table_at(Table *self, const xmlChar *name);
int table_has(const Table *self, const xmlChar *name);

/**
 * COPY: INCLUSIVE for what is canonicalized again, without the namespaces that are in scope at the apex. Fails if one of its elements declares
 * a relative namespace URI, because the next canonicalization doesn't see a declaration that repeats what is in scope. It doesn't check those of
 * the ancestors of the apex: the next canonicalization does.
 *
 * INCLUSIVE_THEN_EXCLUSIVE: EXCLUSIVE, but also fails with a relative namespace URI that only the ancestors of the apex declare.
 */
typedef enum { TEXT_ONLY, COPY, INCLUSIVE, EXCLUSIVE, INCLUSIVE_THEN_EXCLUSIVE } Method;

typedef struct Canonicalizer Canonicalizer;

/** @param id passed on with the output @param xml the interned prefix "xml" */
Canonicalizer *canonicalizer_create(int id, Method method, int with_comments, const xmlChar *xml);

/**
 * Add to the PrefixList. NULL is the default namespace.
 *
 * @param only_checked if it is only in the PrefixList of the first of several canonicalizations, which fails with a relative namespace URI
 */
void canonicalizer_add_prefix(Canonicalizer *self, const xmlChar *prefix, int only_checked);

/** Add an attribute that the apex gets from its ancestors, instead of its own. NULL as the value takes that away. The value is freed. */
void canonicalizer_inherit(Canonicalizer *self, const Attribute *attribute);

/** Start with the apex, the element at this depth, whose start tag comes next, and stop after its end tag. Depth 0 is the whole document. */
void canonicalizer_begin(Canonicalizer *self, int depth);

/** Leave out the element at this depth, whose start tag comes next. */
void canonicalizer_skip(Canonicalizer *self, int depth);

/* Events. They return whether to stop; the reason has been reported then. The depth of the document element is 1. */
int canonicalize_start_element(const Element *element, int depth);
int canonicalize_end_element(const xmlChar *local_name, const xmlChar *prefix, int depth);
int canonicalize_text(const xmlChar *data, int length);
/** A comment, which has no target, or a processing instruction. */
int canonicalize_miscellaneous(const xmlChar *target, const xmlChar *data, int depth);
int canonicalize_end_document(void);

#endif
