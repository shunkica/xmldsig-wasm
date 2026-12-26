/*
 * Interface between src/xml-parser.ts and the push parser of libxml2.
 *
 * Keep all state in memory, and don't free anything at the end: src/xml-parser.ts resets the whole memory after each document, so that none
 * can affect another one.
 *
 * Imported functions that return an int stop the parser with anything but 0. They must not throw: that would leave libxml2 in the
 * middle of an event. Strings are only valid during the call, except names, prefixes and namespace URIs: libxml2 interns those, so
 * they keep their address.
 *
 * Only what was chosen with addName() is reported. Everything goes to the canonicalizers of c14n.c.
 */
/* allow access to deprecated fields of xmlParserCtxt; check them when updating libxml2 */
#define XML_DEPRECATED_MEMBER
#include "c14n.h"
#include <libxml/SAX2.h>
#include <libxml/parser.h>
#include <libxml/parserInternals.h>
#include <libxml/xmlerror.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define IMPORT(name) __attribute__((import_module("visitor"), import_name(#name)))
#define EXPORT(name) __attribute__((export_name(#name)))

/** Before the first event. @param encoding from the XML declaration, or NULL */
IMPORT(startDocument) int report_start_document(const xmlChar *encoding);

/** @param index number of elements before it @param depth number of open elements, including it */
IMPORT(startElement)
int report_start_element(const xmlChar *local_name, const xmlChar *prefix, const xmlChar *uri, int namespace_count, const Namespace *namespaces,
                         int attribute_count, const Attribute *attributes, int index, int depth);
/** Only for elements whose start was reported. */
IMPORT(endElement) int report_end_element(int depth);
IMPORT(text) int report_text(const xmlChar *data, int length);
/** Also imported by c14n.c. */
__attribute__((import_module("canonicalizer"), import_name("work"))) int report_work(int amount);
/** The first error, which stops the parser. */
IMPORT(error) void report_error(const char *message, int line, int column);
/** The document is well-formed, but not accepted. */
IMPORT(unsupported) void report_unsupported(const char *message);

/** An open element. */
typedef struct {
    const xmlChar *local_name, *prefix, *uri;
    int index;
    /** Index of its first namespace in the nsTab of libxml2, and their number. */
    int first_namespace, namespace_count;
} OpenElement;

/* src/xml-parser.ts reads these from memory. */
_Static_assert(sizeof(OpenElement) == 6 * sizeof(uint32_t), "differs from OPEN_ELEMENT_SIZE in src/xml-parser.ts");
_Static_assert(sizeof(Attribute) == 5 * sizeof(uint32_t), "differs from attributesAt() in src/xml-parser.ts");
_Static_assert(sizeof(Namespace) == 2 * sizeof(uint32_t), "differs from declarationsAt() in src/xml-parser.ts");

typedef enum { ELEMENTS, SUBTREES, ATTRIBUTES } NameKind;

/** Maximum number of open elements. The pull parser of libxml2 has the same limit, but not the push parser. */
#define MAX_DEPTH 256

/** Maximum length of a namespace URI, which every element and attribute can repeat. */
#define MAX_URI_LENGTH 2048

/** Maximum number of elements in a document. They are counted in an int, and src/xml-parser.ts tells them apart by that number. */
#define MAX_ELEMENTS 1000000000

/** What the DTD scanner is in. */
typedef enum { DECLARATIONS, LITERAL, COMMENT, PROCESSING_INSTRUCTION, AFTER_DTD } DtdState;

/** Follows the document up to the end of its DTD, whatever pieces it comes in. */
typedef struct {
    DtdState state;
    int is_in_subset;
    /** Of the literal. */
    char quote;
    /** The last 4 bytes, except those before the current comment or processing instruction. */
    uint32_t last;
} DtdScanner;

/** The _private data of the context of libxml2. */
typedef struct {
    DtdScanner dtd;
    /** The names that were chosen with addName(). */
    Table relevant[3];
    OpenElement *open;
    /** Whether each of those was reported, and whether all of its content is. */
    uint8_t *is_reported, *reports_content;
    int depth, open_size;
    int element_count;
    /** What was added to the element being reported. */
    int has_added_attribute, has_added_namespace;
    Attribute added_attribute;
    Namespace added_namespace;
    Attribute *attributes;
    Namespace *namespaces;
    int attributes_size, namespaces_size;
    /** The attributes to report of an element that isn't reported because of its name. */
    Attribute *selected;
    int selected_size;
    /** The last piece ended with "\r", which libxml2 only consumes with the next one. */
    int is_holding_back;
} State;

/** The next piece of the document: PIECE_SIZE in src/xml-parser.ts. */
static char input[16 * 1024];

EXPORT(getInput) char *get_input(void) { return input; }

EXPORT(getInputSize) int get_input_size(void) { return sizeof input; }

/**
 * src/xml-parser.ts only accepts the module with its own number: a browser can get another one from an old cache or deployment. Raise both with
 * every change of the module, also if only libxml2 or a patch changes. That covers what the exports and imports mean, and the values of
 * NameKind and Method.
 */
#define MODULE_VERSION 1

EXPORT(getVersion) int get_version(void) { return MODULE_VERSION; }

static State *state_of(void *context) { return ((xmlParserCtxt *)context)->_private; }

static void stop_if(int failed, void *context) {
    if (failed) {
        xmlStopParser(context);
    }
}

static void fail(void *context, const char *message) {
    report_error(message, xmlSAX2GetLineNumber(context), xmlSAX2GetColumnNumber(context));
    xmlStopParser(context);
}

static void reject(void *context, const char *message) {
    report_unsupported(message);
    xmlStopParser(context);
}

/** The limit of wasm/build.sh, for libxml2 and for this. */
#define TOO_MUCH_MEMORY "The document is too complex: it would take too much memory"

void out_of_memory(void) {
    report_unsupported(TOO_MUCH_MEMORY);
    __builtin_trap();
}

/** What to report of an element: all of it, only the xml:* attributes and those that were chosen, or nothing. @returns whether to report it */
static int select_relevant(xmlParserCtxt *context, State *state, Element *element) {
    int level = state->depth - 1;
    state->reports_content[level] = (level > 0 && state->reports_content[level - 1]) || table_has(&state->relevant[SUBTREES], element->local_name);
    if (state->reports_content[level] || table_has(&state->relevant[ELEMENTS], element->local_name)) {
        return 1;
    }
    int count = 0;
    for (int i = 0; i < element->attribute_count; i++) {
        const Attribute *attribute = element->attributes + i;
        // xml:* attributes are inherited in canonical XML
        if (attribute->prefix == context->str_xml || table_has(&state->relevant[ATTRIBUTES], attribute->local_name)) {
            if (count == state->selected_size) {
                state->selected_size = count * 2 + 8;
                state->selected = allocate(state->selected, state->selected_size * sizeof *state->selected);
            }
            state->selected[count++] = *attribute;
        }
    }
    element->attributes = state->selected;
    element->attribute_count = count;
    return count > 0 || state->depth == 1;
}

/** What Namespaces in XML forbids. libxml2 checks that in tags, but not in the default values of a DTD. */
static int has_forbidden_namespace(const xmlParserCtxt *context, const Element *element) {
    for (int i = 0; i < element->namespace_count; i++) {
        const xmlChar *prefix = element->namespaces[i].prefix, *uri = element->namespaces[i].uri;
        if ((prefix && !*uri) || prefix == context->str_xmlns || uri == context->str_xml_ns ||
            xmlStrEqual(uri, (const xmlChar *)"http://www.w3.org/2000/xmlns/")) {
            return 1;
        }
    }
    return 0;
}

static int has_long_uri(const Element *element) {
    for (int i = 0; i < element->namespace_count; i++) {
        if (strnlen((const char *)element->namespaces[i].uri, MAX_URI_LENGTH + 1) > MAX_URI_LENGTH) {
            return 1;
        }
    }
    return 0;
}

static void open_element(xmlParserCtxt *context, State *state, const Element *element) {
    if (state->depth == state->open_size) {
        state->open_size = state->open_size * 2 + 32;
        state->open = allocate(state->open, state->open_size * sizeof *state->open);
        state->is_reported = allocate(state->is_reported, state->open_size);
        state->reports_content = allocate(state->reports_content, state->open_size);
    }
    state->open[state->depth++] = (OpenElement){element->local_name,
                                                element->prefix,
                                                element->uri,
                                                state->element_count++,
                                                element->namespace_count > 0 ? (const xmlChar **)element->namespaces - context->nsTab : 0,
                                                element->namespace_count};
}

/** Add the attribute and namespace from xml-parser.ts. */
static void add_to_element(State *state, Element *element) {
    if (state->has_added_attribute) {
        if (state->attributes_size <= element->attribute_count) {
            state->attributes_size = element->attribute_count + 8;
            state->attributes = allocate(state->attributes, state->attributes_size * sizeof *state->attributes);
        }
        memcpy(state->attributes, element->attributes, element->attribute_count * sizeof *state->attributes);
        state->attributes[element->attribute_count++] = state->added_attribute;
        element->attributes = state->attributes;
    }
    if (state->has_added_namespace) {
        if (state->namespaces_size <= element->namespace_count) {
            state->namespaces_size = element->namespace_count + 8;
            state->namespaces = allocate(state->namespaces, state->namespaces_size * sizeof *state->namespaces);
        }
        if (element->namespace_count > 0) {
            memcpy(state->namespaces, element->namespaces, element->namespace_count * sizeof *state->namespaces);
        }
        state->namespaces[element->namespace_count++] = state->added_namespace;
        element->namespaces = state->namespaces;
    }
    state->has_added_attribute = state->has_added_namespace = 0;
}

static void on_start_element(void *context, const xmlChar *local_name, const xmlChar *prefix, const xmlChar *uri, int namespace_count,
                             const xmlChar **namespaces, int attribute_count, int defaulted_count, const xmlChar **attributes) {
    /* attribute_count includes the defaulted ones */
    (void)defaulted_count;
    State *state = state_of(context);
    if (state->depth == MAX_DEPTH) {
        fail(context, "Elements are nested more than 256 levels deep\n");
        return;
    }
    // LCOV_EXCL_START: takes a document of 4 GB, and a minute
    if (state->element_count == MAX_ELEMENTS) {
        reject(context, "The document has more than 1,000,000,000 elements");
        return;
    }
    // LCOV_EXCL_STOP
    const xmlParserCtxt *parser = context;
    Element element = {local_name,      prefix,          uri, (const Namespace *)namespaces, (const Attribute *)attributes, (const Namespace *)parser->nsTab,
                       namespace_count, attribute_count, parser->nsNr - namespace_count};
    if (parser->intSubName && has_forbidden_namespace(parser, &element)) {
        fail(context, "The DTD declares a namespace that is not allowed\n");
        return;
    }
    if (has_long_uri(&element)) {
        reject(context, "A namespace URI is longer than 2048 bytes");
        return;
    }
    open_element(context, state, &element);
    int depth = state->depth;
    Element reported = element;
    state->is_reported[depth - 1] = select_relevant(context, state, &reported);
    if (state->is_reported[depth - 1]) {
        if (report_start_element(local_name, prefix, uri, namespace_count, element.namespaces, reported.attribute_count, reported.attributes,
                                 state->open[depth - 1].index, depth)) {
            xmlStopParser(context);
            return;
        }
        add_to_element(state, &element);
    }
    stop_if(canonicalize_start_element(&element, depth), context);
}

static void on_end_element(void *context, const xmlChar *local_name, const xmlChar *prefix, const xmlChar *uri) {
    (void)uri;
    State *state = state_of(context);
    int depth = state->depth;
    int failed = canonicalize_end_element(local_name, prefix, depth);
    if (!failed && state->is_reported[depth - 1]) {
        failed = report_end_element(depth);
    }
    state->depth--;
    stop_if(failed, context);
}

/** Also for CDATA sections. */
static void on_text(void *context, const xmlChar *data, int length) {
    const State *state = state_of(context);
    int failed = state->depth > 0 && // LCOV_EXCL_LINE: libxml2 doesn't report text outside of the document element
                 state->reports_content[state->depth - 1] && report_text(data, length);
    stop_if(failed || canonicalize_text(data, length), context);
}

static void on_processing_instruction(void *context, const xmlChar *target, const xmlChar *data) {
    // in the DTD, it isn't content
    if (!xmlCtxtIsInSubset(context)) {
        stop_if(canonicalize_miscellaneous(target, data, state_of(context)->depth), context);
    }
}

static void on_comment(void *context, const xmlChar *text) { on_processing_instruction(context, NULL, text); }

/** Rejects other versions than XML 1.0. libxml2 itself reads 1.1 like 1.0. */
static void on_start_document(void *context) {
    if (!xmlStrEqual(xmlCtxtGetVersion(context), (const xmlChar *)"1.0")) {
        fail(context, "Only XML 1.0 is supported\n");
    } else {
        stop_if(report_start_document(xmlCtxtGetDeclaredEncoding(context)), context);
    }
}

/** With a DTD, libxml2 needs a document to keep the declarations in. No elements are ever added to it. */
static void on_start_document_with_dtd(void *context) {
    xmlSAX2StartDocument(context);
    on_start_document(context);
}

/** For a DTD without `allow_dtd`. */
static void on_unexpected_dtd(void *context, const xmlChar *name, const xmlChar *public_id, const xmlChar *system_id) {
    (void)name, (void)public_id, (void)system_id;
    reject(context, "XML documents with a DTD are not accepted, unless allowDtd is set");
}

static void on_error(void *data, const xmlError *error) {
    xmlParserCtxt *context = data;
    if (error->code == XML_WAR_NS_URI) {
        /*
         * A namespace name that isn't a URI, such as "urn:račun", is still well-formed. It must not count as an error: after 100
         * errors, libxml2 stops reporting those of namespaces, and after a single one, it ignores what follows the document element.
         */
        context->nbErrors--;
        context->errNo = XML_ERR_OK;
        // for the message that libxml2 has formatted, which takes longer than parsing the declaration
        stop_if(report_work(400), context);
    } else if (error->code == XML_ERR_NO_MEMORY) {
        reject(context, TOO_MUCH_MEMORY);
    } else if (error->level >= XML_ERR_ERROR) {
        // LCOV_EXCL_START: libxml2 only leaves out the message if it is out of memory
        report_error(error->message ? error->message : "", error->line, error->int2);
        // LCOV_EXCL_STOP
        xmlStopParser(context);
    }
}

static const xmlSAXHandler without_dtd = {
    .initialized = XML_SAX2_MAGIC,
    .startDocument = on_start_document,
    .internalSubset = on_unexpected_dtd,
    .startElementNs = on_start_element,
    .endElementNs = on_end_element,
    .characters = on_text,
    .cdataBlock = on_text,
    .comment = on_comment,
    .processingInstruction = on_processing_instruction,
};

/**
 * Only checks the declaration: the parser of libxml2 keeps default values and types itself. Don't call xmlSAX2AttributeDecl(), which takes
 * quadratic time for names such as "a:xmlns".
 */
static void on_attribute_declaration(void *context, const xmlChar *element, const xmlChar *name, int type, int default_type,
                                     const xmlChar *default_value, xmlEnumeration *values) {
    (void)default_type;
    xmlFreeEnumeration(values);
    // libxml2 only checks these in tags
    if (xmlValidateQName(element, 0) != 0 || xmlValidateQName(name, 0) != 0) {
        fail(context, "The DTD declares an attribute with a name that is not a qualified name\n");
    } else if (default_value && xmlStrEqual(name, (const xmlChar *)"xmlns:xml") && !xmlStrEqual(default_value, XML_XML_NAMESPACE)) {
        fail(context, "The DTD declares a namespace that is not allowed\n");
    } else if (type != XML_ATTRIBUTE_ID && xmlStrEqual(name, (const xmlChar *)"xml:id")) {
        fail(context, "xml:id has to be declared as an ID\n");
    }
}

/* What is external would silently be left out by libxml2. */

static void reject_external(void *context) {
    reject(context, "A DTD with an external subset, external entities or parameter entities is not supported");
}

static void on_dtd(void *context, const xmlChar *name, const xmlChar *public_id, const xmlChar *system_id) {
    if (public_id || system_id) {
        reject_external(context);
    } else {
        xmlSAX2InternalSubset(context, name, NULL, NULL);
    }
}

/** Unparsed entities aren't reported here. They can only be named in attribute values. */
static void on_entity_declaration(void *context, const xmlChar *name, int type, const xmlChar *public_id, const xmlChar *system_id,
                                  xmlChar *content) {
    if (type == XML_INTERNAL_GENERAL_ENTITY) {
        xmlSAX2EntityDecl(context, name, type, public_id, system_id, content);
    } else {
        reject_external(context);
    }
}

/** libxml2 doesn't check that the notation is there. */
static void on_unparsed_entity(void *context, const xmlChar *name, const xmlChar *public_id, const xmlChar *system_id, const xmlChar *notation) {
    if (notation) {
        xmlSAX2UnparsedEntityDecl(context, name, public_id, system_id, notation);
    } else {
        fail(context, "NDATA needs the name of a notation\n");
    }
}

static xmlEntity *on_parameter_entity(void *context, const xmlChar *name) {
    (void)name;
    reject_external(context);
    return NULL;
}

static const xmlSAXHandler with_dtd = {
    .initialized = XML_SAX2_MAGIC,
    .startDocument = on_start_document_with_dtd,
    .internalSubset = on_dtd,
    .isStandalone = xmlSAX2IsStandalone,
    .hasInternalSubset = xmlSAX2HasInternalSubset,
    .hasExternalSubset = xmlSAX2HasExternalSubset,
    .getEntity = xmlSAX2GetEntity,
    .getParameterEntity = on_parameter_entity,
    .entityDecl = on_entity_declaration,
    .notationDecl = xmlSAX2NotationDecl,
    .attributeDecl = on_attribute_declaration,
    .elementDecl = xmlSAX2ElementDecl,
    .unparsedEntityDecl = on_unparsed_entity,
    .startElementNs = on_start_element,
    .endElementNs = on_end_element,
    .characters = on_text,
    .cdataBlock = on_text,
    .comment = on_comment,
    .processingInstruction = on_processing_instruction,
};

/** @returns NULL if out of memory */
EXPORT(createParser) xmlParserCtxt *create_parser(int allow_dtd) {
    xmlParserCtxt *context = xmlCreatePushParserCtxt((xmlSAXHandler *)(allow_dtd ? &with_dtd : &without_dtd), NULL, NULL, 0, NULL);
    // LCOV_EXCL_START: out of memory
    if (!context) {
        return NULL;
    }
    // LCOV_EXCL_STOP
    xmlCtxtSetErrorHandler(context, on_error, context);
    /* NOENT expands entities in attribute values, and reports "&" in them as is, not as "&#38;" */
    int options = XML_PARSE_NOENT | XML_PARSE_NONET | XML_PARSE_NO_XXE;
    State *state = calloc(1, sizeof *state);
    /* the input is always UTF-8, whatever the XML declaration says */
    // LCOV_EXCL_START: out of memory
    if (!state || xmlCtxtSetOptions(context, allow_dtd ? options | XML_PARSE_DTDATTR : options) != 0 ||
        xmlSwitchEncoding(context, XML_CHAR_ENCODING_UTF8) != 0) {
        return NULL;
    }
    // LCOV_EXCL_STOP
    state->dtd.state = allow_dtd ? DECLARATIONS : AFTER_DTD;
    context->_private = state;
    return context;
}

/**
 * Replace quotes, "]" and "<" in the comments and processing instructions of the internal subset by "!", which can't make something malformed
 * well-formed. The push parser of libxml2 looks for the end of the subset before it reads it, and these characters can make it start too early
 * or wait for the end of the document.
 *
 * Also normalize the line breaks in the literals of the subset, which libxml2 doesn't do in the value of an entity.
 *
 * @returns the new length
 */
static int simplify_dtd(DtdScanner *self, char *data, int length) {
    char *start = data, *end = data + length, *out = data;
    for (; data < end && self->state != AFTER_DTD; data++) {
        char c = *data;
        int follows_cr = (self->last & 0xff) == '\r';
        self->last = self->last << 8 | (uint8_t)c;
        if (self->state == LITERAL && self->is_in_subset && (c == '\r' || c == '\n')) {
            if (c == '\r' || !follows_cr) {
                *out++ = '\n';
            }
            continue;
        }
        switch (self->state) {
        case DECLARATIONS:
            if ((self->last & 0xffff) == ('<' << 8 | '?')) {
                self->state = PROCESSING_INSTRUCTION;
                self->last = 0;
            } else if (self->last == ('<' << 24 | '!' << 16 | '-' << 8 | '-')) {
                self->state = COMMENT;
                self->last = 0;
            } else if (c == '"' || c == '\'') {
                self->state = LITERAL;
                self->quote = c;
            } else if (c == '[' || c == ']') {
                self->is_in_subset = c == '[';
            } else if (c == '>' && !self->is_in_subset) {
                self->state = AFTER_DTD;
            }
            break;
        case LITERAL:
            if (c == self->quote) {
                self->state = DECLARATIONS;
            }
            break;
        default:
            if (self->state == COMMENT ? (self->last & 0xffffff) == ('-' << 16 | '-' << 8 | '>') : (self->last & 0xffff) == ('?' << 8 | '>')) {
                self->state = DECLARATIONS;
            } else if (self->is_in_subset && (c == '"' || c == '\'' || c == ']' || c == '<')) {
                c = '!';
            }
        }
        *out++ = c;
    }
    memmove(out, data, end - data);
    return out - start + (end - data);
}

/** Parse the first `length` bytes of the input buffer. @returns 0 unless the document is malformed or the parser was stopped */
EXPORT(parse) int parse(xmlParserCtxt *context, int length, int is_last) {
    State *state = state_of(context);
    // src/parse.ts has removed one; libxml2 would skip another
    if (context->instate == XML_PARSER_START && length >= 3 && memcmp(input, "\xEF\xBB\xBF", 3) == 0) {
        fail(context, "The document has more than one byte order mark\n");
        return XML_ERR_DOCUMENT_START;
    }
    length = simplify_dtd(&state->dtd, input, length);
    state->is_holding_back = length > 0 && !is_last && input[length - 1] == '\r';
    int status = xmlParseChunk(context, input, length, is_last);
    if (status == 0 && is_last) {
        canonicalize_end_document();
    }
    return status;
}

/* ---- For src/xml-parser.ts. Strings are passed one after another in a buffer, with their lengths. ---- */

static char *strings;
static int strings_size;

/** Buffer for the strings of the next call. */
EXPORT(getStrings) char *get_strings(int size) {
    if (size > strings_size) {
        strings_size = size + 1024;
        strings = allocate(strings, strings_size);
    }
    return strings;
}

/** @param length -1 for NULL @returns the string, interned in the dictionary of the parser */
static const xmlChar *take_string(xmlParserCtxt *context, int *offset, int length) {
    if (length < 0) {
        return NULL;
    }
    // empty strings aren't interned
    const xmlChar *string = length == 0 ? (const xmlChar *)"" : xmlDictLookup(context->dict, (const xmlChar *)strings + *offset, length);
    if (!string) {
        out_of_memory();
    }
    *offset += length;
    return string;
}

/** Report the elements that have this local name, or an attribute that has it. To be called before the first event. */
EXPORT(addName) void add_name(xmlParserCtxt *context, NameKind kind, int length) {
    int offset = 0;
    const xmlChar *name = take_string(context, &offset, length);
    *table_at(&state_of(context)->relevant[kind], name) = name;
}

EXPORT(addCanonicalizer) Canonicalizer *add_canonicalizer(xmlParserCtxt *context, int id, Method method, int with_comments) {
    /* str_xml isn't set before the parser starts */
    const xmlChar *xml = xmlDictLookup(context->dict, (const xmlChar *)"xml", 3);
    // LCOV_EXCL_START: out of memory
    if (!xml) {
        out_of_memory();
    }
    // LCOV_EXCL_STOP
    return canonicalizer_create(id, method, with_comments, xml);
}

EXPORT(addListedPrefix) void add_listed_prefix(xmlParserCtxt *context, Canonicalizer *canonicalizer, int only_checked, int length) {
    int offset = 0;
    canonicalizer_add_prefix(canonicalizer, take_string(context, &offset, length), only_checked);
}

/** Add an xml:* attribute that the element being reported gets from its ancestors, or loses if the value is NULL. */
EXPORT(inheritAttribute) void inherit_attribute(xmlParserCtxt *context, Canonicalizer *canonicalizer, int local_name_length, int value_length) {
    int offset = 0;
    const xmlChar *local_name = take_string(context, &offset, local_name_length);
    const xmlChar *value = value_length < 0 ? NULL : memcpy(allocate(NULL, value_length + 1), strings + offset, value_length);
    canonicalizer_inherit(canonicalizer, &(Attribute){local_name, context->str_xml, context->str_xml_ns, value, value + value_length});
}

/** Start with the element being reported, or before the first event, with the whole document. */
EXPORT(beginCanonicalizer) void begin_canonicalizer(xmlParserCtxt *context, Canonicalizer *canonicalizer) {
    canonicalizer_begin(canonicalizer, state_of(context)->depth);
}

/** Don't report the content of the element being reported, except for what was chosen with addName(). */
EXPORT(skipContent) void skip_content(xmlParserCtxt *context) {
    State *state = state_of(context);
    state->reports_content[state->depth - 1] = 0;
}

EXPORT(skipElement) void skip_element(xmlParserCtxt *context, Canonicalizer *canonicalizer) {
    canonicalizer_skip(canonicalizer, state_of(context)->depth);
}

/** Add an attribute to the element being reported, for the canonicalizers. */
EXPORT(addAttribute) void add_attribute(xmlParserCtxt *context, int local_name_length, int prefix_length, int uri_length, int value_length) {
    State *state = state_of(context);
    int offset = 0;
    Attribute *attribute = &state->added_attribute;
    attribute->local_name = take_string(context, &offset, local_name_length);
    attribute->prefix = take_string(context, &offset, prefix_length);
    attribute->uri = take_string(context, &offset, uri_length);
    attribute->value = take_string(context, &offset, value_length);
    attribute->value_end = attribute->value + value_length;
    state->has_added_attribute = 1;
}

/** Add a namespace declaration to the element being reported, for the canonicalizers. */
EXPORT(addNamespace) void add_namespace(xmlParserCtxt *context, int prefix_length, int uri_length) {
    State *state = state_of(context);
    int offset = 0;
    state->added_namespace.prefix = take_string(context, &offset, prefix_length);
    state->added_namespace.uri = take_string(context, &offset, uri_length);
    state->has_added_namespace = 1;
}

EXPORT(getOpenElements) const OpenElement *get_open_elements(xmlParserCtxt *context) { return state_of(context)->open; }

/** What `first_namespace` is an index of. */
EXPORT(getNamespaces) const xmlChar **get_namespaces(xmlParserCtxt *context) { return context->nsTab; }

/**
 * Number of bytes that the parser has been given but not consumed. While it reports the start of an element, it is before the ">"
 * or "/>", and while it reports the end, after that. @returns -1 within an entity
 */
EXPORT(getUnread) int get_unread(xmlParserCtxt *context) {
    if (context->inputNr != 1) {
        return -1;
    }
    return context->input->end - context->input->cur + state_of(context)->is_holding_back;
}

/** Length of the current tag up to the position of the parser. @returns -1 if its start is no longer in the buffer */
EXPORT(getTagLength) int get_tag_length(xmlParserCtxt *context) {
    const xmlChar *cur = context->input->cur;
    // libxml2 keeps a tag in its buffer until it has been reported
    for (const xmlChar *start = cur - 1; start >= context->input->base; start--) { // LCOV_EXCL_LINE
        if (*start == '<') {
            return cur - start;
        }
    }
    return -1; // LCOV_EXCL_LINE
}

/** Whether the element whose start is being reported has an empty-element tag. */
EXPORT(isEmptyTag) int is_empty_tag(xmlParserCtxt *context) { return *context->input->cur == '/'; }
