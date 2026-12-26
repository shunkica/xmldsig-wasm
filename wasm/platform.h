/*
 * Included before each file of libxml2. Limits the length of names, and removes all access to files and stderr.
 *
 * Don't replace vsnprintf() with vsniprintf(): that of Emscripten 7.0.5 writes to address 0.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * Maximum length of names: 1000 bytes, or 200 if there is a DTD, with which libxml2 hashes the name of an element again for each of its
 * attributes (https://gitlab.gnome.org/GNOME/libxml2/-/issues/659). Once that is fixed, use 1000 for both; "limits the length of names" in
 * test/performance/parser.test.ts tests it.
 *
 * The limit also applies to enumerated values and to the identifiers of notations and unparsed entities, which can have about 190.
 */
#define IN_LIBXML
#include <libxml/parserInternals.h>
#undef XML_MAX_NAME_LENGTH
#define XML_MAX_NAME_LENGTH (ctxt->intSubName != NULL ? 200 : 1000)

#define open(...) (errno = ENOENT, -1)
#define read(...) (errno = EBADF, -1)
#define write(...) (errno = EBADF, -1)
#define close(...) (errno = EBADF, -1)
#define fopen(...) (errno = ENOENT, (FILE *)NULL)
#define fclose(...) EOF
#define fflush(...) EOF
#define fread(...) 0
#define fwrite(...) 0
#define fprintf(...) 0
#define vfprintf(...) 0
#undef stdin
#undef stdout
#undef stderr
#define stdin ((FILE *)NULL)
#define stdout ((FILE *)NULL)
#define stderr ((FILE *)NULL)

/*
 * Random seed of the hash tables. Needed because CMake doesn't find getentropy() in Emscripten, and libxml2 then uses the time.
 */
__attribute__((import_module("platform"), import_name("random"))) void platform_random(void *buffer, size_t length);

static inline int platform_getentropy(void *buffer, size_t length) {
    platform_random(buffer, length);
    return 0;
}
#define getentropy platform_getentropy
