# Security

Please don't report vulnerabilities in public issues. Write to shunkica.dev@gmail.com instead, with a document or code that shows
the problem.

Only the latest version gets security fixes.

## libxml2

The WebAssembly module has libxml2 2.15.4 with three small changes: for [namespaces](wasm/libxml2-namespaces.patch), for
[carriage returns in entities](wasm/libxml2-carriage-returns.patch) and for the [length of names](wasm/platform.h). It has only the
XML parser, and no access to files or the network. XPath, XInclude, schemas, DTD validation, catalogs, HTML and the reader and writer
are not compiled in. A scanner that goes by the version may list vulnerabilities in those parts. [wasm/build.sh](wasm/build.sh) has the
exact options.
