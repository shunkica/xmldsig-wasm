// src/xml-parser.ts, the interface to libxml2.wasm.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, test } from "node:test";
import { CANONICALIZATION, XmlParseError } from "../../src/index.ts";
import type { ElementNode, EventFilter } from "../../src/parse.ts";
import { MODULE_VERSION, parserModule, PIECE_SIZE } from "../../src/xml-parser.ts";
import type { XmlParser } from "../../src/xml-parser.ts";
import { eventsOf, readXml, valueOf } from "../support/events.ts";
import { canonicalize } from "../support/helpers.ts";

const tooMuchMemory = /^XmlSignatureError: The document is too complex: it would take too much memory/;

const wasm = readFileSync(new URL("../../src/libxml2.wasm", import.meta.url));

describe("module", () => {
    test("a module that has changed has another version number", () => {
        const sha256 = createHash("sha256").update(wasm).digest("hex");
        assert.deepEqual(
            { version: MODULE_VERSION, sha256 },
            { version: 1, sha256: "539d8ec47c60bdee57f8a26a02f4e536c9fd6278c321ce4f2d6bb013099384ce" },
            "src/libxml2.wasm has changed: raise MODULE_VERSION in wasm/parser.c and src/xml-parser.ts, build it again, and only then replace " +
                `both values in this test. Now they are ${MODULE_VERSION} and ${sha256}`
        );
    });

    test("the module can only call what xml-parser.ts gives it", () => {
        const module = new WebAssembly.Module(wasm);
        const imports = WebAssembly.Module.imports(module).map(({ module, name }) => `${module}.${name}`);
        assert.deepEqual(imports.sort(), [
            "canonicalizer.output",
            "canonicalizer.relativeUri",
            "canonicalizer.work",
            "env.emscripten_notify_memory_growth",
            "platform.random",
            "visitor.endElement",
            "visitor.error",
            "visitor.startDocument",
            "visitor.startElement",
            "visitor.text",
            "visitor.unsupported"
        ]);
    });
});

describe("events", () => {
    test("reports the same however the document is split", () => {
        const xml =
            '<?xml version="1.0"?><!-- 1 --><?p?><č:r xmlns:č="urn:č" xmlns="urn:d" č:a="ž&amp;&#x1F600;" a=\'"\'>\r\n1 &lt; 2 😀' +
            '<b xmlns=""><![CDATA[<č>]]></b><!--č--><?pi some data ?></č:r><!-- 2 -->';
        const expected = eventsOf(xml);
        assert.deepEqual(expected, [
            [
                "start",
                undefined,
                {
                    localName: "r",
                    prefix: "č",
                    namespaceUri: "urn:č",
                    declarations: [
                        ["č", "urn:č"],
                        ["", "urn:d"]
                    ],
                    attributes: [
                        { localName: "a", prefix: "č", namespaceUri: "urn:č", value: "ž&😀" },
                        { localName: "a", prefix: null, namespaceUri: null, value: '"' }
                    ],
                    index: 0
                }
            ],
            ["text", "\n1 < 2 😀"],
            ["start", 0, { localName: "b", prefix: null, namespaceUri: null, declarations: [["", ""]], attributes: [], index: 1 }],
            ["text", "<č>"],
            ["end", 1],
            ["end", 0]
        ]);
        for (let pieceSize = 1; pieceSize < 40; pieceSize++) {
            assert.deepEqual(eventsOf(xml, { pieceSize }), expected, `pieces of ${pieceSize} bytes`);
        }
    });

    test("converts strings like Node.js does, wherever they are divided", () => {
        const check = (xml: string) => {
            const expected = Buffer.from(xml).toString().replace(/\r\n?/g, "\n");
            assert.equal(canonicalize(xml, CANONICALIZATION.C14N), expected);
        };
        for (const text of ["š", "€", "😀", "x😀", "š😀", "€😀", "\r\n", "\r", "&amp;", "ab"]) {
            // each code unit and each byte comes last in the first piece that is converted, and in the second one
            for (let offset = 0; offset <= Buffer.byteLength(text) + 1; offset++) {
                let xml = "<r>";
                for (const end of [PIECE_SIZE, 2 * PIECE_SIZE]) {
                    xml = xml.padEnd(end - offset, "x") + text.repeat(3);
                }
                check(`${xml}</r>`);
            }
        }
        for (const character of ["\u{7f}", "\u{80}", "\u{7ff}", "\u{800}", "\u{d7ff}", "\u{e000}", "\u{fffd}", "\u{10000}", "\u{10ffff}"]) {
            for (let before = 0; before < 34; before++) {
                for (const after of [0, 1, 15, 16, 17, 40]) {
                    check(`<r>${"a".repeat(before)}${character}${"b".repeat(after)}${character}</r>`);
                }
            }
        }
    });

    test("keeps attribute values as they are, whatever their length", () => {
        for (let length = 0; length < 40; length++) {
            const ascii = "x".repeat(length);
            for (const value of [ascii, `${ascii}č`, `😀${ascii}`, `\ufeff${ascii}`]) {
                assert.equal(valueOf(value), value);
            }
        }
        const long = "č".repeat(3_000_000);
        assert.equal(valueOf(long), long);
    });

    test("tells apart more names than it remembers", () => {
        const names = Array.from({ length: 10_000 }, (_, i) => `n${i}`);
        const seen: string[] = [];
        const elements = names.map(name => `<${name}/>`).join("");
        readXml(`<r>${elements}${elements}</r>`, { startElement: ({ localName }) => seen.push(localName) });
        assert.deepEqual(seen, ["r", ...names, ...names]);
    });
});

describe("filter", () => {
    test("only reports what the filter says, and where that is", () => {
        const xml =
            '<r><a/>1<p:b xmlns:p="urn:p" x="1">2<c>3<d>4</d></c></p:b><c><n:a xmlns:n="urn:n" n:Id="i"/></c><e><f xml:lang="hr"/><g>5<a>6</a></g>7</e></r>';
        const names = (filter: Partial<EventFilter>) =>
            eventsOf(xml, { filter: { elements: [], subtrees: [], attributes: [], ...filter } }).map(event => {
                const [type, parent, element] = event as [string, unknown, { localName: string; index: number } | undefined];
                return element ? `${parent}>${element.localName}${element.index}` : `${type} ${parent}`;
            });
        assert.deepEqual(names({}), ["undefined>r0", "7>f8", "end 8", "end 0"]);
        assert.deepEqual(names({ elements: ["d", "nowhere"] }), ["undefined>r0", "3>d4", "end 4", "7>f8", "end 8", "end 0"]);
        assert.deepEqual(names({ attributes: ["Id"] }), ["undefined>r0", "5>a6", "end 6", "7>f8", "end 8", "end 0"]);
        const [f, ...subtree] = names({ subtrees: ["b", "g"] }).slice(-7, -1);
        assert.deepEqual([f, ...subtree], ["7>g9", "text 5", "9>a10", "text 6", "end 10", "end 9"]);

        // an ancestor that isn't reported has no attributes
        const elements: ElementNode[] = [];
        readXml(xml, { filter: { elements: ["d"], subtrees: [], attributes: [] }, startElement: element => elements.push(element) });
        const { localName, prefix, namespaceUri, declarations, attributes } = elements[1].parent!.parent!;
        assert.deepEqual([localName, prefix, namespaceUri, declarations, attributes], ["b", "p", "urn:p", [["p", "urn:p"]], []]);
    });

    test("skips the content of an element, except for what the filter has", () => {
        const xml =
            '<r><s><skip Id="1">text<x/><e><x>text</x></e><s>kept<x/><skip><x/></skip><x/></s><x Id="2"/>text</skip>kept<x/></s><x/><skip><s/></skip></r>';
        const events: string[] = [];
        let parser!: XmlParser;
        readXml(xml, {
            filter: { elements: ["e"], subtrees: ["s"], attributes: ["Id"] },
            attach: attached => (parser = attached),
            startElement({ localName, attributes }) {
                events.push(localName + attributes.map(({ value }) => value).join());
                if (localName === "skip") {
                    parser.skipContent();
                }
            },
            endElement: ({ localName }) => events.push(`/${localName}`),
            text: data => events.push(`"${Buffer.from(data).toString()}"`)
        });
        const inner = 's "kept" x /x skip /skip x /x /s';
        assert.equal(events.join(" "), `r s skip1 e /e ${inner} x2 /x /skip "kept" x /x /s s /s /r`);
    });
});

describe("exceptions", () => {
    test("stops at what a visitor throws, and throws that", () => {
        const failure = new Error("no");
        const fail = () => {
            throw failure;
        };
        const xml = "<r>text<![CDATA[cdata]]></r>";
        for (const event of ["attach", "startElement", "endElement", "text"]) {
            let ends = 0;
            assert.throws(
                () => readXml(xml, { endElement: () => ends++, [event]: fail }),
                (error: unknown) => error === failure
            );
            assert.equal(ends, 0, `an event was reported after ${event} threw`);
        }
    });
});

describe("canonicalizers", () => {
    test("adds an attribute and a namespace to the canonical form of an element", () => {
        const chunks: Buffer[] = [];
        let parser!: XmlParser;
        readXml("<r><e b=''/></r>", {
            attach(attached) {
                parser = attached;
                parser.addCanonicalizer("inclusive", false, [], chunk => chunks.push(Buffer.from(chunk)));
                parser.beginCanonicalizer(0);
            },
            startElement({ localName }) {
                if (localName === "e") {
                    parser.addAttribute({ localName: "a", prefix: "p", namespaceUri: "urn:p", value: "" }, false);
                }
            }
        });
        assert.equal(Buffer.concat(chunks).toString(), '<r><e xmlns:p="urn:p" b="" p:a=""></e></r>');
    });

    test("stops the others if what receives the output of one throws", () => {
        const failure = new Error("no");
        /** Which of the two get to write something. Both are for the document element, or for the document. */
        const writing = (xml: string, isDocument: boolean): number[] => {
            let parser!: XmlParser;
            const ids = new Set<number>();
            const begin = () => [0, 1].forEach(id => parser.beginCanonicalizer(id));
            const attach = (attached: XmlParser) => {
                parser = attached;
                [0, 1].forEach(id =>
                    parser.addCanonicalizer("inclusive", false, [], () => {
                        ids.add(id);
                        throw failure;
                    })
                );
                if (isDocument) {
                    begin();
                }
            };
            const startElement = isDocument ? () => {} : begin;
            assert.throws(
                () => readXml(xml, { attach, startElement }),
                (error: unknown) => error === failure
            );
            return [...ids];
        };
        // the output is written when there are 32 KB of it, and at the end
        const long = "x".repeat(40_000);
        const name = "n".repeat(100);
        for (const xml of [
            "<r/>",
            `<r a="${long}"/>`,
            `<r>${long}</r>`,
            `<r><?x ${long}?></r>`,
            `<${name}>`.repeat(200) + `</${name}>`.repeat(200)
        ]) {
            // the latest is the first
            assert.deepEqual([writing(xml, true), writing(xml, false)], [[1], [1]], xml.slice(0, 20));
        }
    });
});

describe("instances of the module", () => {
    test("a visitor can use another parser, which doesn't share its memory", () => {
        const long = "x".repeat(9_000_000);
        const seen: string[] = [];
        readXml(`<r a="1">${"<e b='2'>text</e>".repeat(3)}</r>`, {
            startElement: ({ localName, attributes }) => seen.push(`${localName} ${attributes[0].value}`),
            endElement: ({ localName }) => {
                seen.push(`/${localName} ${valueOf(long)?.length}`);
                assert.throws(() => readXml("<inner>"), XmlParseError);
            },
            text(data) {
                const { buffer } = data;
                readXml(`<r a="${long}">${long}</r>`, { text: other => assert.notEqual(other.buffer, buffer) });
                seen.push(Buffer.from(data).toString());
            }
        });
        assert.deepEqual(seen, ["r 1", ...Array(3).fill(["e 2", "text", "/e 9000000"]).flat(), "/r 9000000"]);
    });

    test("resets the memory after each document", () => {
        const imports: Record<string, Record<string, () => number>> = {};
        for (const { module, name } of WebAssembly.Module.imports(parserModule!)) {
            (imports[module] ??= {})[name] = () => 0;
        }
        const { memory, _initialize } = new WebAssembly.Instance(parserModule!, imports).exports;
        (_initialize as () => void)();
        const initial = Buffer.from((memory as WebAssembly.Memory).buffer);

        const memoryAfter = (xml: string, onText = (_parser: XmlParser): void => {}) => {
            let parser!: XmlParser;
            let used!: ArrayBufferLike;
            const attach = (attached: XmlParser) => (parser = attached);
            const text = ({ buffer }: Uint8Array) => {
                used = buffer;
                onText(parser);
            };
            try {
                readXml(xml, { attach, text }, { allowDtd: true });
            } catch {
                // some documents are malformed, or make the visitor throw
            }
            assert.throws(() => parser.position, /already finished/);
            return used;
        };
        const first = memoryAfter("<r>marker</r>");
        const throws = () => assert.fail();
        for (const used of [
            first,
            memoryAfter(`<r>${"<marker a='marker'>marker</marker>".repeat(500)}</r>`),
            memoryAfter('<!DOCTYPE r [<!ENTITY e "marker"><!ATTLIST r a CDATA "marker">]><r>&e;</r>'),
            memoryAfter("<r>marker<marker></r>"),
            memoryAfter("<r>marker<marker/></r>", throws),
            memoryAfter("<r>marker<marker/></r>", parser => parser.stop())
        ]) {
            assert.equal(used, first);
            assert.ok(Buffer.from(used).equals(initial));
        }
        // memory that has grown isn't used again
        memoryAfter(`<r>marker<a b="${"x".repeat(1_000_000)}"/></r>`);
        assert.equal(memoryAfter("<r>marker</r>").byteLength, initial.length);
    });

    test("says so if there is not enough memory before the document begins", () => {
        const prefixes = function* () {
            for (let i = 0; ; i++) {
                yield "x".repeat(900) + i;
            }
        };
        const attach = (parser: XmlParser) => void parser.addCanonicalizer("exclusive", false, prefixes(), () => {});
        assert.throws(() => readXml("<r/>", { attach }), tooMuchMemory);
        readXml("<r/>");
    });

    test("says so if there is not enough memory while a document is parsed", () => {
        // each of them takes memory for its output when it begins
        const begin = (parser: XmlParser) => parser.beginCanonicalizer(parser.addCanonicalizer("inclusive", false, [], () => {}));
        let count = 0;
        const beginAll = (parser: XmlParser) => {
            for (; ; count++) {
                begin(parser);
            }
        };
        assert.throws(() => readXml("<r/>", { attach: beginAll }), tooMuchMemory);
        // as many as there is memory for, which need more of it for the namespace
        const beginMost = (parser: XmlParser) => {
            for (let i = 0; i < count; i++) {
                begin(parser);
            }
        };
        assert.throws(() => readXml('<r xmlns="urn:x"/>', { attach: beginMost }), tooMuchMemory);
        readXml("<r/>");
    });
});
