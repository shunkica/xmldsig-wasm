// What src/xml-parser.ts reports.
import type { EventFilter, XmlVisitor } from "../../src/parse.ts";
import { XmlParser } from "../../src/xml-parser.ts";
import { elementNames } from "./helpers.ts";

interface ReadOptions {
    allowDtd?: boolean;
    pieceSize?: number;
}

/** Without a filter among the handlers, everything is reported. */
export function readXml(xml: string, handlers: Partial<XmlVisitor> = {}, { allowDtd = false, pieceSize = Infinity }: ReadOptions = {}): void {
    const everything = { elements: [], subtrees: elementNames(xml).slice(0, 1), attributes: [] };
    const parser = new XmlParser({ filter: everything, startElement() {}, ...handlers }, { allowDtd });
    const bytes = Buffer.from(xml);
    for (let offset = 0; offset < bytes.length; offset += pieceSize) {
        parser.push(bytes.subarray(offset, offset + pieceSize));
    }
    parser.finish();
}

/** What the visitor gets, with adjacent text joined, since that depends on how the document is split. */
export function eventsOf(xml: string, options: ReadOptions & { filter?: EventFilter } = {}): unknown[] {
    const events: unknown[][] = [];
    readXml(
        xml,
        {
            ...(options.filter ? { filter: options.filter } : {}),
            startElement: ({ parent, ...element }) => events.push(["start", parent?.index, element]),
            endElement: ({ index }) => events.push(["end", index]),
            text(data) {
                const last = events.at(-1);
                if (last?.[0] === "text") {
                    last[1] = Buffer.concat([last[1] as Buffer, data]);
                } else {
                    events.push(["text", Buffer.from(data)]);
                }
            }
        },
        options
    );
    return events.map(event => event.map(value => (Buffer.isBuffer(value) ? value.toString() : value)));
}

export function valueOf(value: string): string | undefined {
    let result: string | undefined;
    readXml(`<a b="${value}"/>`, { startElement: ({ attributes }) => (result = attributes[0].value) });
    return result;
}
