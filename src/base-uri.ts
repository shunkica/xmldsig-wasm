// "join-URI-References" of Canonical XML 1.1 (https://www.w3.org/TR/xml-c14n11/#DocSubsets): RFC 3986 section 5.2, but the base
// may be relative.

const URI_REFERENCE = /^(?:([^:/?#]+):)?(?:\/\/([^/?#]*))?([^?#]*)(?:\?([^#]*))?/;

/** A path without dot segments, except for leading "../". */
export class NormalizedPath {
    private readonly isAbsolute: boolean;
    /** Number of leading "../" segments. */
    private readonly up: number;
    private readonly rest: string;

    private constructor(isAbsolute: boolean, up: number, rest: string) {
        this.isAbsolute = isAbsolute;
        this.up = up;
        this.rest = rest;
    }

    /** "Remove Dot Segments" of RFC 3986, but keeps leading "../" and merges consecutive slashes. */
    static from(path: string): NormalizedPath {
        const isAbsolute = path.startsWith("/");
        const all = path.split("/");
        const segments: string[] = [];
        let up = 0;
        for (const segment of all) {
            if (segment === "..") {
                if (segments.length > 0) {
                    segments.pop();
                } else if (!isAbsolute) {
                    up++;
                }
            } else if (segment !== "" && segment !== ".") {
                segments.push(segment);
            }
        }
        if (segments.length > 0 && ["", ".", ".."].includes(all.at(-1)!)) {
            segments.push("");
        }
        return new NormalizedPath(isAbsolute, up, segments.join("/"));
    }

    get isEmpty(): boolean {
        return !this.isAbsolute && this.up === 0 && this.rest === "";
    }

    /** Equivalent to normalizing `directory + this`. */
    in(directory: string): NormalizedPath {
        if (this.isAbsolute) {
            return this;
        }
        const base = NormalizedPath.from(directory);
        const segments = base.rest.split("/").slice(0, -1);
        const remaining = segments.slice(0, Math.max(segments.length - this.up, 0));
        const up = base.isAbsolute ? 0 : base.up + Math.max(this.up - segments.length, 0);
        return new NormalizedPath(base.isAbsolute, up, remaining.map(segment => `${segment}/`).join("") + this.rest);
    }

    toString(): string {
        return (this.isAbsolute ? "/" : "") + "../".repeat(this.up) + this.rest;
    }
}

interface UriReference {
    scheme: string | undefined;
    authority: string | undefined;
    path: string;
    query: string | undefined;
}

/** Combine `xml:base` values, given from the innermost element outwards. Takes linear time. */
export function joinBaseUris(values: readonly string[]): string {
    if (values.length === 1) {
        return values[0];
    }
    let { scheme, authority, path, query } = parseReference(values[0]);
    // undefined while the path is unchanged
    let normalized: NormalizedPath | undefined;
    for (const value of values.slice(1)) {
        const base = parseReference(value);
        const isRelative = scheme === undefined && authority === undefined;
        if (isRelative && (normalized ? normalized.isEmpty : path === "")) {
            path = base.path;
            normalized = undefined;
            query ??= base.query;
        } else {
            normalized ??= NormalizedPath.from(path);
            if (isRelative) {
                normalized = normalized.in(directoryOf(base));
            }
        }
        if (scheme === undefined) {
            scheme = base.scheme;
            authority ??= base.authority;
        }
    }
    return [
        scheme === undefined ? "" : `${scheme}:`,
        authority === undefined ? "" : `//${authority}`,
        String(normalized ?? path),
        query === undefined ? "" : `?${query}`
    ].join("");
}

function parseReference(value: string): UriReference {
    const [, scheme, authority, path, query] = URI_REFERENCE.exec(value)!;
    return { scheme, authority, path: /(^|\/)\.\.$/.test(path) ? `${path}/` : path, query };
}

function directoryOf({ authority, path }: UriReference): string {
    return authority !== undefined && path === "" ? "/" : path.slice(0, path.lastIndexOf("/") + 1);
}
