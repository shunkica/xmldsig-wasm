/** NCName (https://www.w3.org/TR/xml-names/), for regular expressions with the flag "u". */
const NAME_START =
    "A-Z_a-z\\u{C0}-\\u{D6}\\u{D8}-\\u{F6}\\u{F8}-\\u{2FF}\\u{370}-\\u{37D}\\u{37F}-\\u{1FFF}\\u{200C}\\u{200D}\\u{2070}-\\u{218F}\\u{2C00}-\\u{2FEF}\\u{3001}-\\u{D7FF}\\u{F900}-\\u{FDCF}\\u{FDF0}-\\u{FFFD}\\u{10000}-\\u{EFFFF}";
export const NCNAME_PATTERN = `[${NAME_START}][${NAME_START}\\-.0-9\\u{B7}\\u{300}-\\u{36F}\\u{203F}\\u{2040}]*`;

const NCNAME = new RegExp(`^${NCNAME_PATTERN}$`, "u");

export const isNcName = (name: string): boolean => NCNAME.test(name);
