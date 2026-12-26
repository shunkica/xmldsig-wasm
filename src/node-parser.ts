import { readFileSync } from "node:fs";
import { parserModule, setParserModule } from "./xml-parser.ts";

if (!parserModule) {
    setParserModule(new WebAssembly.Module(readFileSync(new URL("./libxml2.wasm", import.meta.url))));
}
