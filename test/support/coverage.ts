// npm run coverage: runs the tests, and fails if there is code in src that none of them runs. What can't reasonably be tested is after a comment
// "node:coverage ignore next", with the number of lines if there are several.
//
// Reads what V8 counted in each process. The report of `node --experimental-test-coverage` can't be relied on: once a process has loaded a
// function without calling it, that forgets which parts of the function no other one has run, and it depends on the order of the processes
// whether anything is left to report.
import { spawnSync } from "node:child_process";
import { mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

/** What V8 writes for a process or a worker. The offsets are those in the source, because Node.js replaces types with white space. */
interface Profile {
    readonly result: readonly {
        readonly url: string;
        readonly functions: readonly { readonly ranges: readonly { startOffset: number; endOffset: number; count: number }[] }[];
    }[];
}

const root = fileURLToPath(new URL("../../", import.meta.url));
const sources = new URL("../../src/", import.meta.url);

function readProfiles(directory: string): Profile[] {
    return readdirSync(directory).map(name => JSON.parse(readFileSync(join(directory, name), "utf8")) as Profile);
}

/** Which characters of a file have run in any process. */
function charactersRun(url: string, length: number, profiles: readonly Profile[]): Uint8Array {
    const hasRun = new Uint8Array(length);
    for (const { functions } of profiles.flatMap(({ result }) => result.filter(script => script.url === url))) {
        const inThisOne = new Uint8Array(length);
        // the count of a range doesn't apply to the smaller ones in it
        const ranges = functions.flatMap(({ ranges }) => ranges).sort((a, b) => b.endOffset - b.startOffset - (a.endOffset - a.startOffset));
        for (const { startOffset, endOffset, count } of ranges) {
            inThisOne.fill(Number(count > 0), startOffset, endOffset);
        }
        inThisOne.forEach((isRun, i) => (hasRun[i] |= isRun));
    }
    return hasRun;
}

/** Lines that have code which never runs, although it has to. */
function gapsIn(source: string, hasRun: Uint8Array): { line: number; code: string }[] {
    const gaps: { line: number; code: string }[] = [];
    let ignored = 0;
    let offset = 0;
    for (const [index, text] of source.split("\n").entries()) {
        const start = offset;
        offset += text.length + 1;
        if (ignored > 0) {
            ignored--;
            continue;
        }
        const ignore = /\/\* node:coverage ignore next (?:(\d+) )?\*\//.exec(text);
        if (ignore) {
            ignored = Number(ignore[1] ?? 1);
            continue;
        }
        const pieces = text
            .split("")
            .map((character, i) => (hasRun[start + i] ? "\n" : character))
            .join("")
            .split(/\n+/)
            .map(piece => piece.replace(/\/\*.*?\*\/|\/\/.*|^\s*(\/\*)?\*.*/g, "").trim())
            // a range can begin or end with brackets, which don't do anything
            .filter(piece => /[^\s{}();]/.test(piece));
        if (pieces.length > 0) {
            gaps.push({ line: index + 1, code: pieces.join(" ... ") });
        }
    }
    return gaps;
}

function runTests(): { status: number | null; profiles: Profile[] } {
    const directory = mkdtempSync(join(tmpdir(), "xmldsig-wasm-"));
    try {
        const env = { ...process.env, NODE_V8_COVERAGE: directory };
        const { status, error } = spawnSync(process.execPath, ["--test", "test/**/*.test.ts"], { cwd: root, env, stdio: "inherit" });
        if (error) {
            throw error;
        }
        return { status, profiles: readProfiles(directory) };
    } finally {
        rmSync(directory, { recursive: true });
    }
}

const { status, profiles } = runTests();
const files = readdirSync(sources).filter(name => name.endsWith(".ts"));
const gaps = files.flatMap(name => {
    const url = new URL(name, sources);
    const source = readFileSync(url, "utf8");
    return gapsIn(source, charactersRun(url.href, source.length, profiles)).map(
        ({ line, code }) => `src/${name}:${line}: the tests never run this: ${code}`
    );
});
if (gaps.length > 0) {
    console.error(`\n${gaps.join("\n")}\n\nThe tests don't run all of src: see the lines above`);
} else {
    console.error(`\nThe tests run all of the ${files.length} files in src`);
}
process.exitCode = status === 0 && gaps.length === 0 ? 0 : 1;
