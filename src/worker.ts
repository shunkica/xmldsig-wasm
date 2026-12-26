// Entry point of the threads of a WorkerPool. Runs one job at a time.
import "./node-parser.ts";
import { MessageChannel, parentPort } from "node:worker_threads";
import type { MessagePort, Transferable } from "node:worker_threads";
import { receiveBlocks, sendBlocks } from "./blocks.ts";
import { packError } from "./errors.ts";
import type { PackedError } from "./errors.ts";
import type { XmlStream } from "./stream.ts";
import { signXml, signXmlStream } from "./node-sign.ts";
import type { SignOptions } from "./node-sign.ts";
import { readVerifiedContent, streamVerifiedContent, verifyXml, verifyXmlStream } from "./node-verify.ts";
import type { ReferenceToRead, VerifyOptions, VerifyResult } from "./node-verify.ts";
import { signedDigests } from "./verify.ts";
import type { ReferenceDetails } from "./verify.ts";

export type Job =
    | { method: "signXml"; xml: string | Uint8Array; options: SignOptions }
    | { method: "verifyXml"; xml: string | Uint8Array; options: VerifyOptions }
    | { method: "signXmlStream"; output: MessagePort; options: SignOptions }
    | { method: "verifyXmlStream"; options: VerifyOptions }
    /** The content of a reference in the result of one of the two before. */
    | { method: "getSignedContent"; xml: string | Uint8Array; reference: ReferenceToRead }
    | { method: "streamSignedContent"; output: MessagePort; reference: ReferenceToRead };

export type Message =
    /** Asks for the stream of the document to be opened and sent to this port. */
    { type: "open"; input: MessagePort } | { type: "done"; result: Result } | { type: "failed"; error: PackedError };

/** What each of the jobs gives. */
export interface JobResults {
    signXml: string;
    verifyXml: PackedResult;
    signXmlStream: undefined;
    verifyXmlStream: PackedResult;
    getSignedContent: Uint8Array;
    streamSignedContent: undefined;
}

type Result = JobResults[Job["method"]];

export type PackedResult =
    | (Omit<Extract<VerifyResult<unknown>, { valid: true }>, "references"> & {
          references: ReferenceDetails[];
          /** The signed digests of the references. */
          digests: Uint8Array[];
      })
    | { valid: false; error: PackedError };

const openInput: XmlStream = () => {
    const { port1, port2 } = new MessageChannel();
    send({ type: "open", input: port2 }, [port2]);
    return receiveBlocks(port1);
};

async function run(job: Job): Promise<Result> {
    switch (job.method) {
        case "signXml":
            return signXml(job.xml, job.options);
        case "verifyXml":
            return packResult(verifyXml(job.xml, job.options));
        case "signXmlStream":
            await sendBlocks(signXmlStream(openInput, job.options), job.output);
            return undefined;
        case "verifyXmlStream":
            return packResult(await verifyXmlStream(openInput, job.options));
        case "getSignedContent":
            return readVerifiedContent(job.xml, job.reference);
        case "streamSignedContent":
            await sendBlocks(streamVerifiedContent(openInput, job.reference), job.output);
            return undefined;
    }
}

function packResult(result: VerifyResult<unknown>): PackedResult {
    return result.valid
        ? { ...result, digests: result.references.map(reference => signedDigests.get(reference)!) }
        : { valid: false, error: packError(result.error) };
}

function send(message: Message, transfer: Transferable[] = []): void {
    parentPort!.postMessage(message, transfer);
}

async function handle(job: Job): Promise<void> {
    try {
        const result = await run(job);
        send({ type: "done", result }, result instanceof Uint8Array ? [result.buffer as ArrayBuffer] : []);
    } catch (error) {
        send({ type: "failed", error: packError(error) });
    }
}

parentPort!.on("message", (job: Job) => void handle(job));
