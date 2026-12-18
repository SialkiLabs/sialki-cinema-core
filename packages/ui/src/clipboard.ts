import { base64Decode } from "@bufbuild/protobuf/wire";
import { BLOB, VECTOR, packetFits } from "./limits";

export function readVector(text: string) {
  if (!packetFits(text, VECTOR) || text.length % 4) throw Error();
  return base64Decode(text);
}

export function convertPacket(data: string): Promise<Uint8Array>;
export function convertPacket(data: Uint8Array): Promise<string>;
export function convertPacket(data: string | Uint8Array) {
  return new Promise<string | Uint8Array>((resolve, reject) => {
    const worker = new Worker(
      new URL("./clipboard.worker.ts", import.meta.url),
      { type: "module" },
    );
    const stop = () => {
      worker.terminate();
      reject(Error());
    };
    worker.onerror = stop;
    worker.onmessageerror = stop;
    worker.onmessage = ({ data: result }: MessageEvent<unknown>) => {
      worker.terminate();
      if (
        typeof data === "string" &&
        result instanceof Uint8Array &&
        result.byteLength <= BLOB
      )
        resolve(result);
      else if (
        typeof data !== "string" &&
        typeof result === "string" &&
        packetFits(result, BLOB)
      )
        resolve(result);
      else reject(Error());
    };
    try {
      worker.postMessage(data);
    } catch {
      stop();
    }
  });
}
