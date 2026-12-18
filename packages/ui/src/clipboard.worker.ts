import { base64Decode, base64Encode } from "@bufbuild/protobuf/wire";
import { BLOB, packetFits } from "./limits";

self.onmessage = ({ data }: MessageEvent<string | Uint8Array>) => {
  try {
    if (typeof data === "string") {
      if (!packetFits(data, BLOB) || data.length % 4) throw Error();
      const bytes = base64Decode(data);
      if (base64Encode(bytes) !== data) throw Error();
      self.postMessage(bytes, { transfer: [bytes.buffer] });
    } else {
      if (data.byteLength > BLOB) throw Error();
      self.postMessage(base64Encode(data));
    }
  } catch {
    self.postMessage(null);
  }
};
