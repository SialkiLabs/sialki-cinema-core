import { BLOB, FIELD, VECTOR, fits } from "./limits";
import { invoke } from "@tauri-apps/api/core";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import {
  StudioRequestSchema,
  StudioResponseSchema,
  type StudioResponse,
} from "./gen/sialki/cinema/v1/cinema_pb";

export type Command =
  | "status"
  | "load_fountain"
  | "get_document"
  | "upsert_title"
  | "insert_block"
  | "update_block"
  | "move_block"
  | "delete_block"
  | "validate"
  | "sync_export_snapshot"
  | "sync_export_updates"
  | "sync_import"
  | "history_frontiers"
  | "history_checkout"
  | "export_pdf"
  | "export_interchange";
export type Input = NonNullable<
  Parameters<typeof create<typeof StudioRequestSchema>>[1]
>;
export interface StudioBridge {
  run(command: Command, request?: Input): Promise<StudioResponse>;
}

export const generic = "Studio could not complete the request.";
export const limit = "The input exceeds a Studio limit.";

export function safeMessage(code: string) {
  switch (code) {
    case "BUSY":
      return "Wait for the active command to finish.";
    case "VECTOR":
      return "Check the receiver vector or refresh the current revision.";
    case "LIMIT":
      return limit;
    case "SYNC":
      return "Check the envelope, peer and required history.";
    case "HISTORY":
      return "Use a valid set of history IDs.";
    case "POSITION":
      return "Select a current block and position.";
    case "VALIDATION":
      return "Check the source and gate findings. Export requires lossless conversion.";
    case "DOCUMENT":
      return "This edit would change the Fountain structure.";
    default:
      return generic;
  }
}

function bounded(command: Command, input: Input) {
  const sourceCap =
    command === "load_fountain" || command === "validate" ? BLOB : FIELD;
  const envelopeCap =
    command === "sync_import"
      ? BLOB
      : command === "sync_export_updates"
        ? VECTOR
        : 0;
  const points = input.points ?? [];
  return (
    fits(input.source ?? "", sourceCap) &&
    fits(input.key ?? "", 64) &&
    fits(input.revision ?? "", 96) &&
    fits(input.format ?? "", 16) &&
    fits(input.id ?? "", 128) &&
    (input.envelope?.byteLength ?? 0) <= envelopeCap &&
    points.length <= 256 &&
    points.every((p) => fits(p.peer ?? "", 20))
  );
}

export const native: StudioBridge = {
  async run(command, request = {}) {
    const failure = (code: string) =>
      create(StudioResponseSchema, {
        error: { code, message: safeMessage(code) },
      });
    if (!bounded(command, request)) return failure("LIMIT");
    try {
      const raw = toBinary(
        StudioRequestSchema,
        create(StudioRequestSchema, request),
      );
      if (raw.byteLength > 6 * 1024 * 1024) return failure("LIMIT");
      const result = await invoke<ArrayBuffer>("studio_" + command, raw);
      if (!(result instanceof ArrayBuffer)) return failure("WORKER");
      const reply = fromBinary(StudioResponseSchema, new Uint8Array(result));
      return reply.error ? failure(reply.error.code) : reply;
    } catch {
      return failure("WORKER");
    }
  },
};
