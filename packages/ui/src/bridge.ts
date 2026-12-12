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

export function bytes(data: string) {
  return Uint8Array.from(atob(data), (c) => c.charCodeAt(0));
}

export const native: StudioBridge = {
  async run(command, request = {}) {
    const raw = toBinary(
      StudioRequestSchema,
      create(StudioRequestSchema, request),
    );
    if (raw.length > 6 * 1024 * 1024) throw Error("Input too large");
    const parts: string[] = [];
    for (let i = 0; i < raw.length; i += 16384) {
      parts.push(String.fromCharCode(...raw.subarray(i, i + 16384)));
    }
    const payload = btoa(parts.join(""));
    const result = await invoke<string>("studio_" + command, { payload });
    return fromBinary(StudioResponseSchema, bytes(result));
  },
};
