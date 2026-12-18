import { afterEach, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { create, fromBinary, toBinary } from "@bufbuild/protobuf";
import { invoke } from "@tauri-apps/api/core";
import {
  BLOB,
  FIELD,
  VECTOR,
  encoded,
  fits,
  parsePoints,
  packetFits,
} from "../src/limits";
import { Studio } from "../src/Studio";
import { type StudioBridge, native, generic, limit } from "../src/bridge";
import {
  StudioRequestSchema,
  StudioResponseSchema,
  PrivacyMode,
  GateExitCode,
} from "../src/gen/sialki/cinema/v1/cinema_pb";

vi.mock("../src/clipboard", () => ({
  convertPacket: vi.fn(async () => "U0NLRA=="),
}));
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

function memory(): StudioBridge {
  let source = "Rain.";
  return {
    run: vi.fn<StudioBridge["run"]>(async (command, input) => {
      const reply = (
        data: Parameters<typeof create<typeof StudioResponseSchema>>[1],
      ) => create(StudioResponseSchema, data);
      if (command === "validate")
        return reply({ report: { exitCode: GateExitCode.PASS } });
      if (command === "history_frontiers")
        return reply({ points: [{ peer: "123", counter: 2 }] });
      if (command === "history_checkout") return reply({ preview: "Earlier." });
      if (command === "sync_export_snapshot")
        return reply({ envelope: new Uint8Array([83, 67, 75, 68]) });
      if (command === "update_block") {
        if (input?.source === "invalid")
          return reply({
            error: { code: "DOCUMENT", message: "private detail" },
          });
        source = input?.source ?? "";
      }
      return reply({
        document: {
          peer: "123",
          privacy: PrivacyMode.SOVEREIGN,
          vectorSha256: "v1",
          blocks: [{ id: "stable", source }],
          blockCount: 1,
          fountain: source + "\n",
          titles: { Title: "Monsoon" },
        },
      });
    }),
  };
}

async function open() {
  const bridge = memory();
  render(<Studio bridge={bridge} />);
  await screen.findByText("PASS");
  return bridge;
}
function click(name: string) {
  fireEvent.click(screen.getByRole("button", { name }));
}

it("sends a typed request and decodes a native reply", async () => {
  const raw = toBinary(
    StudioResponseSchema,
    create(StudioResponseSchema, { preview: "Rain" }),
  );
  vi.mocked(invoke).mockResolvedValueOnce(raw.buffer);
  expect(
    (await native.run("update_block", { source: "灯", id: "a" })).preview,
  ).toBe("Rain");
  const [name, args] = vi.mocked(invoke).mock.calls[0];
  expect(args).toBeInstanceOf(Uint8Array);
  expect(name).toBe("studio_update_block");
  expect(fromBinary(StudioRequestSchema, args as Uint8Array).source).toBe("灯");
});

it("edits a stable block and refreshes the canonical preview", async () => {
  const bridge = await open();
  fireEvent.change(screen.getByLabelText("Block 1"), {
    target: { value: "Sun." },
  });
  click("Apply block");
  await waitFor(() =>
    expect(
      screen.getByRole("button", { name: "Preview" }).hasAttribute("disabled"),
    ).toBe(false),
  );
  expect(bridge.run).toHaveBeenCalledWith("update_block", {
    revision: "123:v1",
    source: "Sun.",
    id: "stable",
  });
  click("Preview");
  expect(document.querySelector("pre")?.textContent).toBe("Sun.\n");
});

it("keeps rejected text and protects the committed script", async () => {
  await open();
  fireEvent.change(screen.getByLabelText("Block 1"), {
    target: { value: "invalid" },
  });
  click("Apply block");
  await screen.findByText("This edit would change the Fountain structure.");
  expect(screen.getByDisplayValue("invalid")).toBeTruthy();
  expect(
    screen.getByRole("button", { name: "Save PDF" }).hasAttribute("disabled"),
  ).toBe(true);
  click("Discard");
  expect(screen.getByDisplayValue("Rain.")).toBeTruthy();
});

it("shows a snapshot and passes raw IDs to historical preview", async () => {
  const bridge = await open();
  click("Sync");
  click("Export snapshot");
  await screen.findByDisplayValue("U0NLRA==");
  click("Read frontiers");
  await screen.findByDisplayValue("123:2");
  click("Preview history");
  await screen.findByText("Earlier.");
  expect(bridge.run).toHaveBeenCalledWith("history_checkout", {
    revision: "123:v1",
    points: [{ peer: "123", counter: 2 }],
  });
  expect(screen.getByDisplayValue("Rain.")).toBeTruthy();
});

it("refuses a non sovereign response", async () => {
  render(
    <Studio
      bridge={{
        run: async () =>
          create(StudioResponseSchema, {
            document: { privacy: PrivacyMode.HYBRID },
          }),
      }}
    />,
  );
  await screen.findByText("Offline mode required.");
  expect(screen.queryByRole("button", { name: "Save PDF" })).toBeNull();
});

it("never shows framework details or arbitrary messages in a typed failure", async () => {
  const secret = "C:/private/operator/session.db";
  vi.mocked(invoke).mockRejectedValueOnce(new Error(secret));
  render(<Studio bridge={native} />);
  await screen.findByText(generic);
  expect(document.body.textContent).not.toContain(secret);
  cleanup();
  const raw = toBinary(
    StudioResponseSchema,
    create(StudioResponseSchema, { error: { code: "LIMIT", message: secret } }),
  );
  vi.mocked(invoke).mockResolvedValueOnce(raw.buffer);
  render(<Studio bridge={native} />);
  await screen.findByText(limit);
  expect(document.body.textContent).not.toContain(secret);
  cleanup();
  render(
    <Studio
      bridge={{
        run: async () => {
          throw new Error(secret);
        },
      }}
    />,
  );
  await screen.findByText(generic);
  expect(document.body.textContent).not.toContain(secret);
});

it("rejects excessive fields before invoke and accepts exact UTF8 bounds", async () => {
  const exact = "灯".repeat(Math.floor(FIELD / 3)) + "a";
  expect(fits(exact, FIELD)).toBe(true);
  expect(fits("🎞".repeat(FIELD / 4), FIELD)).toBe(true);
  expect(fits("\uD800", FIELD)).toBe(false);
  expect(fits("x".repeat(BLOB), BLOB)).toBe(true);
  for (const r of [
    native.run("load_fountain", { source: "界".repeat(BLOB / 3 + 1) }),
    native.run("insert_block", { source: exact + "b" }),
    native.run("upsert_title", { source: exact + "b" }),
    native.run("sync_import", { envelope: new Uint8Array(BLOB + 1) }),
    native.run("sync_export_updates", { envelope: new Uint8Array(VECTOR + 1) }),
    native.run("history_checkout", {
      points: Array.from({ length: 257 }, () => ({ peer: "1" })),
    }),
  ])
    expect((await r).error?.code).toBe("LIMIT");
  expect(invoke).not.toHaveBeenCalled();
});

it("bounds clipboard packets and history before allocating the next point", () => {
  const ids = "123:1 ".repeat(256);
  expect(parsePoints(ids)).toHaveLength(256);
  expect(() => parsePoints(ids + "123:2")).toThrow();
  expect(() => parsePoints(" ".repeat(100000))).toThrow();
  expect(() => parsePoints("9:2147483648")).toThrow();
  expect(packetFits("A".repeat(encoded(VECTOR) - 1) + "=", VECTOR)).toBe(true);
  expect(packetFits("A".repeat(encoded(VECTOR)), VECTOR)).toBe(false);
  expect(packetFits("A".repeat(encoded(BLOB) + 1), BLOB)).toBe(false);
});

it("preserves the last valid draft and packet when a paste exceeds limits", async () => {
  await open();
  const draft = screen.getByLabelText("Block 1");
  fireEvent.change(draft, { target: { value: "界".repeat(22000) } });
  expect(screen.getByDisplayValue("Rain.")).toBeTruthy();
  click("Sync");
  const ids = screen.getByLabelText("History IDs (peer:counter)");
  fireEvent.change(ids, { target: { value: "1:1 ".repeat(257) } });
  expect((ids as HTMLTextAreaElement).value).toBe("");
  const vector = screen.getByLabelText("Receiver vector");
  fireEvent.change(vector, {
    target: { value: "A".repeat(encoded(VECTOR) + 1) },
  });
  expect((vector as HTMLTextAreaElement).value).toBe("");
  expect(screen.getByText(limit)).toBeTruthy();
});
