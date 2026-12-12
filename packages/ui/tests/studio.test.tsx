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
import { Studio } from "../src/Studio";
import { type StudioBridge, native, bytes } from "../src/bridge";
import {
  StudioRequestSchema,
  StudioResponseSchema,
  PrivacyMode,
  GateExitCode,
} from "../src/gen/sialki/cinema/v1/cinema_pb";

vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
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
        return reply({ artifactBase64: "U0NLRA==" });
      if (command === "update_block") {
        if (input?.source === "invalid")
          throw { code: "DOCUMENT", message: "Invalid block." };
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
  vi.mocked(invoke).mockResolvedValueOnce(btoa(String.fromCharCode(...raw)));
  expect(
    (await native.run("update_block", { source: "灯", id: "a" })).preview,
  ).toBe("Rain");
  const [name, args] = vi.mocked(invoke).mock.calls[0];
  expect(name).toBe("studio_update_block");
  expect(
    fromBinary(
      StudioRequestSchema,
      bytes((args as { payload: string }).payload),
    ).source,
  ).toBe("灯");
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
  await screen.findByText("Invalid block.");
  expect(screen.getByDisplayValue("invalid")).toBeTruthy();
  expect(
    screen.getByRole("button", { name: "Export PDF" }).hasAttribute("disabled"),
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
  expect(screen.queryByRole("button", { name: "Export PDF" })).toBeNull();
});
