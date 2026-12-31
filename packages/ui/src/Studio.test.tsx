import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  createEvent,
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import { create, toBinary } from "@bufbuild/protobuf";
import { invoke } from "@tauri-apps/api/core";
import { Studio } from "./Studio";
import type { CloseHost } from "./CloseGuard";
import { type StudioBridge, generic, limit, native } from "./bridge";
import { BLOB, FIELD, VECTOR, encoded } from "./limits";
import {
  boundedRowCount,
  buildDocumentIndex,
  formatSpanLabel,
  locateFinding,
} from "./documentIndex";
import {
  CheckStatus,
  GateExitCode,
  PrivacyMode,
  StudioResponseSchema,
  type GateViolation,
} from "./gen/sialki/cinema/v1/cinema_pb";

vi.mock("./clipboard", () => ({
  convertPacket: vi.fn(async () => "U0NLRA=="),
  readVector: vi.fn(() => new Uint8Array([1, 2, 3])),
}));
vi.mock("@tauri-apps/api/core", () => ({ invoke: vi.fn() }));

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.clearAllMocks();
});

function buildCanonicalFountain(
  titles: Record<string, string>,
  blocks: Array<{ id: string; source: string }>,
): string {
  const keys = Object.keys(titles).sort((a, b) => {
    if (a === "Title" && b !== "Title") return -1;
    if (b === "Title" && a !== "Title") return 1;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  let out = "";
  for (const key of keys) {
    out += `${key}: ${titles[key]}\n`;
  }
  if (out) out += "\n";
  for (const block of blocks) {
    out += `${block.source}\n`;
  }
  return out;
}

function makeDoc(
  blocks: Array<{ id: string; source: string }>,
  titles: Record<string, string> = { Title: "Monsoon" },
  vectorSha256 = "rev1",
) {
  const fountain = buildCanonicalFountain(titles, blocks);
  return {
    peer: "77",
    privacy: PrivacyMode.SOVEREIGN,
    vectorSha256,
    vector: new Uint8Array([1, 2, 3, 4]),
    blocks,
    blockCount: blocks.length,
    sourceBytes: new TextEncoder().encode(fountain).byteLength,
    fountain,
    titles,
  };
}

function makeBridge(options: {
  blocks?: Array<{ id: string; source: string }>;
  titles?: Record<string, string>;
  checks?: Array<Partial<GateViolation>>;
  exitCode?: GateExitCode;
  processExitCode?: number;
  failNextUpdate?: { code: string; message: string };
} = {}) {
  let blocks = options.blocks ?? [
    { id: "blk-0", source: "INT. ROOFTOP AT NIGHT" },
    { id: "blk-1", source: "Rain falls hard.\nLightning splits the sky.\nSilence follows." },
    { id: "blk-2", source: "CUT TO:" },
  ];
  const titles = options.titles ?? { Title: "Monsoon" };
  let rev = 1;
  let pendingUpdateError = options.failNextUpdate;

  const run = vi.fn<StudioBridge["run"]>(async (command, input) => {
    const reply = (
      data: Parameters<typeof create<typeof StudioResponseSchema>>[1],
    ) => create(StudioResponseSchema, data);

    if (command === "validate") {
      return reply({
        report: {
          exitCode: options.exitCode ?? GateExitCode.PASS,
          processExitCode: options.processExitCode ?? 0,
          checks: (options.checks ?? []).map((item) => ({
            ruleId: item.ruleId ?? "RULE-01",
            status: item.status ?? CheckStatus.PASS,
            message: item.message ?? "Checked.",
            line: item.line ?? 0,
            column: item.column ?? 0,
            lineEnd: item.lineEnd,
          })),
        },
      });
    }

    if (command === "update_block") {
      if (pendingUpdateError) {
        const err = pendingUpdateError;
        pendingUpdateError = undefined;
        return reply({ error: err });
      }
      blocks = blocks.map((b) =>
        b.id === input?.id ? { ...b, source: input?.source ?? "" } : b,
      );
      rev++;
    }

    if (command === "get_document") {
      rev++;
    }

    return reply({
      document: makeDoc(blocks, titles, `rev${rev}`),
    });
  });

  return { run };
}

describe("documentIndex helpers", () => {
  it("bounds editor rows and resolves title, block, and separator line spans", () => {
    expect(boundedRowCount("One line")).toBe(6);
    expect(boundedRowCount("a\n".repeat(200))).toBe(24);
    expect(formatSpanLabel(0)).toBe("");
    expect(formatSpanLabel(4, 4)).toBe("Line 4");
    expect(formatSpanLabel(4, 6)).toBe("Lines 4 to 6");

    const doc = create(
      StudioResponseSchema,
      {
        document: makeDoc(
          [
            { id: "b1", source: "INT. HARBOR" },
            { id: "b2", source: "Line one.\nLine two." },
          ],
          { Author: "Ada", Title: "Monsoon" },
        ),
      },
    ).document!;

    const index = buildDocumentIndex(doc);
    expect(index.titles.map((t) => t.key)).toEqual(["Title", "Author"]);
    expect(locateFinding(index, 1, 1)).toMatchObject({
      kind: "title",
      key: "Title",
      line: 1,
      lineEnd: 1,
    });
    expect(locateFinding(index, 3, 3)).toMatchObject({
      kind: "line",
      line: 3,
      lineEnd: 3,
    });
    expect(locateFinding(index, 5, 6)).toMatchObject({
      kind: "block",
      blockIndex: 1,
      blockId: "b2",
      startLine: 5,
      endLine: 6,
    });
  });
});

describe("Studio outline search and pagination", () => {
  it("filters across loaded blocks while preserving 80 block pagination and stable container IDs", async () => {
    const blocks = Array.from({ length: 170 }, (_, i) => ({
      id: `stable-${i}`,
      source: i < 95 ? `INT. MONSOON SCENE ${i + 1}` : `EXT. DESERT SCENE ${i + 1}`,
    }));
    const bridge = makeBridge({ blocks });
    render(<Studio bridge={bridge} />);
    await screen.findByText("PASS");

    const nav = screen.getByRole("navigation", { name: "Block outline" });
    let items = within(nav).getAllByRole("button");
    expect(items).toHaveLength(80);
    expect(items[0].getAttribute("data-block-id")).toBe("stable-0");
    expect(items[79].getAttribute("data-block-id")).toBe("stable-79");
    expect(screen.getByText("Page 1 of 3")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    items = within(nav).getAllByRole("button");
    expect(items).toHaveLength(80);
    expect(items[0].getAttribute("data-block-id")).toBe("stable-80");
    expect(screen.getByText("Page 2 of 3")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    items = within(nav).getAllByRole("button");
    expect(items).toHaveLength(10);
    expect(items[0].getAttribute("data-block-id")).toBe("stable-160");
    expect(
      screen.getByRole("button", { name: "Next" }).hasAttribute("disabled"),
    ).toBe(true);

    fireEvent.click(screen.getByRole("button", { name: "Previous" }));
    items = within(nav).getAllByRole("button");
    expect(items[0].getAttribute("data-block-id")).toBe("stable-80");

    const filterInput = screen.getByLabelText("Filter outline");
    fireEvent.change(filterInput, { target: { value: "monsoon" } });
    await screen.findByText(/Showing 95 of 170 blocks/);
    items = within(nav).getAllByRole("button");
    expect(items).toHaveLength(80);
    expect(items[0].getAttribute("data-block-id")).toBe("stable-0");

    fireEvent.click(screen.getByRole("button", { name: "Next" }));
    items = within(nav).getAllByRole("button");
    expect(items).toHaveLength(15);
    expect(items[0].getAttribute("data-block-id")).toBe("stable-80");
    expect(items[14].getAttribute("data-block-id")).toBe("stable-94");

    fireEvent.click(items[14]);
    expect(screen.getByLabelText("Block 95")).toBeTruthy();
    expect(screen.getByDisplayValue("INT. MONSOON SCENE 95")).toBeTruthy();

    fireEvent.change(filterInput, { target: { value: "nonexistent token" } });
    await screen.findByText("No matching blocks.");

    fireEvent.click(screen.getByRole("button", { name: "Clear filter" }));
    await waitFor(() => {
      const current = within(nav).getAllByRole("button");
      expect(current).toHaveLength(80);
      expect(current[0].getAttribute("data-block-id")).toBe("stable-80");
    });
  });
});

describe("Studio dirty draft ergonomics and stale revision recovery", () => {
  it("keeps the same close listener across startup and preserves typing on Escape", async () => {
    const bridge = makeBridge();
    let onClose: Parameters<CloseHost["listen"]>[0] | undefined;
    const host: CloseHost = {
      listen: vi.fn(async (handler) => {
        onClose = handler;
        return () => {};
      }),
      destroy: vi.fn(),
    };
    render(<Studio bridge={bridge} closeHost={host} />);
    await screen.findByText("PASS");
    const dialog = document.querySelector<HTMLDialogElement>('dialog[aria-labelledby="close-title"]')!;
    expect(dialog).toBeTruthy();
    dialog.showModal = () => dialog.setAttribute("open", "");
    dialog.close = () => dialog.removeAttribute("open");
    fireEvent.change(screen.getByLabelText("Block 1"), { target: { value: "Still typing" } });
    const event = { preventDefault: vi.fn() };
    act(() => onClose!(event));
    expect(event.preventDefault).toHaveBeenCalledOnce();
    expect(dialog.open).toBe(true);
    expect(document.activeElement).toBe(within(dialog).getByText("Keep working"));
    fireEvent(dialog, new Event("cancel", { cancelable: true }));
    expect(dialog.open).toBe(false);
    expect(screen.getByDisplayValue("Still typing")).toBeTruthy();
    expect(host.destroy).not.toHaveBeenCalled();
    expect(host.listen).toHaveBeenCalledOnce();
  });

  it("supports keyboard Apply and Discard transitions and clear dirty badges", async () => {
    const bridge = makeBridge();
    render(<Studio bridge={bridge} />);
    await screen.findByText("PASS");

    const textarea = screen.getByLabelText("Block 1");
    expect(screen.getByText("No unapplied changes")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Apply block" }).hasAttribute("disabled"),
    ).toBe(true);
    expect(
      screen.getByRole("button", { name: "Discard" }).hasAttribute("disabled"),
    ).toBe(true);

    fireEvent.change(textarea, { target: { value: "INT. HARBOR AT DAWN" } });
    expect(screen.getByText("Unapplied changes")).toBeTruthy();
    expect(
      screen.getByText("Unapplied block. Apply or discard your edit. The session is not saved."),
    ).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Save PDF" }).hasAttribute("disabled"),
    ).toBe(true);

    fireEvent.keyDown(textarea, { key: "Escape" });
    expect(screen.getByDisplayValue("INT. ROOFTOP AT NIGHT")).toBeTruthy();
    expect(screen.getByText("No unapplied changes")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Save PDF" }).hasAttribute("disabled"),
    ).toBe(false);
    expect(bridge.run).not.toHaveBeenCalledWith(
      "update_block",
      expect.anything(),
    );

    fireEvent.change(textarea, { target: { value: "EXT. HARBOR AT DAWN" } });
    fireEvent.keyDown(textarea, { key: "Enter", ctrlKey: true });
    await waitFor(() =>
      expect(bridge.run).toHaveBeenCalledWith("update_block", {
        revision: "77:rev1",
        id: "blk-0",
        source: "EXT. HARBOR AT DAWN",
      }),
    );
    await screen.findByText("No unapplied changes");
    expect(screen.getByDisplayValue("EXT. HARBOR AT DAWN")).toBeTruthy();
  });

  it("handles stale revision errors by preserving the draft and offering Refresh revision", async () => {
    const bridge = makeBridge({
      failNextUpdate: {
        code: "VECTOR",
        message: "private peer vector detail must stay hidden",
      },
    });
    render(<Studio bridge={bridge} />);
    await screen.findByText("PASS");

    const textarea = screen.getByLabelText("Block 1");
    fireEvent.change(textarea, { target: { value: "Draft edited offline." } });
    fireEvent.click(screen.getByRole("button", { name: "Apply block" }));

    await screen.findByText(
      "Check the receiver vector or refresh the current revision.",
    );
    expect(document.body.textContent).not.toContain(
      "private peer vector detail must stay hidden",
    );
    expect(screen.getByDisplayValue("Draft edited offline.")).toBeTruthy();
    expect(screen.getByText("Unapplied changes")).toBeTruthy();

    const refresh = screen.getByRole("button", { name: "Refresh revision" }) as HTMLButtonElement;
    expect(refresh.disabled).toBe(true);
    expect(screen.getByText("Copy your draft before discarding it. Refreshing loads the current revision and replaces the draft.")).toBeTruthy();
    fireEvent.click(refresh);
    expect(screen.getByDisplayValue("Draft edited offline.")).toBeTruthy();
    expect(bridge.run).not.toHaveBeenCalledWith("get_document", expect.anything());
    vi.mocked(bridge.run).mockRejectedValueOnce(new Error("retry failed"));
    fireEvent.click(screen.getByRole("button", { name: "Apply block" }));
    await screen.findByText("Studio could not complete the request.");
    expect((screen.getByRole("button", { name: "Refresh revision" }) as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByDisplayValue("Draft edited offline.")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Discard" }));
    expect(refresh.disabled).toBe(false);
    fireEvent.click(screen.getByRole("button", { name: "Refresh revision" }));
    await waitFor(() =>
      expect(bridge.run).toHaveBeenCalledWith("get_document", {
        revision: "77:rev1",
      }),
    );
    await screen.findByText("No unapplied changes");
    await waitFor(() => expect(screen.queryByRole("button", { name: "Refresh revision" })).toBeNull());
    expect(screen.getByDisplayValue("INT. ROOFTOP AT NIGHT")).toBeTruthy();
  });
});

describe("Studio validation finding spans and jump navigation", () => {
  it("displays located spans and jumps to matching block or title without mutating the document", async () => {
    const bridge = makeBridge({
      exitCode: GateExitCode.VALIDATION_FAIL,
      processExitCode: 2,
      checks: [
        {
          ruleId: "LINT-EMDASH-001",
          status: CheckStatus.FAIL,
          message: "Disallowed dash detected.",
          line: 5,
          lineEnd: 6,
        },
        {
          ruleId: "META-001",
          status: CheckStatus.FAIL,
          message: "Title review requested.",
          line: 1,
          lineEnd: 1,
        },
        {
          ruleId: "GATE-UNLOCATED",
          status: CheckStatus.BLOCKED,
          message: "No source line attached.",
          line: 0,
        },
      ],
    });
    render(<Studio bridge={bridge} />);
    await screen.findByText("VALIDATION_FAIL");

    expect(screen.getByText("Lines 5 to 6")).toBeTruthy();
    expect(screen.getByText("Block 2")).toBeTruthy();
    expect(screen.getByText("Line 1")).toBeTruthy();
    expect(screen.getByText("Title field Title")).toBeTruthy();
    expect(
      screen.getByText(/Lightning splits the sky\. \/ Silence follows\./),
    ).toBeTruthy();

    const callsBeforeJump = bridge.run.mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Jump to block 2" }));

    const block2 = screen.getByLabelText("Block 2") as HTMLTextAreaElement;
    expect(block2.value).toBe(
      "Rain falls hard.\nLightning splits the sky.\nSilence follows.",
    );
    expect(
      screen.getByText("Inspecting LINT-EMDASH-001: Lines 5 to 6 (Block 2)"),
    ).toBeTruthy();
    expect(screen.getByText("No unapplied changes")).toBeTruthy();
    expect(bridge.run.mock.calls.length).toBe(callsBeforeJump);

    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    expect(
      screen.queryByText("Inspecting LINT-EMDASH-001: Lines 5 to 6 (Block 2)"),
    ).toBeNull();

    fireEvent.click(screen.getByRole("button", { name: "Jump to Title" }));
    expect(screen.getByDisplayValue("Title")).toBeTruthy();
    expect(screen.getByDisplayValue("Monsoon")).toBeTruthy();
    expect(bridge.run.mock.calls.length).toBe(callsBeforeJump);
  });

  it("jumps to a finding on a later outline page and clears an excluding filter without mutating", async () => {
    const blocks = Array.from({ length: 90 }, (_, i) => ({
      id: `pg-${i}`,
      source: i === 84 ? "EXT. LIGHTHOUSE AT MIDNIGHT" : `INT. HALLWAY ${i + 1}`,
    }));
    const bridge = makeBridge({
      blocks,
      exitCode: GateExitCode.VALIDATION_FAIL,
      processExitCode: 2,
      checks: [
        {
          ruleId: "SCENE-085",
          status: CheckStatus.FAIL,
          message: "Check slugline.",
          line: 87,
          lineEnd: 87,
        },
      ],
    });
    render(<Studio bridge={bridge} />);
    await screen.findByText("VALIDATION_FAIL");

    fireEvent.change(screen.getByLabelText("Filter outline"), {
      target: { value: "hallway" },
    });
    await screen.findByText(/Showing 89 of 90 blocks/);

    const callsBeforeJump = bridge.run.mock.calls.length;
    fireEvent.click(screen.getByRole("button", { name: "Jump to block 85" }));

    const block85 = screen.getByLabelText("Block 85") as HTMLTextAreaElement;
    expect(block85.value).toBe("EXT. LIGHTHOUSE AT MIDNIGHT");
    expect((screen.getByLabelText("Filter outline") as HTMLInputElement).value).toBe("");
    expect(screen.getByText("Page 2 of 2")).toBeTruthy();
    expect(bridge.run.mock.calls.length).toBe(callsBeforeJump);
  });
});

describe("Studio UTF8 byte cap enforcement before bridge calls", () => {
  it("rejects oversized Fountain paste, oversized block edits, and more than 256 history IDs before calling the bridge", async () => {
    const bridge = makeBridge();
    render(<Studio bridge={bridge} />);
    await screen.findByText("PASS");

    const dialog = document.querySelector("dialog") as HTMLDialogElement;
    dialog.showModal = vi.fn(() => {
      dialog.setAttribute("open", "");
    });
    dialog.close = vi.fn(() => {
      dialog.removeAttribute("open");
    });

    fireEvent.click(screen.getByRole("button", { name: "Import Fountain" }));
    expect(screen.getByText("Import replaces this session and its history. Save a backup in Sync first.")).toBeTruthy();
    const importField = screen.getByLabelText("Canonical Fountain");
    const hugeFountain = "界".repeat(Math.floor(BLOB / 3) + 1);
    const pasteFountain = createEvent.paste(importField, {
      clipboardData: {
        getData: () => hugeFountain,
      },
    });
    fireEvent(importField, pasteFountain);
    expect(pasteFountain.defaultPrevented).toBe(true);
    expect((importField as HTMLTextAreaElement).value).toBe("");
    expect(
      screen.getByRole("button", { name: "Replace script" }).hasAttribute("disabled"),
    ).toBe(true);
    expect(screen.getAllByText(limit).length).toBeGreaterThan(0);

    fireEvent.change(importField, { target: { value: hugeFountain } });
    expect((importField as HTMLTextAreaElement).value).toBe("");
    expect(bridge.run).not.toHaveBeenCalledWith(
      "load_fountain",
      expect.anything(),
    );
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));

    const blockField = screen.getByLabelText("Block 1");
    const hugeBlock = "界".repeat(Math.floor(FIELD / 3) + 1);
    const pasteBlock = createEvent.paste(blockField, {
      clipboardData: {
        getData: () => hugeBlock,
      },
    });
    fireEvent(blockField, pasteBlock);
    expect(pasteBlock.defaultPrevented).toBe(true);
    expect(screen.getByDisplayValue("INT. ROOFTOP AT NIGHT")).toBeTruthy();

    fireEvent.change(blockField, { target: { value: hugeBlock } });
    expect(screen.getByDisplayValue("INT. ROOFTOP AT NIGHT")).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Apply block" }).hasAttribute("disabled"),
    ).toBe(true);
    expect(bridge.run).not.toHaveBeenCalledWith(
      "update_block",
      expect.anything(),
    );

    fireEvent.click(screen.getByRole("button", { name: "Sync" }));
    const historyField = screen.getByLabelText("History IDs (peer:counter)");
    const tooManyIds = "1:1 ".repeat(257);
    const pasteIds = createEvent.paste(historyField, {
      clipboardData: {
        getData: () => tooManyIds,
      },
    });
    fireEvent(historyField, pasteIds);
    expect(pasteIds.defaultPrevented).toBe(true);
    expect((historyField as HTMLTextAreaElement).value).toBe("");
    fireEvent.change(historyField, { target: { value: tooManyIds } });
    expect((historyField as HTMLTextAreaElement).value).toBe("");
    expect(
      screen
        .getByRole("button", { name: "Preview history" })
        .hasAttribute("disabled"),
    ).toBe(true);
    expect(bridge.run).not.toHaveBeenCalledWith(
      "history_checkout",
      expect.anything(),
    );

    const vectorField = screen.getByLabelText("Receiver vector");
    fireEvent.change(vectorField, {
      target: { value: "A".repeat(encoded(VECTOR) + 1) },
    });
    expect((vectorField as HTMLTextAreaElement).value).toBe("");
    expect(
      screen
        .getByRole("button", { name: "Export updates" })
        .hasAttribute("disabled"),
    ).toBe(true);
    expect(bridge.run).not.toHaveBeenCalledWith(
      "sync_export_updates",
      expect.anything(),
    );
  });
});

describe("Studio CSP hygiene and generic error mapping", () => {
  it("renders zero inline style attributes across views, drawers, dirty states, and dialogs", async () => {
    const bridge = makeBridge({
      exitCode: GateExitCode.VALIDATION_FAIL,
      processExitCode: 2,
      checks: [
        {
          ruleId: "LINT-001",
          status: CheckStatus.FAIL,
          message: "Sample finding.",
          line: 4,
          lineEnd: 5,
        },
      ],
    });
    const { container } = render(<Studio bridge={bridge} />);
    await screen.findByText("VALIDATION_FAIL");
    expect(container.querySelectorAll("[style]")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Jump to block 2" }));
    expect(container.querySelectorAll("[style]")).toHaveLength(0);

    fireEvent.change(screen.getByLabelText("Block 2"), {
      target: { value: "Edited draft." },
    });
    expect(container.querySelectorAll("[style]")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Discard" }));
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    expect(container.querySelectorAll("[style]")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    fireEvent.click(screen.getByRole("button", { name: "Sync" }));
    expect(container.querySelectorAll("[style]")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Export" }));
    expect(container.querySelectorAll("[style]")).toHaveLength(0);
  });

  it("maps unexpected transport errors and unknown codes to the fixed generic message", async () => {
    const secretPath = "C:/Users/operator/private/ledger.sqlite";
    vi.mocked(invoke).mockRejectedValueOnce(new Error(secretPath));
    render(<Studio bridge={native} />);
    await screen.findByText(generic);
    expect(document.body.textContent).not.toContain(secretPath);
    cleanup();

    vi.mocked(invoke).mockResolvedValueOnce("unexpected-non-buffer" as never);
    render(<Studio bridge={native} />);
    await screen.findByText(generic);
    expect(document.body.textContent).not.toContain("unexpected-non-buffer");
    cleanup();

    const unknownReply = toBinary(
      StudioResponseSchema,
      create(StudioResponseSchema, {
        error: { code: "UNKNOWN_INTERNAL_FAULT", message: secretPath },
      }),
    );
    vi.mocked(invoke).mockResolvedValueOnce(unknownReply.buffer);
    render(<Studio bridge={native} />);
    await screen.findByText(generic);
    expect(document.body.textContent).not.toContain(secretPath);
    expect(document.body.textContent).not.toContain("UNKNOWN_INTERNAL_FAULT");
  });
});
it("saves a revision bound backup and clears the receipt on a failed retry", async () => {
  const bridge = makeBridge();
  render(<Studio bridge={bridge} />);
  await screen.findByText("PASS");
  fireEvent.click(screen.getByRole("button", { name: "Sync" }));
  const save = screen.getByText("Save backup") as HTMLButtonElement;
  const picker = screen.getByLabelText("Choose a backup") as HTMLInputElement;
  const title = screen.getByLabelText("Value");
  fireEvent.change(title, { target: { value: "New title" } });
  expect(save.disabled).toBe(true);
  expect(picker.disabled).toBe(true);
  fireEvent.change(title, { target: { value: "Monsoon" } });
  fireEvent.change(screen.getByLabelText("Block 1"), { target: { value: "Draft" } });
  expect(save.disabled).toBe(true);
  expect(picker.disabled).toBe(true);
  fireEvent.click(screen.getByText("Discard"));
  bridge.run.mockResolvedValueOnce(create(StudioResponseSchema, {
    savedName: "screenplay-a.sckd", sha256: "1234",
  }));
  fireEvent.click(save);
  await screen.findByText("screenplay-a.sckd");
  expect(bridge.run).toHaveBeenLastCalledWith("export_interchange", {
    format: "sckd", revision: "77:rev1",
  });
  bridge.run.mockRejectedValueOnce(new Error("lost acknowledgement"));
  fireEvent.click(save);
  await screen.findByText(generic);
  expect(screen.queryByText("screenplay-a.sckd")).toBeNull();
});

it("bounds file reads, permits cancellation and restores only on confirmation", async () => {
  const bridge = makeBridge();
  render(<Studio bridge={bridge} />);
  await screen.findByText("PASS");
  fireEvent.click(screen.getByRole("button", { name: "Sync" }));
  const picker = screen.getByLabelText("Choose a backup");
  const choose = (file: File) => fireEvent.change(picker, { target: { files: [file] } });
  const oversized = new File([new Uint8Array(BLOB + 1)], "large.sckd");
  oversized.arrayBuffer = vi.fn();
  choose(oversized);
  expect(screen.getByText(/up to 4 MiB/)).toBeTruthy();
  expect(oversized.arrayBuffer).not.toHaveBeenCalled();
  const bytes = new Uint8Array([4, 2, 1]);
  const file = new File([bytes], "draft.sckd");
  file.arrayBuffer = vi.fn(async () => bytes.buffer);
  choose(file);
  fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
  expect(file.arrayBuffer).not.toHaveBeenCalled();
  choose(file);
  fireEvent.click(screen.getByText("Restore backup"));
  await waitFor(() => expect(bridge.run).toHaveBeenCalledWith("sync_import", {
    format: "snapshot", revision: "77:rev1", envelope: bytes,
  }));
  expect(file.arrayBuffer).toHaveBeenCalledOnce();
});

it("explains that snapshots are not saved automatically", async () => {
  const bridge = makeBridge();
  const fallback = bridge.run.getMockImplementation()!;
  bridge.run.mockImplementation(async (command, input) => command === "sync_export_snapshot" ? create(StudioResponseSchema, { envelope: new Uint8Array([1, 2, 3]) }) : fallback(command, input));
  render(<Studio bridge={bridge} />);
  await screen.findByText(/Session is not saved/);
  fireEvent.click(screen.getByRole("button", { name: "Sync" }));
  expect(screen.getByText(/Export snapshot fills the SCKD envelope below/)).toBeTruthy();
  expect(screen.getByText(/PDF, FDX and Fountain exports do not preserve session history/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await waitFor(() => expect((screen.getByLabelText("SCKD envelope") as HTMLTextAreaElement).value).toBeTruthy());
  expect(bridge.run).toHaveBeenCalledWith("sync_export_snapshot", expect.anything());
  expect(screen.getByText(/Export a new snapshot after subsequent changes/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("Block 1"), { target: { value: "INT. HANGAR AT DAWN" } });
  expect(screen.getByText(/The session is not saved/)).toBeTruthy();
  expect(screen.getByText(/This snapshot may not include your latest changes/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Discard" }));
  expect(screen.queryByText(/This snapshot may not include your latest changes/)).toBeNull();
  fireEvent.change(screen.getByLabelText("Block 1"), { target: { value: "INT. HANGAR AT DAWN" } });
  fireEvent.click(screen.getByRole("button", { name: "Apply block" }));
  await waitFor(() => expect(screen.queryByText("Unapplied changes")).toBeNull());
  expect(screen.getByText(/This snapshot may not include your latest changes/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await waitFor(() => expect(screen.queryByText(/This snapshot may not include your latest changes/)).toBeNull());
  bridge.run.mockRejectedValueOnce(new Error("lost response"));
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await screen.findByText(/This envelope may not be a current snapshot/);
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await waitFor(() => expect(screen.queryByText(/This envelope may not be a current snapshot/)).toBeNull());
  bridge.run.mockResolvedValueOnce(create(StudioResponseSchema, { error: { code: "INTERNAL", message: "failed" } }));
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await screen.findByText(/This envelope may not be a current snapshot/);
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await waitFor(() => expect(screen.queryByText(/This envelope may not be a current snapshot/)).toBeNull());
  bridge.run.mockResolvedValueOnce(create(StudioResponseSchema, { error: { code: "VECTOR", message: "stale" } }));
  fireEvent.click(screen.getByRole("button", { name: "Validate" }));
  await screen.findByRole("button", { name: "Refresh revision" });
  fireEvent.click(screen.getByRole("button", { name: "Sync" }));
  await screen.findByText(/This envelope may not be a current snapshot/);
  fireEvent.click(screen.getByRole("button", { name: "Refresh revision" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "Refresh revision" })).toBeNull());
  expect(screen.getByText(/This envelope may not be a current snapshot/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await waitFor(() => expect(screen.queryByText(/This envelope may not be a current snapshot/)).toBeNull());
  bridge.run.mockImplementationOnce(async (command, input) => {
    const result = await fallback!(command, input);
    bridge.run.mockResolvedValueOnce(create(StudioResponseSchema, { error: { code: "INTERNAL", message: "stale" } }));
    return result;
    });
  fireEvent.click(screen.getByRole("button", { name: "Merge updates" }));
  await screen.findByText(/This envelope may not be a current snapshot/);
  fireEvent.click(screen.getByRole("button", { name: "Export snapshot" }));
  await waitFor(() => expect(screen.queryByText(/This envelope may not be a current snapshot/)).toBeNull());
  bridge.run.mockImplementationOnce(async (command, input) => {
    const result = await fallback!(command, input);
    bridge.run.mockResolvedValueOnce(create(StudioResponseSchema, { error: { code: "VECTOR", message: "stale" } }));
    return result;
    });
  fireEvent.click(screen.getByRole("button", { name: "Merge updates" }));
  await screen.findByRole("button", { name: "Refresh revision" });
  expect(screen.getByText(/This envelope may not be a current snapshot/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("SCKD envelope"), { target: { value: "AAAA" } });
  expect(screen.getByText(/This envelope may not be a current snapshot/)).toBeTruthy();
  fireEvent.change(screen.getByLabelText("SCKD envelope"), { target: { value: "" } });
  expect(screen.queryByText(/This envelope may not be a current snapshot/)).toBeNull();
  });
