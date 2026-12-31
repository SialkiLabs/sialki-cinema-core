import {
  memo,
  useCallback,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
  useTransition,
} from "react";
import { base64Encode } from "@bufbuild/protobuf/wire";
import { CloseGuard, type CloseHost } from "./CloseGuard";
import { convertPacket, readVector } from "./clipboard";
import {
  OUTLINE_PAGE_SIZE,
  boundedRowCount,
  buildDocumentIndex,
  filterOutline,
  formatSpanLabel,
  locateFinding,
  utf8Length,
  type BlockEntry,
  type DocumentIndex,
  type FindingTarget,
} from "./documentIndex";
import {
  BLOB,
  FIELD,
  VECTOR,
  HISTORY,
  encoded,
  fits,
  packetFits,
  parsePoints,
} from "./limits";
import {
  generic,
  safeMessage,
  limit,
  type Command,
  type Input,
  type StudioBridge,
} from "./bridge";
import {
  CheckStatus,
  GateExitCode,
  PrivacyMode,
  type StudioDocument,
  type GateReport,
} from "./gen/sialki/cinema/v1/cinema_pb";

type Tab = "Gates" | "Sync" | "Export";
type Receipt = { name: string; digest: string; pages: number };
type ActiveFinding = {
  ruleId: string;
  span: string;
  label: string;
};
type FieldKind = "history" | "packet" | "vector";
type AcceptedPaste = {
  value: string;
  cap: number;
  kind?: FieldKind;
};

const FILTER_CAP = 256;
const revision = (d: StudioDocument) => d.peer + ":" + d.vectorSha256;

function fieldAllowed(value: string, cap: number, kind?: FieldKind): boolean {
  if (!fits(value, cap)) return false;
  if (kind === "history") {
    try {
      parsePoints(value, true);
    } catch {
      return false;
    }
  }
  if (kind === "packet" || kind === "vector") {
    return packetFits(value, kind === "packet" ? BLOB : VECTOR);
  }
  return true;
}

const CanonicalPreview = memo(function CanonicalPreview({
  fountain,
}: {
  fountain: string;
}) {
  return <pre>{fountain}</pre>;
});

const Findings = memo(function Findings({
  report,
  docIndex,
  locked,
  busy,
  onJump,
}: {
  report?: GateReport;
  docIndex: DocumentIndex;
  locked: boolean;
  busy: boolean;
  onJump: (ruleId: string, target: FindingTarget) => void;
}) {
  if (!report) return <p>Validate the current script to inspect findings.</p>;
  return (
    <>
      <div className="row spread">
        <strong className={report.processExitCode ? "bad" : "good"}>
          {GateExitCode[report.exitCode]}
        </strong>
        Exit {report.processExitCode}
      </div>
      <table>
        <thead>
          <tr>
            <th>Rule</th>
            <th>Severity and finding</th>
          </tr>
        </thead>
        <tbody>
          {report.checks.map((item, i) => {
            const target = locateFinding(docIndex, item.line, item.lineEnd);
            const span = formatSpanLabel(item.line, item.lineEnd);
            return (
              <tr key={i}>
                <td>
                  {item.ruleId}
                  {span && <small className="finding-span">{span}</small>}
                  {target?.kind === "block" && (
                    <small className="finding-target">
                      Block {target.blockIndex + 1}
                    </small>
                  )}
                  {target?.kind === "title" && (
                    <small className="finding-target">
                      Title field {target.key}
                    </small>
                  )}
                </td>
                <td>
                  <b>{CheckStatus[item.status]}</b>
                  <br />
                  {item.message}
                  {target?.snippet && (
                    <code className="finding-snippet">{target.snippet}</code>
                  )}
                  {target && (
                    <div className="finding-actions">
                      <button
                        type="button"
                        className="jump-button"
                        disabled={target.kind === "title" ? busy : locked}
                        onClick={() => onJump(item.ruleId, target)}
                      >
                        {target.kind === "block"
                          ? `Jump to block ${target.blockIndex + 1}`
                          : target.kind === "title"
                            ? `Jump to ${target.key}`
                            : `View line ${target.line}`}
                      </button>
                    </div>
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </>
  );
});

const OutlinePanel = memo(function OutlinePanel({
  blocks,
  totalCount,
  filteredCount,
  selected,
  dirty,
  busy,
  locked,
  query,
  filtering,
  page,
  pageCount,
  onQueryChange,
  onClearFilter,
  onPageChange,
  onSelect,
}: {
  blocks: BlockEntry[];
  totalCount: number;
  filteredCount: number;
  selected: number;
  dirty: boolean;
  busy: boolean;
  locked: boolean;
  query: string;
  filtering: boolean;
  page: number;
  pageCount: number;
  onQueryChange: (value: string) => void;
  onClearFilter: () => void;
  onPageChange: (nextPage: number) => void;
  onSelect: (index: number) => void;
}) {
  const hasFilter = query.trim().length > 0;
  return (
    <>
      <div className="outline-filter">
        <label>
          Filter outline
          <input
            type="search"
            value={query}
            maxLength={FILTER_CAP}
            disabled={busy}
            placeholder="Search scenes or dialogue"
            onChange={(e) => {
              const next = e.currentTarget.value;
              if (fits(next, FILTER_CAP)) onQueryChange(next);
            }}
          />
        </label>
        {query && (
          <button
            type="button"
            className="compact-button"
            disabled={busy}
            onClick={onClearFilter}
          >
            Clear filter
          </button>
        )}
      </div>
      {(hasFilter || filtering || pageCount > 1) && (
        <div className="outline-meta" role="status">
          {filtering
            ? "Filtering..."
            : hasFilter
              ? `Showing ${filteredCount} of ${totalCount} blocks`
              : `Page ${page + 1} of ${pageCount}`}
          {hasFilter && pageCount > 1 && ` · Page ${page + 1} of ${pageCount}`}
        </div>
      )}
      {filteredCount > OUTLINE_PAGE_SIZE && (
        <div className="row">
          <button
            type="button"
            disabled={locked || page === 0}
            onClick={() => onPageChange(page - 1)}
          >
            Previous
          </button>
          <button
            type="button"
            disabled={locked || page + 1 >= pageCount}
            onClick={() => onPageChange(page + 1)}
          >
            Next
          </button>
        </div>
      )}
      <nav aria-label="Block outline">
        {blocks.length === 0 ? (
          <p className="outline-empty">
            {hasFilter ? "No matching blocks." : "No blocks yet."}
          </p>
        ) : (
          blocks.map((entry) => (
            <button
              type="button"
              key={entry.id}
              data-block-id={entry.id}
              className={
                dirty && selected === entry.index ? "outline-dirty" : undefined
              }
              disabled={locked}
              aria-current={selected === entry.index}
              onClick={() => onSelect(entry.index)}
            >
              <span>{entry.index + 1}</span>
              {entry.preview}
            </button>
          ))
        )}
      </nav>
    </>
  );
});

const ImportDialog = memo(function ImportDialog({
  dialogRef,
  busy,
  failure,
  onClearFailure,
  onLimitFailure,
  onImport,
}: {
  dialogRef: React.RefObject<HTMLDialogElement | null>;
  busy: boolean;
  failure: string;
  onClearFailure: () => void;
  onLimitFailure: () => void;
  onImport: (source: string) => Promise<boolean>;
}) {
  const [source, setSource] = useState("");
  const deferredSource = useDeferredValue(source);
  const lastAccepted = useRef<AcceptedPaste | null>(null);
  const byteCount = useMemo(() => utf8Length(deferredSource), [deferredSource]);

  function handlePaste(e: React.ClipboardEvent<HTMLTextAreaElement>) {
    const text = e.clipboardData.getData("text/plain");
    const el = e.currentTarget;
    const combined =
      el.value.slice(0, el.selectionStart ?? 0) +
      text +
      el.value.slice(el.selectionEnd ?? 0);
    if (text.length > BLOB || !fits(combined, BLOB)) {
      e.preventDefault();
      lastAccepted.current = null;
      onLimitFailure();
      return;
    }
    lastAccepted.current = { value: combined, cap: BLOB };
  }

  function handleChange(e: React.ChangeEvent<HTMLTextAreaElement>) {
    const text = e.currentTarget.value;
    const cached = lastAccepted.current;
    lastAccepted.current = null;
    if (
      !(cached && cached.cap === BLOB && cached.value === text) &&
      !fits(text, BLOB)
    ) {
      onLimitFailure();
      return;
    }
    onClearFailure();
    setSource(text);
  }

  async function handleReplace() {
    if (busy || !source) return;
    if (!fits(source, BLOB)) {
      onLimitFailure();
      return;
    }
    const ok = await onImport(source);
    if (ok) {
      setSource("");
      dialogRef.current?.close();
    }
  }

  return (
    <dialog
      spellCheck={false}
      ref={dialogRef}
      aria-label="Import Fountain"
      onCancel={(e) => {
        if (busy) e.preventDefault();
      }}
    >
      <h2>Import Fountain</h2>
      <p>
        Import replaces this session and its history. Save a backup in Sync first.
      </p>
      <label>
        Canonical Fountain
        <textarea
          rows={12}
          disabled={busy}
          maxLength={BLOB}
          value={source}
          onPaste={handlePaste}
          onChange={handleChange}
        />
      </label>
      <small className="dialog-meta">
        {byteCount.toLocaleString("en-US")} of {BLOB.toLocaleString("en-US")}{" "}
        bytes
      </small>
      {failure && dialogRef.current?.open && <p role="alert">{failure}</p>}
      <div className="row">
        <button
          type="button"
          disabled={busy || !source}
          className="primary"
          onClick={() => void handleReplace()}
        >
          Replace script
        </button>
        <button
          type="button"
          disabled={busy}
          onClick={() => {
            onClearFailure();
            dialogRef.current?.close();
          }}
        >
          Cancel
        </button>
      </div>
    </dialog>
  );
});

export function Studio({ bridge, closeHost }: { bridge: StudioBridge; closeHost?: CloseHost }) {
  const [doc, setDoc] = useState<StudioDocument>();
  const [tab, setTab] = useState<Tab>("Gates");
  const [selected, select] = useState(0);
  const [draft, edit] = useState("");
  const [key, setKey] = useState("Title");
  const [value, setValue] = useState("");
  const [preview, showPreview] = useState(false);
  const [report, setReport] = useState<GateReport>();
  const [failure, fail] = useState("");
  const [staleRevision, setStaleRevision] = useState(false);
  const [busy, setBusy] = useState(false);
  const [packet, setPacket] = useState("");
  const [snapshotRevision, setSnapshotRevision] = useState<string>();
  const [vector, setVector] = useState("");
  const [ids, setIds] = useState("");
  const [past, setPast] = useState<string>();
  const [receipt, setReceipt] = useState<Receipt>();
  const [confirm, setConfirm] = useState<"delete" | "snapshot" | File>();
  const [outlineQuery, setOutlineQuery] = useState("");
  const [outlinePage, setOutlinePage] = useState(0);
  const [activeFinding, setActiveFinding] = useState<ActiveFinding>();
  const [, startTransition] = useTransition();
  const modal = useRef<HTMLDialogElement>(null);
  const inspector = useRef<HTMLElement>(null);
  const editorRef = useRef<HTMLTextAreaElement>(null);
  const titleValueRef = useRef<HTMLInputElement>(null);
  const lastAccepted = useRef<AcceptedPaste | null>(null);
  const working = useRef(false);
  const initialized = useRef(false);

  const docIndex = useMemo(() => buildDocumentIndex(doc), [doc]);
  const deferredQuery = useDeferredValue(outlineQuery);
  const deferredFountain = useDeferredValue(doc?.fountain ?? "");
  const localVector = useMemo(
    () => (doc ? base64Encode(doc.vector) : ""),
    [doc],
  );
  const filteredBlocks = useMemo(
    () => filterOutline(docIndex.blocks, deferredQuery),
    [docIndex.blocks, deferredQuery],
  );
  const pageCount = Math.max(
    1,
    Math.ceil(filteredBlocks.length / OUTLINE_PAGE_SIZE),
  );
  const safePage = Math.min(outlinePage, pageCount - 1);
  const pageStart = safePage * OUTLINE_PAGE_SIZE;
  const visibleBlocks = useMemo(
    () => filteredBlocks.slice(pageStart, pageStart + OUTLINE_PAGE_SIZE),
    [filteredBlocks, pageStart],
  );

  const block = doc?.blocks[selected];
  const blockMeta = docIndex.blocks[selected];
  const dirty = draft !== (block?.source ?? "");
  const locked = busy || dirty;
  const titlePending = doc && value !== (doc.titles[key] ?? "");
  const backupLocked = locked || staleRevision || titlePending;
  const title = doc?.titles.Title || "Untitled screenplay";
  const editorRows = useMemo(() => boundedRowCount(draft), [draft]);

  function field(
    cap: number,
    set: (value: string) => void,
    kind?: FieldKind,
  ) {
    return {
      maxLength: cap,
      onPaste(e: React.ClipboardEvent<HTMLInputElement | HTMLTextAreaElement>) {
        const text = e.clipboardData.getData("text/plain");
        const el = e.currentTarget;
        const combined =
          el.value.slice(0, el.selectionStart ?? 0) +
          text +
          el.value.slice(el.selectionEnd ?? 0);
        if (text.length > cap || !fieldAllowed(combined, cap, kind)) {
          e.preventDefault();
          lastAccepted.current = null;
          fail(limit);
          return;
        }
        lastAccepted.current = { value: combined, cap, kind };
      },
      onChange(e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) {
        const text = e.currentTarget.value;
        const cached = lastAccepted.current;
        lastAccepted.current = null;
        if (
          !(
            cached &&
            cached.cap === cap &&
            cached.kind === kind &&
            cached.value === text
          ) &&
          !fieldAllowed(text, cap, kind)
        ) {
          fail(limit);
          return;
        }
        fail("");
        set(text);
      },
    };
  }

  useEffect(() => {
    if (!initialized.current) {
      initialized.current = true;
      void run("status");
    }
  }, []);

  function inspect(next: Tab) {
    setConfirm(undefined);
    setTab(next);
    inspector.current?.scrollIntoView?.({ block: "nearest" });
  }

  const choose = useCallback(
    (d: StudioDocument, index: number, keepFilter = true) => {
      const i = Math.max(0, Math.min(index, d.blocks.length - 1));
      select(i);
      edit(d.blocks[i]?.source ?? "");
      showPreview(false);
      setConfirm(undefined);
      if (!keepFilter || !outlineQuery.trim()) {
        setOutlinePage(Math.floor(i / OUTLINE_PAGE_SIZE));
      }
    },
    [outlineQuery],
  );

  async function run(
    command: Command,
    input: Input = {},
    index = selected,
    backup?: File,
  ): Promise<boolean> {
    if (working.current) return false;
    working.current = true;
    setBusy(true);
    fail("");
    setConfirm(undefined);
    try {
      if (command === "sync_import") {
        const envelope = backup
          ? new Uint8Array(await backup.arrayBuffer())
          : await convertPacket(packet);
        input = { ...input, envelope };
      }
      if (command === "sync_export_updates")
        input = { ...input, envelope: readVector(vector) };
      if (command === "export_pdf" || command === "export_interchange")
        setReceipt(undefined);
      const response = await bridge.run(command, {
        ...input,
        revision: doc ? revision(doc) : "",
      });
      if (response.error) {
        fail(safeMessage(response.error.code));
        if (response.error.code === "VECTOR") setStaleRevision(true);
        setSnapshotRevision(undefined);
        return false;
      }
      const d = response.document;
      if (d) {
        if (d.privacy !== PrivacyMode.SOVEREIGN) {
          fail("Offline mode required.");
          return false;
        }
        setDoc(d);
        setStaleRevision(false);
        setReceipt(undefined);
        setReport(undefined);
        setPast(undefined);
        setActiveFinding(undefined);
        if (d.peer !== doc?.peer) {
          setIds("");
          setVector("");
          setPacket("");
          setSnapshotRevision(undefined);
          setKey("Title");
          setValue(d.titles.Title ?? "");
          setOutlineQuery("");
          choose(d, index, false);
        } else {
          choose(d, index, true);
        }
        if (command === "sync_import" && doc?.peer === d.peer)
          setValue(d.titles[key] ?? "");
        const checked = await bridge.run("validate", { revision: revision(d) });
        if (checked.error) {
          fail(safeMessage(checked.error.code));
          if (checked.error.code === "VECTOR") setStaleRevision(true);
          setSnapshotRevision(undefined);
        }
        else setReport(checked.report);
        return true;
      } else if (command === "validate") setReport(response.report);
      else if (command === "history_frontiers") {
        setIds(response.points.map((p) => p.peer + ":" + p.counter).join("\n"));
        setPast(undefined);
      } else if (command === "history_checkout") setPast(response.preview);
      else if (command.startsWith("sync_export")) {
        setPacket(await convertPacket(response.envelope));
        setSnapshotRevision(command === "sync_export_snapshot" && doc ? revision(doc) : undefined);
      } else if (response.savedName)
        setReceipt({
          name: response.savedName,
          digest: response.sha256,
          pages: response.pageCount,
        });
      else {
        fail(generic);
        return false;
      }
      return true;
    } catch {
      setSnapshotRevision(undefined);
      fail(generic);
      return false;
    } finally {
      setBusy(false);
      working.current = false;
    }
  }

  function applyBlock() {
    if (busy || !dirty) return;
    void (block
      ? run("update_block", { id: block.id, source: draft })
      : run("insert_block", { source: draft }));
  }

  function discardDraft() {
    if (busy || !dirty) return;
    edit(block?.source ?? "");
    if (!staleRevision) fail("");
    editorRef.current?.focus();
  }

  function pdf() {
    inspect("Export");
    void run("export_pdf");
  }

  const handleOutlineQuery = useCallback((next: string) => {
    setOutlineQuery(next);
    setOutlinePage(0);
  }, []);

  const handleClearFilter = useCallback(() => {
    setOutlineQuery("");
    setOutlinePage(Math.floor(selected / OUTLINE_PAGE_SIZE));
  }, [selected]);

  const handleOutlinePage = useCallback((nextPage: number) => {
    startTransition(() => setOutlinePage(nextPage));
  }, []);

  const handleOutlineSelect = useCallback(
    (index: number) => {
      if (!doc || locked) return;
      setActiveFinding(undefined);
      choose(doc, index, true);
    },
    [doc, locked, choose],
  );

  const handleJumpFinding = useCallback(
    (ruleId: string, target: FindingTarget) => {
      if (!doc) return;
      const span = formatSpanLabel(target.line, target.lineEnd);
      if (target.kind === "title") {
        if (busy) return;
        setKey(target.key);
        setValue(doc.titles[target.key] ?? "");
        setActiveFinding({
          ruleId,
          span,
          label: `Title field ${target.key}`,
        });
        titleValueRef.current?.focus();
        return;
      }
      if (locked) return;
      if (target.kind === "block") {
        choose(doc, target.blockIndex, true);
        if (outlineQuery.trim()) {
          const pos = filteredBlocks.findIndex(
            (entry) => entry.index === target.blockIndex,
          );
          if (pos >= 0) {
            setOutlinePage(Math.floor(pos / OUTLINE_PAGE_SIZE));
          } else {
            setOutlineQuery("");
            setOutlinePage(Math.floor(target.blockIndex / OUTLINE_PAGE_SIZE));
          }
        } else {
          setOutlinePage(Math.floor(target.blockIndex / OUTLINE_PAGE_SIZE));
        }
        setActiveFinding({
          ruleId,
          span,
          label: `Block ${target.blockIndex + 1}`,
        });
        editorRef.current?.focus();
        return;
      }
      startTransition(() => showPreview(true));
      setActiveFinding({
        ruleId,
        span,
        label: span || `Line ${target.line}`,
      });
    },
    [doc, busy, locked, choose, outlineQuery, filteredBlocks],
  );

  const handleImportFountain = useCallback(
    (sourceText: string) => run("load_fountain", { source: sourceText }, 0),
    [doc, selected, packet, vector, key],
  );

  const handleClearFailure = useCallback(() => fail(""), []);
  const handleLimitFailure = useCallback(() => fail(limit), []);

  const guard = closeHost && <CloseGuard host={closeHost} busy={busy} />;
  if (!doc)
    return (
      <>
        {guard}
        <main role="status">
          {failure || "Opening Studio…"}
          {failure && (
            <button type="button" onClick={() => void run("status")}>
              Retry
            </button>
          )}
        </main>
      </>
    );

  const addAt = block ? selected + 1 : 0;
  const blockSpanLabel = blockMeta
    ? formatSpanLabel(blockMeta.startLine, blockMeta.endLine)
    : "";

  return (
    <>
      {guard}
      <header>
        <svg width="34" height="36" viewBox="0 0 34 36" aria-hidden="true">
          <path
            fill="currentColor"
            d="M2 8h6v20H2zM14 1h6v34h-6zM26 8h6v20h-6z"
          />
        </svg>
        <div className="brand">
          <small>SIALKI / STUDIO</small>
          <h1>{title}</h1>
        </div>
        <span className="pill">SOVEREIGN (Local Offline)</span>
        <code>Peer {doc.peer}</code>
        <div className="row">
          <button
            type="button"
            disabled={locked}
            onClick={() => {
              inspect("Gates");
              void run("validate");
            }}
          >
            Validate
          </button>
          <button
            type="button"
            className="primary"
            disabled={locked}
            onClick={pdf}
          >
            Save PDF
          </button>
          <button
            type="button"
            aria-label="Toggle sync drawer"
            aria-pressed={tab === "Sync"}
            onClick={() => inspect(tab === "Sync" ? "Gates" : "Sync")}
          >
            Sync
          </button>
        </div>
      </header>
      <div className={dirty && !busy ? "notice dirty" : "notice"} role="status">
        {busy
          ? "Working…"
          : dirty
            ? "Unapplied block. Apply or discard your edit. The session is not saved."
            : "Session is not saved automatically. Use Save backup in Sync before closing."}
      </div>
      {(failure || staleRevision) && (
        <div className="alert-bar" role="alert">
          <span>{failure || safeMessage("VECTOR")}</span>
          {staleRevision && dirty && <span>Copy your draft before discarding it. Refreshing loads the current revision and replaces the draft.</span>}
          {staleRevision && (
            <button
              type="button"
              className="compact-button"
              disabled={busy || dirty}
              onClick={() => void run("get_document")}
            >
              Refresh revision
            </button>
          )}
        </div>
      )}
      <main aria-busy={busy} spellCheck={false}>
        <aside>
          <h2>Title page</h2>
          {docIndex.titles.map((entry) => (
            <button
              type="button"
              className="metadata"
              key={entry.key}
              disabled={busy}
              onClick={() => {
                setKey(entry.key);
                setValue(entry.value);
              }}
            >
              {entry.key} · {entry.value}
            </button>
          ))}
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void run("upsert_title", { key, source: value });
            }}
          >
            <label>
              Field
              <input
                required
                value={key}
                disabled={busy}
                {...field(64, setKey)}
              />
            </label>
            <label>
              Value
              <input
                ref={titleValueRef}
                required
                value={value}
                disabled={busy}
                {...field(FIELD, setValue)}
              />
            </label>
            <button type="submit" disabled={locked}>
              Save field
            </button>
          </form>
          <h2>
            Outline <span>{doc.blockCount}</span>
          </h2>
          <div className="row">
            <button
              type="button"
              disabled={locked || !selected}
              onClick={() =>
                void run(
                  "move_block",
                  { id: block?.id, index: selected - 1 },
                  selected - 1,
                )
              }
            >
              Up
            </button>
            <button
              type="button"
              disabled={locked || addAt >= doc.blocks.length}
              onClick={() =>
                void run("move_block", { id: block?.id, index: addAt }, addAt)
              }
            >
              Down
            </button>
            <button
              type="button"
              disabled={locked || !block}
              onClick={() => setConfirm("delete")}
            >
              Delete
            </button>
          </div>
          {confirm === "delete" && (
            <div>
              Delete block {selected + 1}?
              <button
                type="button"
                disabled={locked}
                onClick={() => void run("delete_block", { id: block?.id })}
              >
                Confirm delete
              </button>
              <button type="button" onClick={() => setConfirm(undefined)}>
                Cancel
              </button>
            </div>
          )}
          <OutlinePanel
            blocks={visibleBlocks}
            totalCount={doc.blocks.length}
            filteredCount={filteredBlocks.length}
            selected={selected}
            dirty={dirty}
            busy={busy}
            locked={locked}
            query={outlineQuery}
            filtering={outlineQuery !== deferredQuery}
            page={safePage}
            pageCount={pageCount}
            onQueryChange={handleOutlineQuery}
            onClearFilter={handleClearFilter}
            onPageChange={handleOutlinePage}
            onSelect={handleOutlineSelect}
          />
        </aside>
        <section className="desk">
          <div className="row tools">
            <button
              type="button"
              disabled={locked}
              onClick={() => {
                fail("");
                modal.current?.showModal();
              }}
            >
              Import Fountain
            </button>
            <button
              type="button"
              disabled={locked}
              onClick={() => void run("insert_block", { index: addAt }, addAt)}
            >
              + Insert block
            </button>
            <button
              type="button"
              disabled={locked}
              aria-pressed={preview}
              onClick={() => startTransition(() => showPreview(!preview))}
            >
              {preview ? "Edit" : "Preview"}
            </button>
          </div>
          <article>
            <small>
              {preview ? "CANONICAL FOUNTAIN" : "SCREENPLAY"} /{" "}
              {doc.sourceBytes} BYTES
            </small>
            {activeFinding && (
              <div className="finding-banner" role="status">
                <span>
                  Inspecting {activeFinding.ruleId}: {activeFinding.span} (
                  {activeFinding.label})
                </span>
                <button
                  type="button"
                  className="compact-button"
                  onClick={() => setActiveFinding(undefined)}
                >
                  Dismiss
                </button>
              </div>
            )}
            {preview ? (
              <CanonicalPreview fountain={deferredFountain} />
            ) : (
              <>
                <h2>{title}</h2>
                {!block && (
                  <p>
                    Import a Fountain script or write your first block below.
                  </p>
                )}
                {doc.blocks
                  .slice(Math.max(0, selected - 3), selected)
                  .map((b) => (
                    <pre key={b.id}>{b.source || " "}</pre>
                  ))}
                <div className="row spread editor-header">
                  {blockSpanLabel && <small>{blockSpanLabel}</small>}
                  <span
                    className={dirty ? "badge dirty-badge" : "badge"}
                    role="status"
                  >
                    {dirty ? "Unapplied changes" : "No unapplied changes"}
                  </span>
                </div>
                <label>
                  Block {selected + 1}
                  <textarea
                    ref={editorRef}
                    className={dirty ? "draft-dirty" : undefined}
                    disabled={busy}
                    rows={editorRows}
                    value={draft}
                    onKeyDown={(e) => {
                      if (
                        (e.ctrlKey || e.metaKey) &&
                        e.key === "Enter" &&
                        !busy &&
                        dirty
                      ) {
                        e.preventDefault();
                        applyBlock();
                      } else if (e.key === "Escape" && !busy && dirty) {
                        e.preventDefault();
                        discardDraft();
                      }
                    }}
                    {...field(FIELD, edit)}
                  />
                </label>
                <div className="row">
                  <button
                    type="button"
                    className="primary"
                    aria-keyshortcuts="Control+Enter Meta+Enter"
                    disabled={busy || !dirty}
                    onClick={applyBlock}
                  >
                    Apply block
                  </button>
                  <button
                    type="button"
                    aria-keyshortcuts="Escape"
                    disabled={busy || !dirty}
                    onClick={discardDraft}
                  >
                    Discard
                  </button>
                </div>
                <small className="shortcut-hint">
                  Keyboard: Ctrl+Enter to apply, Escape to discard.
                </small>
                {doc.blocks.slice(selected + 1, selected + 5).map((b) => (
                  <pre key={b.id}>{b.source || " "}</pre>
                ))}
              </>
            )}
          </article>
        </section>
        <aside ref={inspector}>
          <div className="row tabs" role="group" aria-label="Inspector">
            {(["Gates", "Sync", "Export"] as const).map((t) => (
              <button
                type="button"
                key={t}
                aria-pressed={tab === t}
                onClick={() => setTab(t)}
              >
                {t}
              </button>
            ))}
          </div>
          {tab === "Gates" && (
            <>
              <h2>Script checks</h2>
              <Findings
                report={report}
                docIndex={docIndex}
                locked={locked}
                busy={busy}
                onJump={handleJumpFinding}
              />
            </>
          )}
          {tab === "Sync" && (
            <>
              <h2>Offline sync</h2>
              <h3>Session backup</h3>
              <p>
                Each backup creates an unencrypted file with the full edit history,
                including deleted text. Apply drafts and save title fields first.
              </p>
              {titlePending && (
                <p role="status">Save the title field or revert its value before using backups.</p>
              )}
              <button
                type="button"
                disabled={backupLocked}
                onClick={() => void run("export_interchange", { format: "sckd" })}
              >
                Save backup
              </button>
              {receipt?.name.endsWith(".sckd") && (
                <section role="status">
                  <p>Backup written to Sialki Studio Exports in your home folder.</p>
                  <code>{receipt.name}</code>
                  <p>Later edits require a new backup.</p>
                  <small>SHA-256</small>
                  <code>{receipt.digest}</code>
                </section>
              )}
              <p>
                Only accept data from a trusted writer of this script. A
                checksum cannot verify identity.
              </p>
              <label>
                Choose a backup
                <input
                  type="file"
                  accept=".sckd"
                  disabled={backupLocked}
                  onChange={(event) => {
                    const file = event.currentTarget.files?.[0];
                    event.currentTarget.value = "";
                    setConfirm(undefined);
                    if (!file) return;
                    if (!file.size || file.size > BLOB || !/\.sckd$/i.test(file.name)) {
                      fail("Choose a nonempty .sckd backup up to 4 MiB.");
                      return;
                    }
                    fail("");
                    setConfirm(file);
                  }}
                />
              </label>
              {confirm instanceof File && (
                <section>
                  <p>Replace this session and its history with <bdi>{confirm.name}</bdi>?</p>
                  <p>Unsaved changes will be lost.</p>
                  <div className="row">
                    <button type="button" onClick={() => setConfirm(undefined)}>Cancel</button>
                    <button
                      type="button"
                      disabled={backupLocked}
                      onClick={() => void run("sync_import", { format: "snapshot" }, 0, confirm)}
                    >
                      Restore backup
                    </button>
                  </div>
                </section>
              )}
              <h3>Copy or merge an envelope</h3>
              <p>Export snapshot fills the SCKD envelope below; it does not save a file. Copy the envelope to a secure file before closing. PDF, FDX and Fountain exports do not preserve session history.</p>
              <p>Export a new snapshot after subsequent changes; the envelope does not update automatically.</p>
              <label>
                Local vector
                <textarea readOnly value={localVector} />
              </label>
              <label>
                Receiver vector
                <textarea
                  value={vector}
                  {...field(encoded(VECTOR), setVector, "vector")}
                />
              </label>
              <div className="row">
                <button
                  type="button"
                  disabled={locked}
                  onClick={() => void run("sync_export_snapshot")}
                >
                  Export snapshot
                </button>
                <button
                  type="button"
                  disabled={locked || !vector}
                  onClick={() => void run("sync_export_updates")}
                >
                  Export updates
                </button>
              </div>
              <label>
                SCKD envelope
                <textarea
                  rows={4}
                  disabled={busy}
                  value={packet}
                  {...field(
                    encoded(BLOB),
                    (text) => {
                      setPacket(text);
                      setSnapshotRevision(undefined);
                      setConfirm(undefined);
                    },
                    "packet",
                  )}
                />
              </label>
              {packet && snapshotRevision && (dirty || !doc || snapshotRevision !== revision(doc)) && <p role="status">This snapshot may not include your latest changes. Apply any draft and export a new snapshot before copying.</p>}
              {packet && !snapshotRevision && <p role="status">This envelope may not be a current snapshot. For a backup, export a new snapshot after your latest changes.</p>}
              <div className="row">
                <button
                  type="button"
                  disabled={locked || !packet}
                  onClick={() =>
                    void run("sync_import", {
                      format: "updates",
                    })
                  }
                >
                  Merge updates
                </button>
                <button
                  type="button"
                  disabled={locked || !packet}
                  onClick={() => setConfirm("snapshot")}
                >
                  Restore snapshot
                </button>
              </div>
              {confirm === "snapshot" && (
                <div>
                  Replace this session and its history?
                  <button
                    type="button"
                    disabled={locked}
                    onClick={() =>
                      void run("sync_import", { format: "snapshot" }, 0)
                    }
                  >
                    Replace session
                  </button>
                  <button type="button" onClick={() => setConfirm(undefined)}>
                    Cancel
                  </button>
                </div>
              )}
              <h2>History</h2>
              <button
                type="button"
                disabled={locked}
                onClick={() => void run("history_frontiers")}
              >
                Read frontiers
              </button>
              <label>
                History IDs (peer:counter)
                <textarea
                  value={ids}
                  disabled={busy}
                  {...field(
                    HISTORY,
                    (text) => {
                      setIds(text);
                      setPast(undefined);
                    },
                    "history",
                  )}
                />
              </label>
              <button
                type="button"
                disabled={locked || !ids.trim()}
                onClick={() => {
                  try {
                    void run("history_checkout", { points: parsePoints(ids) });
                  } catch {
                    fail(
                      "Check the history IDs. Use peer:counter on each line.",
                    );
                  }
                }}
              >
                Preview history
              </button>
              {past !== undefined && <pre>{past || "Empty script"}</pre>}
              <small>Vector SHA-256</small>
              <code>{doc.vectorSha256}</code>
            </>
          )}
          {tab === "Export" && (
            <>
              <h2>Save to Sialki Studio Exports</h2>
              <div className="row">
                <button type="button" disabled={locked} onClick={pdf}>
                  US Letter PDF
                </button>
                {["fountain", "fdx"].map((format) => (
                  <button
                    type="button"
                    key={format}
                    disabled={locked}
                    onClick={() => void run("export_interchange", { format })}
                  >
                    {format === "fdx" ? "FDX" : "Fountain"}
                  </button>
                ))}
              </div>
              {receipt && (
                <section>
                  <h3>{receipt.name}</h3>
                  {receipt.pages > 0 && <p>Pages {receipt.pages}</p>}
                  <p role="status">
                    Saved in Sialki Studio Exports in your home folder.
                  </p>
                  <small>SHA-256</small>
                  <code>{receipt.digest}</code>
                </section>
              )}
            </>
          )}
        </aside>
      </main>
      <ImportDialog
        dialogRef={modal}
        busy={busy}
        failure={failure}
        onClearFailure={handleClearFailure}
        onLimitFailure={handleLimitFailure}
        onImport={handleImportFountain}
      />
    </>
  );
}
