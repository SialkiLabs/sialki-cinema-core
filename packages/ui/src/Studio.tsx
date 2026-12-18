import { useEffect, useRef, useState } from "react";
import { base64Encode } from "@bufbuild/protobuf/wire";
import { convertPacket, readVector } from "./clipboard";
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
const revision = (d: StudioDocument) => d.peer + ":" + d.vectorSha256;

function Findings({ report }: { report?: GateReport }) {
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
          {report.checks.map((item, i) => (
            <tr key={i}>
              <td>
                {item.ruleId}
                {item.line > 0 && (
                  <small>
                    Lines {item.line} to {item.lineEnd || item.line}
                  </small>
                )}
              </td>
              <td>
                <b>{CheckStatus[item.status]}</b>
                <br />
                {item.message}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

export function Studio({ bridge }: { bridge: StudioBridge }) {
  const [doc, setDoc] = useState<StudioDocument>();
  const [tab, setTab] = useState<Tab>("Gates");
  const [selected, select] = useState(0);
  const [draft, edit] = useState("");
  const [key, setKey] = useState("Title");
  const [value, setValue] = useState("");
  const [preview, showPreview] = useState(false);
  const [report, setReport] = useState<GateReport>();
  const [failure, fail] = useState("");
  const [busy, setBusy] = useState(false);
  const [source, setSource] = useState("");
  const [packet, setPacket] = useState("");
  const [vector, setVector] = useState("");
  const [ids, setIds] = useState("");
  const [past, setPast] = useState<string>();
  const [receipt, setReceipt] = useState<Receipt>();
  const [confirm, setConfirm] = useState<"delete" | "snapshot">();
  const modal = useRef<HTMLDialogElement>(null);
  const inspector = useRef<HTMLElement>(null);
  const working = useRef(false);
  const initialized = useRef(false);
  const block = doc?.blocks[selected];
  const dirty = draft !== (block?.source ?? "");
  const locked = busy || dirty;
  const title = doc?.titles.Title || "Untitled screenplay";

  function field(
    cap: number,
    set: (value: string) => void,
    kind?: "history" | "packet" | "vector",
  ) {
    function allowed(value: string) {
      if (!fits(value, cap)) return false;
      if (kind === "history") {
        try {
          parsePoints(value, true);
        } catch {
          return false;
        }
      }
      if (kind === "packet" || kind === "vector")
        return packetFits(value, kind === "packet" ? BLOB : VECTOR);
      return true;
    }
    return {
      maxLength: cap,
      onPaste(e: React.ClipboardEvent<HTMLInputElement | HTMLTextAreaElement>) {
        const text = e.clipboardData.getData("text/plain");
        const el = e.currentTarget;
        if (
          text.length > cap ||
          !allowed(
            el.value.slice(0, el.selectionStart ?? 0) +
              text +
              el.value.slice(el.selectionEnd ?? 0),
          )
        ) {
          e.preventDefault();
          fail(limit);
        }
      },
      onChange(e: React.ChangeEvent<HTMLInputElement | HTMLTextAreaElement>) {
        const text = e.currentTarget.value;
        if (!allowed(text)) {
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
    setTab(next);
    inspector.current?.scrollIntoView?.({ block: "nearest" });
  }

  function choose(d: StudioDocument, index: number) {
    const i = Math.max(0, Math.min(index, d.blocks.length - 1));
    select(i);
    edit(d.blocks[i]?.source ?? "");
    showPreview(false);
    setConfirm(undefined);
  }

  async function run(command: Command, input: Input = {}, index = selected) {
    if (working.current) return;
    working.current = true;
    setBusy(true);
    fail("");
    setConfirm(undefined);
    try {
      if (command === "sync_import")
        input = { ...input, envelope: await convertPacket(packet) };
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
        return;
      }
      const d = response.document;
      if (d) {
        if (d.privacy !== PrivacyMode.SOVEREIGN) {
          fail("Offline mode required.");
          return;
        }
        setDoc(d);
        choose(d, index);
        setReceipt(undefined);
        setReport(undefined);
        setPast(undefined);
        if (d.peer !== doc?.peer) {
          setIds("");
          setVector("");
          setPacket("");
          setKey("Title");
          setValue(d.titles.Title ?? "");
        }
        if (command === "load_fountain") {
          modal.current?.close();
          setSource("");
        }
        if (command === "sync_import" && doc?.peer === d.peer)
          setValue(d.titles[key] ?? "");
        const checked = await bridge.run("validate", { revision: revision(d) });
        if (checked.error) fail(safeMessage(checked.error.code));
        else setReport(checked.report);
      } else if (command === "validate") setReport(response.report);
      else if (command === "history_frontiers") {
        setIds(response.points.map((p) => p.peer + ":" + p.counter).join("\n"));
        setPast(undefined);
      } else if (command === "history_checkout") setPast(response.preview);
      else if (command.startsWith("sync_export"))
        setPacket(await convertPacket(response.envelope));
      else if (response.savedName)
        setReceipt({
          name: response.savedName,
          digest: response.sha256,
          pages: response.pageCount,
        });
      else fail(generic);
    } catch {
      fail(generic);
    } finally {
      setBusy(false);
      working.current = false;
    }
  }

  function pdf() {
    inspect("Export");
    void run("export_pdf");
  }

  if (!doc)
    return (
      <main role="status">
        {failure || "Opening Studio…"}
        {failure && <button onClick={() => run("status")}>Retry</button>}
      </main>
    );

  const start = Math.floor(selected / 80) * 80;
  const group = doc.blocks.slice(start, start + 80);
  const addAt = block ? selected + 1 : 0;
  return (
    <>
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
            disabled={locked}
            onClick={() => {
              inspect("Gates");
              void run("validate");
            }}
          >
            Validate
          </button>
          <button className="primary" disabled={locked} onClick={pdf}>
            Save PDF
          </button>
          <button
            aria-label="Toggle sync drawer"
            aria-pressed={tab === "Sync"}
            onClick={() => inspect(tab === "Sync" ? "Gates" : "Sync")}
          >
            Sync
          </button>
        </div>
      </header>
      <div className="notice" role="status">
        {busy
          ? "Working…"
          : dirty
            ? "Unsaved block. Apply or discard your edit."
            : "Session in memory. Export a snapshot before closing."}
      </div>
      {failure && <div role="alert">{failure}</div>}
      <main aria-busy={busy} spellCheck={false}>
        <aside>
          <h2>Title page</h2>
          {Object.entries(doc.titles).map(([k, v]) => (
            <button
              className="metadata"
              key={k}
              disabled={busy}
              onClick={() => {
                setKey(k);
                setValue(v);
              }}
            >
              {k} · {v}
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
                required

                value={value}
                disabled={busy}
                {...field(FIELD, setValue)}
              />
            </label>
            <button disabled={locked}>Save field</button>
          </form>
          <h2>
            Outline <span>{doc.blockCount}</span>
          </h2>
          <div className="row">
            <button
              disabled={locked || !selected}
              onClick={() =>
                run(
                  "move_block",
                  { id: block?.id, index: selected - 1 },
                  selected - 1,
                )
              }
            >
              Up
            </button>
            <button
              disabled={locked || addAt >= doc.blocks.length}
              onClick={() =>
                run("move_block", { id: block?.id, index: addAt }, addAt)
              }
            >
              Down
            </button>
            <button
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
                disabled={locked}
                onClick={() => run("delete_block", { id: block?.id })}
              >
                Confirm delete
              </button>
              <button onClick={() => setConfirm(undefined)}>Cancel</button>
            </div>
          )}
          {doc.blockCount > 80 && (
            <div className="row">
              <button
                disabled={locked || !start}
                onClick={() => choose(doc, start - 1)}
              >
                Previous
              </button>
              <button
                disabled={locked || start + 80 >= doc.blockCount}
                onClick={() => choose(doc, start + 80)}
              >
                Next
              </button>
            </div>
          )}
          <nav aria-label="Block outline">
            {group.map((b, i) => (
              <button
                key={b.id}
                disabled={locked}
                aria-current={selected === start + i}
                onClick={() => choose(doc, start + i)}
              >
                <span>{start + i + 1}</span>
                {b.source.trim().slice(0, 72) || "Blank line"}
              </button>
            ))}
          </nav>
        </aside>
        <section className="desk">
          <div className="row tools">
            <button
              disabled={locked}
              onClick={() => {
                fail("");
                modal.current?.showModal();
              }}
            >
              Import Fountain
            </button>
            <button
              disabled={locked}
              onClick={() => run("insert_block", { index: addAt }, addAt)}
            >
              + Insert block
            </button>
            <button
              disabled={locked}
              aria-pressed={preview}
              onClick={() => showPreview(!preview)}
            >
              {preview ? "Edit" : "Preview"}
            </button>
          </div>
          <article>
            <small>
              {preview ? "CANONICAL FOUNTAIN" : "SCREENPLAY"} /{" "}
              {doc.sourceBytes} BYTES
            </small>
            {preview ? (
              <pre>{doc.fountain}</pre>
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
                <label>
                  Block {selected + 1}
                  <textarea
                    disabled={busy}
                    rows={Math.max(
                      6,
                      Math.min(24, draft.split("\n").length + 1),
                    )}

                    value={draft}
                    {...field(FIELD, edit)}
                  />
                </label>
                <div className="row">
                  <button
                    className="primary"
                    disabled={busy || !dirty}
                    onClick={() =>
                      block
                        ? run("update_block", { id: block.id, source: draft })
                        : run("insert_block", { source: draft })
                    }
                  >
                    Apply block
                  </button>
                  <button
                    disabled={busy || !dirty}
                    onClick={() => edit(block?.source ?? "")}
                  >
                    Discard
                  </button>
                </div>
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
              <Findings report={report} />
            </>
          )}
          {tab === "Sync" && (
            <>
              <h2>Offline sync</h2>
              <p>
                Only accept data from a trusted writer of this script. A
                checksum cannot verify identity.
              </p>
              <label>
                Local vector
                <textarea readOnly value={base64Encode(doc.vector)} />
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
                  disabled={locked}
                  onClick={() => run("sync_export_snapshot")}
                >
                  Export snapshot
                </button>
                <button
                  disabled={locked || !vector}
                  onClick={() => run("sync_export_updates")}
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
                      setConfirm(undefined);
                    },
                    "packet",
                  )}
                />
              </label>
              <div className="row">
                <button
                  disabled={locked || !packet}
                  onClick={() =>
                    run("sync_import", {
                      format: "updates",
                    })
                  }
                >
                  Merge updates
                </button>
                <button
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
                    disabled={locked}
                    onClick={() =>
                      run("sync_import", { format: "snapshot" }, 0)
                    }
                  >
                    Replace session
                  </button>
                  <button onClick={() => setConfirm(undefined)}>Cancel</button>
                </div>
              )}
              <h2>History</h2>
              <button
                disabled={locked}
                onClick={() => run("history_frontiers")}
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
                <button disabled={locked} onClick={pdf}>
                  US Letter PDF
                </button>
                {["fountain", "fdx"].map((format) => (
                  <button
                    key={format}
                    disabled={locked}
                    onClick={() => run("export_interchange", { format })}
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
      <dialog
        spellCheck={false}
        ref={modal}
        aria-label="Import Fountain"
        onCancel={(e) => {
          if (busy) e.preventDefault();
        }}
      >
        <h2>Import Fountain</h2>
        <p>
          Import replaces this session and its history. Keep a snapshot first.
        </p>
        <label>
          Canonical Fountain
          <textarea
            rows={12}
            disabled={busy}
            value={source}
            {...field(BLOB, setSource)}
          />
        </label>
        {failure && modal.current?.open && <p role="alert">{failure}</p>}
        <div className="row">
          <button
            disabled={busy || !source}
            className="primary"
            onClick={() => run("load_fountain", { source }, 0)}
          >
            Replace script
          </button>
          <button
            disabled={busy}
            onClick={() => {
              fail("");
              modal.current?.close();
            }}
          >
            Cancel
          </button>
        </div>
      </dialog>
    </>
  );
}
