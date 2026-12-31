import { useEffect, useRef, useState } from "react";

export interface CloseHost {
  listen(
    handler: (event: { preventDefault(): void }) => void,
  ): Promise<() => void>;
  destroy(): Promise<void>;
}
export function CloseGuard({ host, busy = false }: { host: CloseHost; busy?: boolean }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [open, setOpen] = useState(false);
  const [registrationFailed, setRegistrationFailed] = useState(false);
  const [closeFailed, setCloseFailed] = useState(false);
  const [modalFailed, setModalFailed] = useState(false);
  const [closing, setClosing] = useState(false);
  const closingRef = useRef(false);
  useEffect(() => {
    let alive = true;
    let unlisten: (() => void) | undefined;
    const onClose = (event: { preventDefault(): void }) => {
      // A late callback must still prevent the host's default close.
      event.preventDefault();
      if (!alive) return;
      setOpen(true);
      setCloseFailed(false);
    };
    void Promise.resolve()
      .then(() => host.listen(onClose))
      .then((stop) => {
        if (alive) unlisten = stop;
        else stop();
      })
      .catch(() => {
        if (alive) setRegistrationFailed(true);
      });
    return () => {
      alive = false;
      unlisten?.();
    };
  }, [host]);
  useEffect(() => {
    const node = dialog.current;
    if (!node) return;
    if (open && !node.open) {
      try {
        node.showModal();
      } catch {
        if (!node.open) setModalFailed(true);
      }
      if (node.open) {
        try {
          node.querySelector<HTMLButtonElement>("[data-keep]")?.focus();
        } catch {
          /* The open dialog remains usable. */
        }
      }
    } else if (!open && node.open) node.close();
  }, [open]);
  const keepWorking = () => {
    if (!closingRef.current) {
      setOpen(false);
      setModalFailed(false);
    }
  };
  const leave = async () => {
    if (busy || closingRef.current) return;
    closingRef.current = true;
    setClosing(true);
    try {
      await host.destroy();
    } catch {
      closingRef.current = false;
      setCloseFailed(true);
      setClosing(false);
    }
  };
  return (
    <>
      {registrationFailed && (
        <p role="alert">
          Close warning unavailable. Use these options to close Studio.
          <button
            type="button"
            onClick={() => {
              setCloseFailed(false);
              setOpen(true);
            }}
          >
            Review close options
          </button>
        </p>
      )}
      {modalFailed && (
        <section role="alert">
          <p>
            Close warning could not open. Apply drafts and save title fields,
            then use Save backup in Sync before leaving.
          </p>
          {closeFailed && (
            <p>Could not close. The session remains in memory.</p>
          )}
          <button type="button" disabled={closing} onClick={keepWorking}>
            Keep working
          </button>
          {busy && <p role="status">Waiting for Studio to finish.</p>}
          <button type="button" disabled={busy || closing} onClick={() => void leave()}>
            Leave and discard session
          </button>
        </section>
      )}
      <dialog
        ref={dialog}
        aria-labelledby="close-title"
        onCancel={(event) => {
          event.preventDefault();
          keepWorking();
        }}
      >
        <h2 id="close-title">Close unsaved session?</h2>
        <p>
          Closing discards changes since your last backup. To keep your work,
          apply drafts, save title fields and use Save backup in Sync.
          Unapplied drafts are not included.
        </p>
        {closeFailed && (
          <p role="alert">Could not close. The session remains in memory.</p>
        )}
        <button
          type="button"
          data-keep
          onClick={keepWorking}
          disabled={closing}
        >
          Keep working
        </button>
        {busy && <p role="status">Waiting for Studio to finish.</p>}
        <button type="button" onClick={() => void leave()} disabled={busy || closing}>
          Close without saving
        </button>
      </dialog>
    </>
  );
}
