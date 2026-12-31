import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";
import { CloseGuard, type CloseHost } from "./CloseGuard";
afterEach(cleanup);
function setup(host: CloseHost) {
  const view = render(<CloseGuard host={host} />);
  const dialog = document.querySelector("dialog")!;
  dialog.showModal = () => dialog.setAttribute("open", "");
  dialog.close = () => dialog.removeAttribute("open");
  return { view, dialog };
}
it("blocks repeated close requests until explicit leave", async () => {
  let handler: Parameters<CloseHost["listen"]>[0] | undefined;
  const unlisten = vi.fn();
  const host: CloseHost = {
    listen: async (h) => {
      handler = h;
      return unlisten;
    },
    destroy: vi.fn().mockResolvedValue(undefined),
  };
  const { view, dialog } = setup(host);
  await waitFor(() => expect(handler).toBeDefined());
  const event = { preventDefault: vi.fn() };
  act(() => {
    handler!(event);
    handler!(event);
  });
  await waitFor(() => expect(dialog.open).toBe(true));
  expect(event.preventDefault).toHaveBeenCalledTimes(2);
  expect(host.destroy).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Keep working" }));
  await waitFor(() => expect(dialog.open).toBe(false));
  act(() => handler!(event));
  await waitFor(() => expect(dialog.open).toBe(true));
  act(() => {
    fireEvent.click(
      screen.getByRole("button", { name: "Close without saving" }),
    );
    fireEvent.click(
      screen.getByRole("button", { name: "Close without saving" }),
    );
    fireEvent.click(screen.getByRole("button", { name: "Keep working" }));
  });
  expect(dialog.open).toBe(true);
  await waitFor(() => expect(host.destroy).toHaveBeenCalledTimes(1));
  view.unmount();
  expect(unlisten).toHaveBeenCalledTimes(1);
});
it("holds discard until an active Studio command finishes", async () => {
  let request: Parameters<CloseHost["listen"]>[0] | undefined;
  const host: CloseHost = {
    listen: async (handler) => {
      request = handler;
      return () => {};
    },
    destroy: vi.fn(),
  };
  const { view, dialog } = setup(host);
  await waitFor(() => expect(request).toBeDefined());
  view.rerender(<CloseGuard host={host} busy />);
  act(() => request!({ preventDefault: vi.fn() }));
  const discard = screen.getByText("Close without saving");
  fireEvent.click(discard);
  expect(host.destroy).not.toHaveBeenCalled();
  expect(dialog.open).toBe(true);
  view.rerender(<CloseGuard host={host} busy={false} />);
  fireEvent.click(discard);
  expect(host.destroy).toHaveBeenCalledOnce();
});
it("surfaces listener registration failure", async () => {
  const host: CloseHost = {
    listen: () => Promise.reject(new Error("denied")),
    destroy: vi.fn(),
  };
  const { dialog } = setup(host);
  expect((await screen.findByRole("alert")).textContent).toContain(
    "Close warning unavailable",
  );
  fireEvent.click(screen.getByRole("button", { name: "Review close options" }));
  await waitFor(() => expect(dialog.open).toBe(true));
  fireEvent.click(screen.getByRole("button", { name: "Keep working" }));
  await waitFor(() => expect(dialog.open).toBe(false));
  fireEvent.click(screen.getByRole("button", { name: "Review close options" }));
  await waitFor(() => expect(dialog.open).toBe(true));
  fireEvent.click(screen.getByRole("button", { name: "Close without saving" }));
  await waitFor(() => expect(host.destroy).toHaveBeenCalledTimes(1));
});
it("unsubscribes when registration resolves after unmount", async () => {
  let finish: ((stop: () => void) => void) | undefined;
  let handler: Parameters<CloseHost["listen"]>[0] | undefined;
  const stop = vi.fn();
  const host: CloseHost = {
    listen: (h) =>
      new Promise((resolve) => {
        handler = h;
        finish = resolve;
      }),
    destroy: vi.fn(),
  };
  const { view } = setup(host);
  await waitFor(() => expect(finish).toBeDefined());
  view.unmount();
  const event = { preventDefault: vi.fn() };
  act(() => {
    handler!(event);
  });
  expect(event.preventDefault).toHaveBeenCalledTimes(1);
  await act(async () => {
    finish!(stop);
  });
  expect(stop).toHaveBeenCalledTimes(1);
});
it("provides recovery when the close modal fails", async () => {
  let handler: Parameters<CloseHost["listen"]>[0] | undefined;
  const host: CloseHost = {
    listen: async (h) => {
      handler = h;
      return () => {};
    },
    destroy: vi.fn().mockRejectedValue(new Error("denied")),
  };
  const { dialog } = setup(host);
  dialog.showModal = () => {
    throw new Error("unavailable");
  };
  await waitFor(() => expect(handler).toBeDefined());
  const event = { preventDefault: vi.fn() };
  act(() => {
    handler!(event);
  });
  expect(event.preventDefault).toHaveBeenCalledTimes(1);
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Close warning could not open");
  expect(host.destroy).not.toHaveBeenCalled();
  fireEvent.click(
    screen.getByRole("button", { name: "Leave and discard session" }),
  );
  await waitFor(() => expect(alert.textContent).toContain("Could not close"));
  expect(host.destroy).toHaveBeenCalledTimes(1);
  fireEvent.click(screen.getByRole("button", { name: "Keep working" }));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
});
