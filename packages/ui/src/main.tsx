import { createRoot } from "react-dom/client";
import { getCurrentWindow } from "@tauri-apps/api/window";
import type { CloseHost } from "./CloseGuard";
import { native } from "./bridge";
import { Studio } from "./Studio";
import "./style.css";

const closeHost: CloseHost = {
  listen: (handler) => getCurrentWindow().onCloseRequested(handler),
  destroy: () => getCurrentWindow().destroy(),
};

createRoot(document.getElementById("root")!).render(
  <Studio bridge={native} closeHost={closeHost} />,
);
