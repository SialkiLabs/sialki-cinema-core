import { createRoot } from "react-dom/client";
import { native } from "./bridge";
import { Studio } from "./Studio";
import "./style.css";

createRoot(document.getElementById("root")!).render(<Studio bridge={native} />);
