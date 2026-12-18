import "@fontsource-variable/inter";
import "./index.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";

// Tema: lo elegido en este navegador, o el del sistema. Sin script en línea (CSP).
try {
  const saved = localStorage.getItem("diego-os-theme");
  const dark = saved ? saved === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.classList.toggle("dark", dark);
} catch { /* sin almacenamiento */ }

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
