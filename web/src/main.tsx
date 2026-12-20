import "@fontsource-variable/geist";
import "@fontsource-variable/geist-mono";
import "./index.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App";
import { setToken } from "./lib/api";

// Family link: /os/#k=<token>. What follows "#" never reaches the server; it is saved in this browser and
// removed from the address bar (and the history) before the app reads the route.
const link = /^#k=([A-Za-z0-9_-]{32,128})$/.exec(location.hash);
if (link) {
  setToken(link[1]);
  history.replaceState(null, "", `${location.pathname}${location.search}#/`);
}

// Theme: whatever was picked in this browser, or the system's. No inline script (CSP).
try {
  const saved = localStorage.getItem("diego-os-theme");
  const dark = saved ? saved === "dark" : window.matchMedia("(prefers-color-scheme: dark)").matches;
  document.documentElement.classList.toggle("dark", dark);
} catch { /* no storage */ }

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
