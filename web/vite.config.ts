import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, URL } from "node:url";
import { brotliCompressSync, constants, gzipSync } from "node:zlib";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

const OUT_DIR = "../src/diego_os/ui";

// Precompressed copies (.br and .gz) of each js/css in assets/: the API picks the one the browser accepts, without
// spending CPU per request and without ever compressing responses that carry data (only these fixed files). Node's
// zlib only: no deps.
function precompress(): Plugin {
  let outDir = OUT_DIR;
  return {
    name: "diego-os-precompress",
    apply: "build",
    configResolved(c) { outDir = c.build.outDir; },
    closeBundle() {
      const dir = join(outDir, "assets");
      for (const name of readdirSync(dir)) {
        if (!/\.(js|css)$/.test(name)) continue;
        const file = join(dir, name);
        const raw = readFileSync(file);
        if (statSync(file).size < 1024) continue;
        writeFileSync(`${file}.br`, brotliCompressSync(raw, { params: {
          [constants.BROTLI_PARAM_QUALITY]: 11, [constants.BROTLI_PARAM_SIZE_HINT]: raw.length } }));
        writeFileSync(`${file}.gz`, gzipSync(raw, { level: 9 }));
      }
    },
  };
}

// src/boot.ts as a separate entry, with its <script> before the main one: that way it runs as soon as it arrives
// (~1 kB) and starts the Overview reads without waiting for React and the charts to download. Vite would merge two
// <script> tags from index.html into one, so it is injected here. No inline scripts (CSP): it is one more file in assets/.
function bootFirst(): Plugin {
  let base = "/";
  return {
    name: "diego-os-boot-first",
    apply: "build",
    configResolved(c) { base = c.base; },
    transformIndexHtml: {
      order: "post",
      handler(html, ctx) {
        const boot = Object.values(ctx.bundle ?? {}).find((c) => c.type === "chunk" && c.isEntry && c.name === "boot");
        if (!boot || boot.type !== "chunk") throw new Error("boot entry missing from the bundle");
        const deps = boot.imports.map((f) => `    <link rel="modulepreload" crossorigin href="${base}${f}">\n`).join("");
        // Geist and Geist Mono (Latin only, what the dashboard uses): if they are discovered at paint time, the text
        // switches font while visible and shifts. With preload they arrive together with the JS.
        const fonts = Object.values(ctx.bundle ?? {})
          .filter((a) => a.type === "asset" && /^assets\/geist(-mono)?-latin-wght-normal-[\w-]+\.woff2$/.test(a.fileName))
          .map((a) => `    <link rel="preload" as="font" type="font/woff2" crossorigin href="${base}${a.fileName}">\n`).join("");
        if (!fonts) throw new Error("Geist latin fonts missing from the bundle");
        const tag = `    <script type="module" crossorigin src="${base}${boot.fileName}"></script>\n${deps}${fonts}`;
        if (!html.includes("<title>")) throw new Error("index.html without <title>");
        return html.replace(/( *)<title>/, `${tag}$1<title>`);
      },
    },
  };
}

// Mac app (`npm run build:mac`): icon and manifest for Safari's "Add to Dock". No inline scripts.
function macHead(): Plugin {
  return {
    name: "diego-os-mac-head",
    apply: "build",
    transformIndexHtml: {
      order: "post",
      handler(html) {
        const tags = '    <link rel="icon" href="/os/icon.svg" type="image/svg+xml">\n'
          + '    <link rel="apple-touch-icon" href="/os/apple-touch-icon.png">\n'
          + '    <link rel="manifest" href="/os/manifest.webmanifest">\n'
          + '    <meta name="apple-mobile-web-app-title" content="Diego OS">\n';
        return html.replace(/( *)<title>/, `${tags}$1<title>`);
      },
    },
  };
}

// Output goes straight to what the API serves (src/diego_os/ui), under /os/. "mac" mode (docs/diego-os/16-mac-app.md):
// the same dashboard for the Mac app, in web/dist-mac, with zephyr's API fixed at build time (web/.env.mac).
// Zephyr's origin for the Mac app (not a secret; .env* is in .gitignore, which is why it lives here). It can be
// changed with VITE_DIEGO_OS_ORIGIN at build time (the tests point it at an isolated server).
const MAC_API_ORIGIN = "https://zephyr-vps.tailnet-example.ts.net";

export default defineConfig(({ mode }) => {
  if (mode === "mac") process.env.VITE_DIEGO_OS_ORIGIN ||= MAC_API_ORIGIN;
  return {
  base: "/os/",
  plugins: mode === "mac" ? [react(), bootFirst(), macHead()] : [react(), bootFirst(), precompress()],
  publicDir: mode === "mac" ? "mac-public" : false,
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  // Development only: the local API (loopback). DOS_API changes the target (e.g. a mock).
  server: { proxy: { "/os/api": { target: process.env.DOS_API ?? "http://127.0.0.1:18794", changeOrigin: false } } },
  build: {
    outDir: mode === "mac" ? "dist-mac" : OUT_DIR,
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
    modulePreload: { polyfill: false }, // no inline scripts: the CSP only allows 'self'
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      input: { index: fileURLToPath(new URL("./index.html", import.meta.url)), boot: fileURLToPath(new URL("./src/boot.ts", import.meta.url)) },
      output: {
        // React and the utilities everything uses (Recharts too: otherwise they would go to its file and the main one
        // would drag it in) almost never change: in their own file, a new dashboard version doesn't force a re-download.
        manualChunks(id) {
          if (/[\\/]node_modules[\\/](react|react-dom|scheduler|clsx|tailwind-merge|class-variance-authority|@radix-ui[\\/][^\\/]+)[\\/]/.test(id)) return "vendor";
          // Recharts and what only it uses (d3, victory-vendor…): same, changes little and is heavy.
          if (/[\\/]node_modules[\\/](recharts|recharts-scale|react-smooth|victory-vendor|d3-[a-z-]+|internmap|decimal\.js-light|lodash|eventemitter3|fast-equals|react-transition-group|dom-helpers)[\\/]/.test(id)) return "charts";
          return undefined;
        },
      },
    },
  },
  };
});
