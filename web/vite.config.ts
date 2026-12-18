import { fileURLToPath, URL } from "node:url";
import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

// La salida va directo a lo que sirve la API (src/diego_os/ui), bajo /os/.
export default defineConfig({
  base: "/os/",
  plugins: [react()],
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  build: {
    outDir: "../src/diego_os/ui",
    emptyOutDir: true,
    assetsDir: "assets",
    sourcemap: false,
    modulePreload: { polyfill: false }, // sin scripts en línea: la CSP solo permite 'self'
    chunkSizeWarningLimit: 900,
  },
});
