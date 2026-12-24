import react from "@vitejs/plugin-react";
import { readFileSync } from "node:fs";
import { defineConfig } from "vite";
const APP = JSON.stringify(JSON.parse(readFileSync(new URL("../brand/brand.json", import.meta.url), "utf8")).name);
export default defineConfig({ plugins: [react()], define: { APP }, build: { outDir: "../dist/web", emptyOutDir: true, assetsInlineLimit: 0, chunkSizeWarningLimit: 2000 } });
