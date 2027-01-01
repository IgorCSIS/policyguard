import { defineConfig } from "vite";

/** The base is relative, so one build works on GitHub Pages and anywhere else. */
export default defineConfig({
  base: "./",
  build: { target: "es2022", assetsInlineLimit: 0 },
});
