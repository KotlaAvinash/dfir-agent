/// <reference types="vitest/config" />
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import { mockApiPlugin } from "./mock/server";

export default defineConfig({
  plugins: [react(), mockApiPlugin()],
  // Relative asset URLs so the bundle works wherever the Python server mounts it.
  base: "./",
  build: {
    outDir: "../src/dfir/console/static",
    emptyOutDir: true,
  },
  test: {
    environment: "jsdom",
    globals: false,
    setupFiles: ["./src/test-setup.ts"],
    include: ["src/**/*.test.{ts,tsx}"],
    css: false,
  },
});
