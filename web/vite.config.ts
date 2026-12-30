import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";

export default defineConfig({
  plugins: [react(), tailwindcss()],
  server: {
    port: 5173,
    proxy: {
      "/api": "http://127.0.0.1:8000",
      "/health": "http://127.0.0.1:8000",
      "/scan": "http://127.0.0.1:8000",
      "/mcp": "http://127.0.0.1:8000",
      "/run": "http://127.0.0.1:8000",
      "/eval": "http://127.0.0.1:8000",
      "/approvals": "http://127.0.0.1:8000",
      "/audit": "http://127.0.0.1:8000",
      "/scenarios": "http://127.0.0.1:8000",
    },
  },
});
