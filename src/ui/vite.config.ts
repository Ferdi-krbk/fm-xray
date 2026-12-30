import { defineConfig } from "vite";
import tailwindcss from "@tailwindcss/vite";
// WebView2 renders the whole bundle on the client. Remove the RSC boundary before Rollup.
export default defineConfig({
  plugins: [
    tailwindcss(),
    {
      name: "desktop-client",
      transform(code, id) {
        if (id.includes("/framer-motion/") && code.startsWith('"use client";'))
          return code.slice(13);
      },
    },
  ],
  base: "./",
});
