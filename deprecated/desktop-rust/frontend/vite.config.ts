// File: deprecated/desktop-rust/frontend/vite.config.ts — dev/build config for the Tauri frontend.
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  // Tauri serves the built assets from disk; relative paths keep the bundle portable.
  base: './',
  build: { outDir: 'dist', emptyOutDir: true, target: 'es2022' },
  server: { port: 5173, strictPort: true },
});
