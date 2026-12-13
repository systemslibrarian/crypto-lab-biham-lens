import { defineConfig } from 'vite'
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide'
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit'

export default defineConfig({
  base: '/crypto-lab-biham-lens/',
  plugins: [
    pyodideAssets(),
    pythonKit({ fileName: 'biham-lens-python-kit.zip', prefix: 'biham-lens-python-kit' }),
  ],
  server: {
    port: 5173,
    open: true
  },
  build: {
    target: 'es2022',
    outDir: 'dist',
    sourcemap: true,
    rollupOptions: { input: { index: 'index.html' } },
  }
})
