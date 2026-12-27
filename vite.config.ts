import { defineConfig } from 'vitest/config';
import pyodideAssets from 'crypto-lab-hidden-bit/vite-pyodide';
import pythonKit from 'crypto-lab-hidden-bit/vite-python-kit';
export default defineConfig({
  worker: { format: 'es' as const },
  plugins: [
    pyodideAssets(),
    pythonKit({ directory: 'python', fileName: 'hash-hunt-python-kit.zip', prefix: 'hash-hunt-python-kit' }),
  ],
  build: { target: 'es2022' },
base: '/crypto-lab-hash-hunt/', test:{include:['src/**/*.test.ts'], testTimeout:30000}});
