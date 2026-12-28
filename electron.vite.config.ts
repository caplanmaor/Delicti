import { defineConfig } from 'electron-vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  main: {
    build: { lib: { entry: { index: 'src/main/index.ts', bench: 'src/bench/main.ts' }, formats: ['es'] } },
  },
  preload: {
    // A sandboxed preload must be CommonJS.
    build: { lib: { entry: 'src/preload/index.ts', formats: ['cjs'], fileName: () => 'index.cjs' } },
  },
  renderer: {
    plugins: [react()],
  },
});
