import { defineConfig } from 'vite';

/** The command line version, built for plain Node. It must never need Electron. */
export default defineConfig({
  build: { ssr: true, outDir: 'out/cli', emptyOutDir: true, target: 'node22', minify: false, rollupOptions: { input: { main: 'src/cli/main.ts' }, output: { entryFileNames: '[name].js', format: 'es' } } },
});
