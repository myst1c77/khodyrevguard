import { build } from 'esbuild'
import { copyFile, mkdir } from 'node:fs/promises'
await Promise.all(['assets', 'notices'].map(d => mkdir(d, { recursive: true })))
await build({
  entryPoints: ['src/site.js'], outdir: 'assets', format: 'esm', splitting: true, chunkNames: '[name]',
  bundle: true, minify: true, charset: 'utf8', target: 'es2022', legalComments: 'eof',
})
await build({
  entryPoints: ['src/worker.js'], outdir: 'assets',
  bundle: true, minify: true, charset: 'utf8', target: 'es2022', legalComments: 'eof',
})
for (const part of ['latin', 'cyrillic']) {
  await copyFile('node_modules/@fontsource-variable/manrope/files/manrope-' + part + '-wght-normal.woff2', 'assets/' + part + '.woff2')
}
for (const lang of ['ru', 'en', 'common']) {
  for (const file of ['THIRD_PARTY_LICENSES.md', 'NOTICE.md'])
    await copyFile('node_modules/@zxcvbn-ts/language-' + lang + '/' + file, 'notices/' + lang + '-' + file)
}
await copyFile('node_modules/@fontsource-variable/manrope/LICENSE', 'notices/manrope-LICENSE.txt')
await copyFile('node_modules/lucide/LICENSE', 'notices/lucide-LICENSE.txt')
