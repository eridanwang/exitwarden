// `node --test tests/web/` runs this file: Node resolves a directory to its index.js. It loads
// every *.test.mjs next to it, so all of the panel's Node tests run.

import { readdirSync } from 'node:fs';

const here = new URL('.', import.meta.url);
for (const name of readdirSync(here).filter((n) => n.endsWith('.test.mjs')).sort()) {
  await import(new URL(name, here));
}
