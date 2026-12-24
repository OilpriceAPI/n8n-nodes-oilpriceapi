import { copyFileSync, mkdirSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, '..');

const assets = [
  ['nodes/OilPriceApi/oilpriceapi.svg', 'dist/nodes/OilPriceApi/oilpriceapi.svg'],
];

for (const [srcRel, dstRel] of assets) {
  const src = resolve(rootDir, srcRel);
  const dst = resolve(rootDir, dstRel);
  mkdirSync(dirname(dst), { recursive: true });
  copyFileSync(src, dst);
}
