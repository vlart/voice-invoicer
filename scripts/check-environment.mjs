import { readFileSync, realpathSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { relative, isAbsolute } from 'node:path';

const root = realpathSync(fileURLToPath(new URL('../', import.meta.url)));
const expected = readFileSync(new URL('../.node-version', import.meta.url), 'utf8').trim();
const runtimePath = relative(root, realpathSync(process.execPath));
if (process.versions.node !== expected || isAbsolute(runtimePath) || !runtimePath.startsWith('.tools/')) {
  throw new Error('Use the project runtime: ./scripts/npm.sh run dev');
}
console.log(`Node.js ${process.versions.node}: ${process.execPath}`);
console.log(`Project: ${root}`);
console.log(`npm cache: ${process.env.npm_config_cache}`);
console.log('Local Node.js environment OK.');
