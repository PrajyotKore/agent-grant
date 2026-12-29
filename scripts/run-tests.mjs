import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const packagesDir = path.join(rootDir, 'packages');

const testFiles = [];
for (const pkg of fs.readdirSync(packagesDir, { withFileTypes: true })) {
  if (!pkg.isDirectory()) continue;
  const testDir = path.join(packagesDir, pkg.name, 'test');
  if (!fs.existsSync(testDir)) continue;
  for (const entry of fs.readdirSync(testDir, { withFileTypes: true })) {
    if (entry.isFile() && entry.name.endsWith('.test.mjs')) {
      testFiles.push(['packages', pkg.name, 'test', entry.name].join('/'));
    }
  }
}

testFiles.sort();

if (testFiles.length === 0) {
  console.error('No *.test.mjs files found under packages/*/test');
  process.exit(1);
}

const result = spawnSync(process.execPath, ['--test', ...testFiles], {
  cwd: rootDir,
  stdio: 'inherit',
});

process.exit(result.status ?? 1);
