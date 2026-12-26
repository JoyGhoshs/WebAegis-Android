#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const DATA = path.join(ROOT, 'data');
const BACKUPS = path.join(ROOT, 'backups');
const args = process.argv.slice(2);
const restoreDir = args.includes('--restore') ? args[args.indexOf('--restore') + 1] : '';

function stamp() { return new Date().toISOString().replace(/[:.]/g, '-'); }

if (restoreDir) {
  const src = path.resolve(restoreDir);
  if (!fs.existsSync(src) || !fs.statSync(src).isDirectory()) {
    console.error(`Restore directory not found: ${src}`);
    process.exit(1);
  }
  fs.mkdirSync(DATA, { recursive: true });
  fs.cpSync(src, DATA, { recursive: true, force: false });
  console.log(`Restored missing data files from ${src} into ${DATA}`);
  process.exit(0);
}

fs.mkdirSync(BACKUPS, { recursive: true });
const target = path.join(BACKUPS, `data-${stamp()}`);
fs.cpSync(DATA, target, { recursive: true });
const manifest = { createdAt: new Date().toISOString(), source: DATA, target, files: 0, bytes: 0 };
function walk(dir) {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(full);
    else { manifest.files++; manifest.bytes += fs.statSync(full).size; }
  }
}
walk(target);
fs.writeFileSync(path.join(target, 'BACKUP_MANIFEST.json'), JSON.stringify(manifest, null, 2));
console.log(`Backup created: ${target} (${manifest.files} files, ${manifest.bytes} bytes)`);
