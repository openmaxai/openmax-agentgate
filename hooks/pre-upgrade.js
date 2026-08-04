#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const HOME = process.env.HOME;
const DATA_DIR = path.join(HOME, 'zylos/components/agentgate');
const configPath = path.join(DATA_DIR, 'config.json');

console.log('[pre-upgrade] Backing up agentgate config...');

if (fs.existsSync(configPath)) {
  const backupPath = `${configPath}.bak`;
  fs.copyFileSync(configPath, backupPath);
  console.log(`  - config.json backed up to config.json.bak`);
} else {
  console.log('  - No config.json to back up.');
}

console.log('[pre-upgrade] Complete.');
