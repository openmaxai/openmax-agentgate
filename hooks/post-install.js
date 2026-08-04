#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const HOME = process.env.HOME;
const DATA_DIR = path.join(HOME, 'zylos/components/agentgate');

const INITIAL_CONFIG = {
  enabled: true,
  tenant_id: '',
  agent_id: '',
  key_id: '',
  control_plane_url: '',
  private_key_path: '',
};

console.log('[post-install] Running agentgate-specific setup...\n');

console.log('Creating subdirectories...');
fs.mkdirSync(path.join(DATA_DIR, 'logs'), { recursive: true });
fs.mkdirSync(path.join(DATA_DIR, 'keys'), { recursive: true, mode: 0o700 });
console.log('  - logs/');
console.log('  - keys/ (mode 0700)');

const configPath = path.join(DATA_DIR, 'config.json');
if (!fs.existsSync(configPath)) {
  console.log('\nCreating default config.json...');
  fs.writeFileSync(configPath, JSON.stringify(INITIAL_CONFIG, null, 2) + '\n');
  console.log('  - config.json created');
} else {
  console.log('\nConfig already exists, skipping.');
}

console.log('\n[post-install] Complete!');
