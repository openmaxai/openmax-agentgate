#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';

const HOME = process.env.HOME;
const DATA_DIR = path.join(HOME, 'zylos/components/agentgate');
const configPath = path.join(DATA_DIR, 'config.json');

console.log('[post-upgrade] Running agentgate migrations...');

if (!fs.existsSync(configPath)) {
  console.log('[post-upgrade] No config file found, nothing to migrate.');
  process.exit(0);
}

try {
  const config = JSON.parse(fs.readFileSync(configPath, 'utf8'));
  const migrations = [];
  let migrated = false;

  if (config.enabled === undefined) {
    config.enabled = true;
    migrations.push('Added enabled field');
    migrated = true;
  }

  if (config.tenant_id === undefined) {
    config.tenant_id = '';
    migrations.push('Added tenant_id field');
    migrated = true;
  }

  if (config.agent_id === undefined) {
    config.agent_id = '';
    migrations.push('Added agent_id field');
    migrated = true;
  }

  if (config.key_id === undefined) {
    config.key_id = '';
    migrations.push('Added key_id field');
    migrated = true;
  }

  if (config.private_key_path === undefined) {
    config.private_key_path = '';
    migrations.push('Added private_key_path field');
    migrated = true;
  }

  if (config.control_plane_url === undefined) {
    config.control_plane_url = '';
    migrations.push('Added control_plane_url field');
    migrated = true;
  }

  // Ensure keys directory exists with proper permissions
  const keysDir = path.join(DATA_DIR, 'keys');
  if (!fs.existsSync(keysDir)) {
    fs.mkdirSync(keysDir, { recursive: true, mode: 0o700 });
    migrations.push('Created keys/ directory');
    migrated = true;
  }

  if (migrated) {
    fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + '\n');
    console.log('[post-upgrade] Applied migrations:');
    migrations.forEach((m) => console.log(`  - ${m}`));
  } else {
    console.log('[post-upgrade] No migrations needed.');
  }
} catch (err) {
  console.error('[post-upgrade] Failed:', err.message);
  process.exit(1);
}

console.log('[post-upgrade] Complete.');
