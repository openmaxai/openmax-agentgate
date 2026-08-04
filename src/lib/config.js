import fs from 'node:fs';
import path from 'node:path';

const HOME = process.env.HOME;
export const DATA_DIR = path.join(HOME, 'zylos/components/agentgate');
export const CONFIG_PATH = path.join(DATA_DIR, 'config.json');
export const KEYS_DIR = path.join(DATA_DIR, 'keys');

export const DEFAULT_CONFIG = {
  enabled: true,
  tenant_id: '',
  agent_id: '',
  key_id: '',
  control_plane_url: '',
  private_key_path: '',
};

let config = null;
let configWatcher = null;

export function loadConfig() {
  try {
    if (fs.existsSync(CONFIG_PATH)) {
      const content = fs.readFileSync(CONFIG_PATH, 'utf8');
      config = { ...DEFAULT_CONFIG, ...JSON.parse(content) };
    } else {
      config = { ...DEFAULT_CONFIG };
    }
  } catch (err) {
    console.error(`[agentgate] Failed to load config: ${err.message}`);
    config = { ...DEFAULT_CONFIG };
  }
  return config;
}

export function getConfig() {
  if (!config) loadConfig();
  return config;
}

export function saveConfig(newConfig) {
  fs.writeFileSync(CONFIG_PATH, JSON.stringify(newConfig, null, 2) + '\n');
  config = newConfig;
}

export function watchConfig(onChange) {
  if (configWatcher) configWatcher.close();
  if (fs.existsSync(CONFIG_PATH)) {
    configWatcher = fs.watch(CONFIG_PATH, (eventType) => {
      if (eventType === 'change') {
        loadConfig();
        if (onChange) onChange(config);
      }
    });
  }
}

export function stopWatching() {
  if (configWatcher) {
    configWatcher.close();
    configWatcher = null;
  }
}
