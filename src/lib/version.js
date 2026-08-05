import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'package.json'), 'utf8'));

export const VERSION = pkg.version;

const GITHUB_RELEASES_URL = 'https://api.github.com/repos/openmaxai/openmax-agentgate/releases/latest';

function semverCompare(a, b) {
  const pa = a.split('.').map(Number);
  const pb = b.split('.').map(Number);
  for (let i = 0; i < 3; i++) {
    if ((pa[i] || 0) !== (pb[i] || 0)) return (pa[i] || 0) - (pb[i] || 0);
  }
  return 0;
}

/**
 * Check for available upgrades via GitHub Releases.
 *
 * @param {object} [opts]
 * @param {typeof globalThis.fetch} [opts.fetch] - injectable fetch for testing
 * @returns {Promise<{current: string, latest: string|null, upgrade_available: boolean, source: string, error?: string}>}
 */
export async function checkUpgrade(opts = {}) {
  const fetchFn = opts.fetch || globalThis.fetch;
  try {
    const res = await fetchFn(GITHUB_RELEASES_URL, {
      headers: { 'Accept': 'application/vnd.github+json', 'User-Agent': 'openmax-agentgate' },
      signal: AbortSignal.timeout(10000),
    });

    if (res.status === 403 || res.status === 429) {
      return { current: VERSION, latest: null, upgrade_available: false, source: 'github-releases', error: 'GitHub API rate limit exceeded. Try again later or set GITHUB_TOKEN.' };
    }
    if (res.status === 404) {
      return { current: VERSION, latest: null, upgrade_available: false, source: 'github-releases', error: 'No releases found. This may be the first version.' };
    }
    if (!res.ok) {
      return { current: VERSION, latest: null, upgrade_available: false, source: 'github-releases', error: `GitHub API returned HTTP ${res.status}` };
    }

    const data = await res.json();
    const tagName = data.tag_name || '';
    const latest = tagName.replace(/^v/, '');

    if (!latest || !/^\d+\.\d+\.\d+/.test(latest)) {
      return { current: VERSION, latest: null, upgrade_available: false, source: 'github-releases', error: `Invalid tag format: ${tagName}` };
    }

    return {
      current: VERSION,
      latest,
      upgrade_available: semverCompare(latest, VERSION) > 0,
      source: 'github-releases',
    };
  } catch (err) {
    const message = err.name === 'TimeoutError' ? 'Request timed out' :
                    err.name === 'AbortError' ? 'Request aborted' :
                    err.code === 'ENOTFOUND' ? 'Network unreachable' :
                    err.message;
    return { current: VERSION, latest: null, upgrade_available: false, source: 'github-releases', error: message };
  }
}
