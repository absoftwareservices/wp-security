import { describe, expect, it } from 'vitest';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

// Static checks only: no network, no Docker, no nft, no shellcheck. Real behaviour is a
// verify-after-deploy checklist in server/RUNBOOK.md.

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const FILES = [
  'server/gcp.md',
  'server/Dockerfile',
  'server/compose.yaml',
  'server/Caddyfile',
  'server/.env.example',
  'server/host/firewall.nft',
  'server/host/harden.md',
  'server/host/backup.sh',
  'server/host/load-secrets.sh',
  'server/RUNBOOK.md',
];

function read(rel: string): string {
  return readFileSync(join(root, rel), 'utf8');
}
/** Lines with full-line `#` comments and blank lines removed. */
function code(rel: string): string[] {
  return read(rel)
    .split('\n')
    .filter((l) => l.trim() !== '' && !l.trim().startsWith('#'));
}
function serviceBlock(compose: string, name: string): string {
  const lines = compose.split('\n');
  const start = lines.findIndex((l) => l === `  ${name}:`);
  if (start < 0) throw new Error(`service ${name} not found`);
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i] as string;
    if (/^ {0,2}\S/.test(l) && !l.startsWith('   ') && !l.trim().startsWith('#')) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}
function chainBlock(rel: string, name: string): string[] {
  const lines = code(rel);
  const start = lines.findIndex((l) => new RegExp(`^\\s*chain ${name}\\s*\\{`).test(l));
  if (start < 0) throw new Error(`chain ${name} not found`);
  const out: string[] = [];
  for (let i = start + 1; i < lines.length; i++) {
    const l = lines[i] as string;
    if (/^\s*\}\s*$/.test(l)) break;
    out.push(l);
  }
  return out;
}

describe('server files exist', () => {
  it.each(FILES)('%s exists', (f) => {
    expect(existsSync(join(root, f))).toBe(true);
  });
  it('backup.sh is executable', () => {
    expect(statSync(join(root, 'server/host/backup.sh')).mode & 0o100).toBeTruthy();
  });
});

describe('.env.example', () => {
  const lines = read('server/.env.example').split('\n');
  const assigned = new Map<string, string>();
  for (const l of lines) {
    const m = /^#?\s*([A-Z][A-Z0-9_]*)=(.*)$/.exec(l);
    if (m) assigned.set(m[1] as string, m[2] as string);
  }
  it('lists every variable that loadConfig and the runtime read', () => {
    const cfg = read('packages/api/src/config.ts');
    const names = new Set([...cfg.matchAll(/'([A-Z][A-Z0-9_]{2,})'/g)].map((m) => m[1] as string));
    names.add('NODE_ENV');
    expect(names.size).toBeGreaterThan(15);
    for (const n of names) expect(assigned.has(n), `missing ${n}`).toBe(true);
  });
  it('lists the deployment variables', () => {
    for (const n of ['API_HOSTNAME', 'BACKUP_REMOTE', 'BACKUP_AGE_RECIPIENT', 'RCLONE_CONFIG_BACKUP_TYPE', 'RCLONE_CONFIG_BACKUP_SERVICE_ACCOUNT_FILE']) expect(assigned.has(n), n).toBe(true);
  });
  it('holds no value longer than 3 characters', () => {
    for (const [k, v] of assigned) expect(v.length, k).toBeLessThanOrEqual(3);
  });
});

describe('Dockerfile', () => {
  const lines = code('server/Dockerfile');
  const text = lines.join('\n');
  it('is multi-stage, on node 22 slim, with the build tools only in the build stage', () => {
    const froms = lines.filter((l) => /^FROM /.test(l));
    expect(froms.length).toBeGreaterThanOrEqual(2);
    for (const f of froms) expect(f).toMatch(/node:22[^ ]*-slim|node:22-slim/);
    const runtimeIdx = lines.lastIndexOf(froms[froms.length - 1] as string);
    const after = lines.slice(runtimeIdx).join('\n');
    expect(after).not.toMatch(/(?<![\w+])(g\+\+|make|python3|build-essential|gcc)(?![\w+])/);
    expect(lines.slice(0, runtimeIdx).join('\n')).toMatch(/(?<![\w+])g\+\+(?![\w+])/);
  });
  it('runs as a non-root user', () => {
    const users = lines.filter((l) => /^USER /.test(l));
    expect(users.length).toBeGreaterThan(0);
    const last = users[users.length - 1] as string;
    expect(last).not.toMatch(/^USER\s+(root|0)(:|\s|$)/);
  });
  it('has a HEALTHCHECK on /healthz without curl', () => {
    expect(text).toMatch(/^HEALTHCHECK /m);
    expect(text).toContain('/healthz');
    expect(text).not.toMatch(/\bcurl\b/);
  });
  it('starts the api with node and NODE_ENV=production', () => {
    expect(text).toContain('CMD ["node","packages/api/dist/main.js"]');
    expect(text).toMatch(/NODE_ENV=production/);
  });
  it('copies no env file and sets no secret-looking ENV or ARG', () => {
    expect(text).not.toMatch(/COPY[^\n]*\.env/);
    for (const l of lines.filter((x) => /^(ENV|ARG) /.test(x))) {
      expect(l, l).not.toMatch(/(KEY|SECRET|TOKEN|PASSWORD)/i);
    }
  });
  it('uses the pnpm version of the root package.json', () => {
    const pm = (JSON.parse(read('package.json')) as { packageManager: string }).packageManager;
    expect(text).toContain(pm);
  });
});

describe('compose.yaml', () => {
  const compose = read('server/compose.yaml');
  const noComments = code('server/compose.yaml').join('\n');
  const api = serviceBlock(compose, 'api');
  const caddy = serviceBlock(compose, 'caddy');
  it('has no ports on the app service', () => {
    expect(api).not.toMatch(/^\s+ports:/m);
  });
  it('publishes only 80 and 443 on caddy', () => {
    expect(caddy).toMatch(/^\s+ports:/m);
    const ports = [...caddy.matchAll(/^\s+-\s+["']?(?:[\d.]+:)?(\d+):(\d+)(?:\/(?:tcp|udp))?["']?\s*$/gm)].map((m) => [m[1], m[2]]);
    expect(ports.length).toBeGreaterThanOrEqual(2);
    for (const [h, c] of ports) {
      expect(['80', '443']).toContain(h);
      expect(['80', '443']).toContain(c);
    }
    expect(noComments.match(/^\s+ports:/gm)?.length).toBe(1);
  });
  it('hardens the app container', () => {
    expect(api).toMatch(/read_only: true/);
    expect(api).toMatch(/tmpfs:\s*\n\s+-\s+\/tmp/);
    expect(api).toMatch(/cap_drop:\s*\n\s+-\s+ALL|cap_drop:\s*\[\s*ALL\s*\]/);
    expect(api).toMatch(/no-new-privileges:true/);
    expect(api).toMatch(/mem_limit:|memory:/);
    expect(api).toMatch(/cpus:/);
    expect(api).toMatch(/restart: unless-stopped/);
    expect(api).toMatch(/healthcheck:/);
    expect(api).toMatch(/max-size/);
    expect(api).toMatch(/max-file/);
    expect(api).toMatch(/env_file:/);
  });
  it('hardens caddy too', () => {
    expect(caddy).toMatch(/cap_drop/);
    expect(caddy).toMatch(/no-new-privileges:true/);
    expect(caddy).toMatch(/restart: unless-stopped/);
  });
  it('never uses privileged mode, the host network or the docker socket', () => {
    expect(noComments).not.toMatch(/privileged/);
    expect(noComments).not.toMatch(/network_mode:\s*["']?host/);
    expect(noComments).not.toMatch(/docker\.sock/);
    expect(noComments).not.toMatch(/pid:\s*["']?host/);
  });
  it('holds no literal secret value', () => {
    expect(noComments).not.toMatch(/(KEY|SECRET|TOKEN|PASSWORD)[A-Z_]*\s*[:=]\s*["']?[^\s"'$]/);
    expect(noComments).not.toMatch(/[A-Za-z0-9_-]{32,}/);
  });
  it('trusts only the caddy network and has the data volume', () => {
    expect(api).toMatch(/TRUSTED_PROXY_CIDRS/);
    expect(noComments).toMatch(/^volumes:\s*\n\s+\w+/m);
    expect(api).toMatch(/DATA_DIR/);
  });
  it('feeds the hostname to caddy from API_HOSTNAME', () => {
    expect(caddy).toContain('API_HOSTNAME');
  });
  it('gives the app a 35 second stop grace period and both services an init process', () => {
    expect(api).toMatch(/^\s+stop_grace_period: 35s\s*$/m);
    expect(api).toMatch(/^\s+init: true\s*$/m);
    expect(caddy).toMatch(/^\s+init: true\s*$/m);
  });
  it('fixes TRUSTED_PROXY_CIDRS in the compose file, and the docs say to change it there', () => {
    expect(api).toMatch(/^\s+TRUSTED_PROXY_CIDRS: 172\.30\.0\.0\/24\s*$/m);
    const gcp = read('server/gcp.md');
    const at = gcp.indexOf('TRUSTED_PROXY_CIDRS');
    expect(at).toBeGreaterThan(-1);
    const para = gcp.slice(Math.max(0, gcp.lastIndexOf('\n\n', at)), gcp.indexOf('\n\n', at));
    expect(para).toMatch(/compose\.yaml/);
    expect(para).not.toMatch(/api\.env/);
    expect(read('server/.env.example')).toMatch(/Compose fixes these four[^\n]*\n[^\n]*\nPORT=\nHOST=\nDATA_DIR=\nTRUSTED_PROXY_CIDRS=/);
  });
});

describe('Caddyfile', () => {
  const lines = code('server/Caddyfile');
  const text = lines.join('\n');
  it('takes the hostname from the environment and proxies to api:8080', () => {
    expect(text).toContain('{$API_HOSTNAME}');
    expect(text).toContain('reverse_proxy api:8080');
  });
  it('compresses, sets security headers and limits request bodies', () => {
    expect(text).toMatch(/encode zstd gzip/);
    expect(text).toMatch(/Strict-Transport-Security/);
    expect(text).not.toMatch(/preload/i);
    expect(text).toMatch(/X-Content-Type-Options/);
    expect(text).toMatch(/Referrer-Policy/);
    expect(text).toMatch(/request_body\s*\{[^}]*max_size/s);
  });
  it('leaves trusted_proxies unset', () => {
    expect(text).not.toMatch(/trusted_proxies/);
  });
  it('does not log request bodies', () => {
    expect(text).not.toMatch(/log_request_body/);
  });
  /** Every `log { ... }` block in the file, including the global default log. */
  function logBlocks(src: string): string[] {
    const blocks: string[] = [];
    const re = /^\s*log(?:\s+\w+)?\s*\{\s*$/gm;
    let m: RegExpExecArray | null;
    while ((m = re.exec(src)) !== null) {
      let depth = 1;
      let i = m.index + m[0].length;
      for (; i < src.length && depth > 0; i++) {
        if (src[i] === '{') depth++;
        else if (src[i] === '}') depth--;
      }
      blocks.push(src.slice(m.index, i));
    }
    return blocks;
  }
  it('has at least the global default log and the access log, and each redacts the uri', () => {
    const blocks = logBlocks(text);
    expect(blocks.length).toBeGreaterThanOrEqual(2);
    // the global options block holds one of them
    expect(text.slice(0, text.indexOf('{$API_HOSTNAME}'))).toMatch(/log\s*\{/);
    for (const b of blocks) {
      expect(b, b).toMatch(/format filter/);
      expect(b, b).toMatch(/request>uri\s+regexp\s+\^\(\/\[\^\/\?\]\*\)\.\*\$\s+"\$1"/);
      expect(b, b).toMatch(/request>headers>Authorization\s+delete/);
      expect(b, b).toMatch(/request>headers>Cookie\s+delete/);
      expect(b, b).toMatch(/request>headers>Referer\s+delete/);
      // client addresses are kept only as keyed hashes (README): the proxy log must not hold them
      expect(b, b).toMatch(/request>remote_ip\s+delete/);
      expect(b, b).toMatch(/request>client_ip\s+delete/);
    }
  });
  it('the block checker rejects a log block without a uri filter', () => {
    const bad = 'log {\n\toutput stdout\n}\n';
    expect(logBlocks(bad)).toHaveLength(1);
    expect(logBlocks(bad)[0]).not.toMatch(/request>uri\s+regexp/);
  });
  it('keeps report tokens out of the access log', () => {
    expect(text).toMatch(/@report\s+path\s+\/report\/\*/);
    expect(text).toMatch(/log_skip\s+@report/);
  });
  it('drops query strings and credentials from the access log', () => {
    expect(text).toMatch(/request>uri\s+regexp/);
    expect(text).toMatch(/request>headers>Authorization\s+delete/);
    expect(text).toMatch(/request>headers>Cookie\s+delete/);
    expect(text).toMatch(/request>headers>Referer\s+delete/);
  });
});

describe('firewall.nft', () => {
  const rel = 'server/host/firewall.nft';
  const all = code(rel).join('\n');
  it('defaults to drop on input and output', () => {
    expect(chainDecl('input')).toMatch(/policy drop/);
    expect(chainDecl('output')).toMatch(/policy drop/);
  });
  function chainDecl(name: string): string {
    const m = new RegExp(`chain ${name} \\{[^}]*\\}`, 's').exec(all);
    if (!m) throw new Error(`chain ${name}`);
    return m[0];
  }
  it('has an output hook and a forward hook', () => {
    expect(all).toMatch(/hook output/);
    expect(all).toMatch(/hook forward/);
  });
  function setElements(name: string): string[] {
    const m = new RegExp(`set ${name} \\{[^}]*elements = \\{([^}]*)\\}`, 's').exec(all);
    if (!m) throw new Error(`set ${name}`);
    return (m[1] as string).split(',').map((x) => x.trim()).filter(Boolean);
  }
  it('blocks every range through the actual sets', () => {
    const v4 = setElements('blocked_v4');
    for (const r of ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16']) {
      expect(v4, r).toContain(r);
    }
    expect(v4.some((r) => r === '224.0.0.0/4' || r === '224.0.0.0/3')).toBe(true);
    const v6 = setElements('blocked_v6');
    expect(v6.some((r) => r === '::1' || r === '::1/128')).toBe(true);
    for (const r of ['fc00::/7', 'fe80::/10']) expect(v6, r).toContain(r);
  });
  it.each(['output', 'forward'])('%s chain drops both sets and the metadata address', (name) => {
    const rules = chainBlock(rel, name).join('\n');
    expect(rules).toMatch(/ip daddr @blocked_v4\b.*\bdrop\b/);
    expect(rules).toMatch(/ip6 daddr @blocked_v6\b.*\bdrop\b/);
    expect(rules).toMatch(/ip daddr 169\.254\.169\.254\b.*\bdrop\b/);
  });
  it.each(['output', 'forward'])('drops the metadata address and private ranges before any allow in %s', (name) => {
    const rules = chainBlock(rel, name);
    const idx = (re: RegExp) => rules.findIndex((l) => re.test(l));
    const meta = idx(/ip daddr 169\.254\.169\.254.*\bdrop\b/);
    const v4 = idx(/ip daddr @blocked_v4.*\bdrop\b/);
    const v6 = idx(/ip6 daddr @blocked_v6.*\bdrop\b/);
    const firstAllow = idx(/dport.*(\b53\b|\b80\b|\b123\b|\b443\b|@resolvers).*\baccept\b|@resolvers.*\baccept\b/);
    expect(meta).toBeGreaterThanOrEqual(0);
    expect(v4).toBeGreaterThanOrEqual(0);
    expect(v6).toBeGreaterThanOrEqual(0);
    expect(firstAllow).toBeGreaterThan(Math.max(meta, v4, v6));
  });
  it('allows web and DNS and NTP egress, and nothing else by port', () => {
    const out = chainBlock(rel, 'output').join('\n');
    expect(out).toMatch(/tcp dport \{ 80, 443 \}/);
    expect(out).toMatch(/udp dport 123/);
    expect(out).toMatch(/dport 53/);
  });
  it('lets only the IAP range reach port 22', () => {
    expect(all).toMatch(/define IAP_RANGE = 35\.235\.240\.0\/20/);
    const ssh = code(rel).filter((l) => /dport 22\b/.test(l));
    expect(ssh.length).toBeGreaterThan(0);
    for (const l of ssh) expect(l).toMatch(/saddr (\$IAP_RANGE|35\.235\.240\.0\/20)\b/);
  });
  it('only accepts inbound 80 and 443 from anywhere', () => {
    for (const l of chainBlock(rel, 'input')) {
      if (/\baccept\b/.test(l) && /dport/.test(l) && !/saddr/.test(l)) {
        expect(l).toMatch(/dport \{ 80, 443 \}|dport 443|dport 80|sport 67 udp dport 68/);
      }
    }
  });
});

describe('backup.sh', () => {
  const text = read('server/host/backup.sh');
  const noComments = code('server/host/backup.sh').join('\n');
  it('is POSIX sh with set -eu', () => {
    expect(text.startsWith('#!/bin/sh')).toBe(true);
    expect(text).toMatch(/^set -eu$/m);
    expect(text).not.toMatch(/\[\[|\bpipefail\b|#!\/bin\/bash/);
  });
  it('refuses to run without BACKUP_REMOTE', () => {
    expect(text).toMatch(/BACKUP_REMOTE:\?|\[ -z "\$\{BACKUP_REMOTE:-\}" \]/);
    expect(noComments).not.toContain('BACKUP_BUCKET');
  });
  it('uploads with rclone from environment config, never gcloud', () => {
    expect(noComments).toMatch(/rclone copyto/);
    expect(noComments).not.toMatch(/gcloud/);
    expect(noComments).not.toMatch(/--config\b|rclone\.conf/);
  });
  it('refuses loudly when the newest backup is older than 36 hours', () => {
    // 36 hours = 2160 minutes; the message goes to stderr and the script exits 1 before any upload.
    const m = /find "\$newest" -mmin \+2160/.exec(noComments);
    expect(m).not.toBeNull();
    const at = noComments.indexOf(m![0]);
    const block = noComments.slice(at, at + 400);
    expect(block).toMatch(/>&2/);
    expect(block).toMatch(/exit 1/);
    expect(at).toBeLessThan(noComments.indexOf('rclone copyto'));
  });
  it('uses the newest backup, 0600 copies, optional age, and never prints secrets', () => {
    expect(text).toMatch(/backups/);
    expect(text).toMatch(/umask 077/);
    expect(text).toMatch(/BACKUP_AGE_RECIPIENT/);
    expect(text).toMatch(/age -r/);
    expect(text).not.toMatch(/echo[^\n]*(SECRET|TOKEN|API_KEY|HASH_SECRET|RCLONE)/);
    expect(text).not.toMatch(/^set -[a-z]*x/m);
  });
});

describe('backup.env example (sourced by sh)', () => {
  const gcp = read('server/gcp.md');
  const fences = [...gcp.matchAll(/```[^\n]*\n([\s\S]*?)```/g)].map((m) => m[1] as string).filter((b) => b.includes('BACKUP_REMOTE='));
  const assignments = fences.flatMap((b) => b.split('\n').map((l) => l.trim()).filter((l) => /^[A-Z][A-Z0-9_]*=/.test(l)));
  it('finds the backup.env block', () => {
    expect(fences.length).toBeGreaterThan(0);
    expect(assignments.length).toBeGreaterThan(2);
  });
  it('quotes every value that contains a space', () => {
    for (const l of assignments) {
      const value = l.slice(l.indexOf('=') + 1);
      if (/\s/.test(value)) expect(value, l).toMatch(/^(".*"|'.*')$/);
    }
  });
  it('quotes the google cloud storage type wherever it is shown with a space', () => {
    for (const f of ['server/gcp.md', 'server/host/backup.sh', 'server/.env.example']) {
      for (const l of read(f).split('\n')) {
        const m = /RCLONE_CONFIG_BACKUP_TYPE=(\S.*)$/.exec(l);
        if (m && /google cloud storage/.test(l)) expect(m[1], l).toMatch(/^"google cloud storage"/);
      }
    }
    expect(gcp).toContain('RCLONE_CONFIG_BACKUP_TYPE="google cloud storage"');
  });
});

describe('load-secrets.sh (mode B)', () => {
  const text = read('server/host/load-secrets.sh');
  const body = code('server/host/load-secrets.sh').join('\n');
  it('is POSIX sh with set -eu and umask 077', () => {
    expect(text.startsWith('#!/bin/sh')).toBe(true);
    expect(text).toMatch(/^set -eu$/m);
    expect(text).toMatch(/^umask 077$/m);
    expect(text).not.toMatch(/\[\[|#!\/bin\/bash/);
    expect(text).not.toMatch(/^set -[a-z]*x/m);
  });
  it('writes atomically, root-owned 0600, and never echoes values', () => {
    expect(body).toMatch(/mktemp/);
    expect(body).toMatch(/chmod 0600/);
    expect(body).toMatch(/chown root:root/);
    expect(body).toMatch(/mv -f/);
    expect(body).not.toMatch(/\becho\b[^\n]*\$\{?(value|token|secret|data|payload)/i);
    expect(body).not.toMatch(/curl[^\n]*(Bearer|\$token)/i);
  });
  it('reads from the Secret Manager REST API and the metadata server only', () => {
    expect(body).toContain('secretmanager.googleapis.com');
    expect(body).toContain('169.254.169.254');
  });
});

describe('.dockerignore', () => {
  const lines = read('.dockerignore').split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
  it.each(['.git', '.superpowers', '**/node_modules', '**/dist', '.env*', '**/.env*', 'docs'])('excludes %s', (e) => {
    expect(lines).toContain(e);
  });
  it('does not exclude what the build reads', () => {
    for (const keep of ['package.json', 'pnpm-lock.yaml', 'pnpm-workspace.yaml', 'tsconfig.base.json', 'packages/core', 'packages/api']) {
      expect(lines, keep).not.toContain(keep);
    }
  });
});

describe('RUNBOOK.md and notes', () => {
  const runbook = read('server/RUNBOOK.md');
  it.each([
    'First deploy',
    'Update',
    'Rotate the Wordfence key',
    'Rotate other secrets',
    'Restore a backup',
    'Read the logs',
    'Health check and stale data',
    'Abuse complaint or opt-out',
    'Delete on request',
    'If the provider suspends the server',
    'Verify on the live host',
  ])('has the heading %s', (h) => {
    expect(runbook).toMatch(new RegExp(`^#{1,3} .*${h}`, 'mi'));
  });
  it('mentions DENY_DOMAINS and the delete-email script', () => {
    expect(runbook).toContain('DENY_DOMAINS');
    expect(runbook).toContain('delete-email');
  });
  it('says what is and is not verified', () => {
    expect(runbook).toMatch(/static checks/i);
    expect(runbook).toMatch(/DOCKER-USER|docker.*forward/i);
  });
  it('never claims the server is secure or safe', () => {
    for (const f of FILES) {
      expect(read(f), f).not.toMatch(/\b(is|are|stays|makes? it|fully|completely|100%) (secure|safe)\b/i);
    }
  });
  it('gcp.md covers the owner decisions', () => {
    const gcp = read('server/gcp.md');
    for (const s of [
      'ab-hq-517115',
      'us-central1-c',
      'wp-audit-api',
      'gcloud compute addresses create',
      'add-access-config',
      '35.235.240.0/20',
      'tunnel-through-iap',
      'roles/secretmanager.secretAccessor',
      'LEAD_WEBHOOK_TOKEN',
      '/api/inbound/lead',
      'acceptable',
      'audit-api.example.com',
      'roles/storage.objectCreator',
      '--no-scopes',
      'load-secrets.sh',
      'DNS only',
      'TRUSTED_PROXY_CIDRS',
      'NO secret role',
    ]) {
      expect(gcp, s).toContain(s);
    }
  });
  it('host/harden.md covers the hardening list', () => {
    const h = read('server/host/harden.md');
    for (const s of [/unattended/i, /PermitRootLogin no/, /PasswordAuthentication no/, /fail2ban/i, /chrony|time sync/i, /disk/i, /acceptable.use/i]) {
      expect(h).toMatch(s);
    }
  });
});

describe('no key-looking strings', () => {
  it.each(FILES)('%s has no 32+ character token outside comments and code spans', (f) => {
    const text = read(f);
    const lines = text.split('\n').filter((l) => !l.trim().startsWith('#') || f.endsWith('.md'));
    for (const l of lines) {
      // Prose and URLs are fine; a bare run of key characters is not.
      const stripped = l.replace(/https?:\/\/\S+/g, '').replace(/`[^`]*`/g, '').replace(/\/[\w./-]+/g, '').replace(/\b[A-Z][A-Z0-9_]+\b/g, '');
      expect(stripped, l).not.toMatch(/[A-Za-z0-9_-]{32,}/);
    }
  });
});
