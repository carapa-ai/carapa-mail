// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test, describe, beforeEach, afterEach } from 'bun:test';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, cpSync, rmSync, existsSync, statSync, chmodSync } from 'fs';
import { tmpdir } from 'os';
import { join, resolve } from 'path';

const REPO = resolve(import.meta.dir, '../..');

// A fake `docker` (and `curl`) records every call; no Docker daemon or network is involved.
const DOCKER_STUB = `#!/bin/sh
echo "$@" >> "$STUB_LOG"
case "$1" in
  volume) for v in $STUB_VOLUMES; do [ "$v" = "$3" ] && exit 0; done; exit 1 ;;
  network|image) [ "$2" = inspect ] && exit 1 ;;
esac
exit 0
`;
const CURL_STUB = `#!/bin/sh
exit "\${STUB_HEALTH:-0}"
`;

let root: string;
let bundle: string;
let stubBin: string;
let logFile: string;

function run(args: string[], extraEnv: Record<string, string> = {}) {
  const res = Bun.spawnSync(['bash', join(bundle, 'bin/quick-install.sh'), '--non-interactive', ...args], {
    env: {
      PATH: `${stubBin}:${process.env.PATH}`,
      HOME: join(root, 'home'),
      STUB_LOG: logFile,
      QUICK_INSTALL_HEALTH_TIMEOUT: '0',
      ...extraEnv,
    },
  });
  return { code: res.exitCode, out: res.stdout.toString(), err: res.stderr.toString() };
}

const deployDir = () => join(root, 'home/carapa/deploy/carapa-mail');
const secretsDir = () => join(root, 'home/.carapa/secrets/mail');
const dockerCalls = () => (existsSync(logFile) ? readFileSync(logFile, 'utf8') : '');

beforeEach(() => {
  root = mkdtempSync(join(tmpdir(), 'quick-install-'));
  mkdirSync(join(root, 'home'));
  bundle = join(root, 'bundle');
  mkdirSync(join(bundle, 'bin'), { recursive: true });
  mkdirSync(join(bundle, 'webmail'));
  for (const f of ['docker-compose.yml', 'docker-compose.webmail.yml', 'docker-compose.postgres18.yml', '.env.example']) {
    cpSync(join(REPO, f), join(bundle, f));
  }
  cpSync(join(REPO, 'prompts'), join(bundle, 'prompts'), { recursive: true });
  cpSync(join(REPO, 'webmail/entrypoint.sh'), join(bundle, 'webmail/entrypoint.sh'));
  cpSync(join(REPO, 'bin/quick-install.sh'), join(bundle, 'bin/quick-install.sh'));
  writeFileSync(join(bundle, 'MANIFEST.json'), JSON.stringify({
    name: 'carapa-mail', version: '9.9.9-test', git_commit: 'abc',
    images: { 'carapa-mail': '9.9.9-test', 'carapa-mail-webmail': '9.9.9-test', 'carapa-mail-postgres': '9.9.9-test-pg18' },
  }));
  stubBin = join(root, 'stub');
  mkdirSync(stubBin);
  writeFileSync(join(stubBin, 'docker'), DOCKER_STUB);
  writeFileSync(join(stubBin, 'curl'), CURL_STUB);
  chmodSync(join(stubBin, 'docker'), 0o755);
  chmodSync(join(stubBin, 'curl'), 0o755);
  logFile = join(root, 'docker.log');
});

afterEach(() => rmSync(root, { recursive: true, force: true }));

describe('compose files', () => {
  test('SMTP, IMAP and HTTP are published on PUBLISH_ADDR, defaulting to loopback', () => {
    for (const f of ['docker-compose.yml', 'docker-compose.postgres.yml', 'docker-compose.postgres18.yml']) {
      const yml = readFileSync(join(REPO, f), 'utf8');
      const ports = yml.split('\n').filter(l => /^\s+- "[^"]*\$\{(SMTP_INSECURE_PORT|SMTP_PORT|IMAP_PROXY_PORT|HTTP_PORT):/.test(l));
      expect(ports.length).toBe(4);
      for (const p of ports) expect(p).toContain('"${PUBLISH_ADDR:-127.0.0.1}:');
    }
  });
});

describe('quick-install.sh', () => {
  test('fresh prebuilt install: loopback ports, rule-only mode, secrets, published images', () => {
    const r = run([]);
    expect(r.err).toBe('');
    expect(r.code).toBe(0);

    const env = readFileSync(join(deployDir(), '.env'), 'utf8');
    expect(env).toMatch(/^PUBLISH_ADDR=127\.0\.0\.1$/m);
    expect(env).toMatch(/^BIND_HOST=0\.0\.0\.0$/m);
    expect(env).toMatch(/^ALLOW_INSECURE_AUTH=false$/m);
    expect(env).toMatch(/^AI_FEATURES_ENABLED=false$/m);
    expect(env).toContain(`SECRETS_DIR=${secretsDir()}`);
    expect(statSync(join(deployDir(), '.env')).mode & 0o777).toBe(0o600);

    expect(readFileSync(join(secretsDir(), 'carapa_mail_token'), 'utf8')).toMatch(/^[0-9a-f]{64}$/);
    expect(readFileSync(join(secretsDir(), 'carapa_mail_encryption_key'), 'utf8')).toMatch(/^[0-9a-f]{64}$/);
    expect(readFileSync(join(secretsDir(), 'anthropic_api_key'), 'utf8')).toBe('');
    expect(existsSync(join(secretsDir(), 'carapa_mail_postgres'))).toBe(false);
    const uid = process.getuid?.() ?? -1;
    const expected = uid === 0 || uid === 1000 ? 0o600 : 0o644;
    expect(statSync(join(secretsDir(), 'carapa_mail_token')).mode & 0o777).toBe(expected);

    const override = readFileSync(join(deployDir(), 'docker-compose.override.yml'), 'utf8');
    expect(override).toContain('image: carapaai/carapa-mail:9.9.9-test');
    expect(override).toContain(`- ${bundle}/prompts:/app/prompts:ro`);
    expect(override).not.toContain('build:');

    const calls = dockerCalls();
    expect(calls).toContain('network create egress_proxy');
    expect(calls).toContain('network create agent_egress');
    expect(calls).toContain(`-p carapa-mail -f ${bundle}/docker-compose.yml -f ${deployDir()}/docker-compose.override.yml up -d --no-build`);
    expect(r.out).toContain('http://localhost:3200/setup');
    expect(r.out).toContain('published on 127.0.0.1 only');
  });

  test('re-run keeps .env, secrets and the override', () => {
    expect(run([]).code).toBe(0);
    const envPath = join(deployDir(), '.env');
    writeFileSync(envPath, readFileSync(envPath, 'utf8') + 'LOG_LEVEL=debug\n');
    const token = readFileSync(join(secretsDir(), 'carapa_mail_token'), 'utf8');
    const overridePath = join(deployDir(), 'docker-compose.override.yml');
    const override = readFileSync(overridePath, 'utf8');
    const mtime = statSync(overridePath).mtimeMs;

    expect(run([]).code).toBe(0);
    expect(readFileSync(envPath, 'utf8')).toContain('LOG_LEVEL=debug');
    expect(readFileSync(join(secretsDir(), 'carapa_mail_token'), 'utf8')).toBe(token);
    expect(readFileSync(overridePath, 'utf8')).toBe(override);
    expect(statSync(overridePath).mtimeMs).toBe(mtime);
  });

  test('a newer bundle updates the images and keeps .env and secrets', () => {
    expect(run([]).code).toBe(0);
    const token = readFileSync(join(secretsDir(), 'carapa_mail_token'), 'utf8');
    writeFileSync(join(bundle, 'MANIFEST.json'), JSON.stringify({
      name: 'carapa-mail', version: '9.9.10-test',
      images: { 'carapa-mail': '9.9.10-test', 'carapa-mail-webmail': '9.9.10-test', 'carapa-mail-postgres': '9.9.10-test-pg18' },
    }));
    expect(run([]).code).toBe(0);
    expect(readFileSync(join(deployDir(), 'docker-compose.override.yml'), 'utf8')).toContain('carapa-mail:9.9.10-test');
    expect(readFileSync(join(secretsDir(), 'carapa_mail_token'), 'utf8')).toBe(token);
  });

  test('--lan opens the ports and warns; a plain re-run does not silently hide it', () => {
    const r = run(['--lan']);
    expect(r.code).toBe(0);
    expect(r.err).toContain('WARNING');
    expect(readFileSync(join(deployDir(), '.env'), 'utf8')).toMatch(/^PUBLISH_ADDR=0\.0\.0\.0$/m);
    expect(run([]).out).toContain('published on 0.0.0.0');
  });

  test('--mcp, --webmail, --postgres, --image-namespace', () => {
    const r = run(['--mcp', '--webmail', '--postgres', '--image-namespace', 'testns']);
    expect(r.err).toBe('');
    expect(r.code).toBe(0);
    const env = readFileSync(join(deployDir(), '.env'), 'utf8');
    expect(env).toMatch(/^MCP_ENABLED=true$/m);
    expect(env).toMatch(/^MCP_PORT=3477$/m);
    expect(env).toMatch(/^MCP_PUBLIC_URL=http:\/\/carapa-mail-carapamail-1:3477\/mcp$/m);
    expect(env).toMatch(/^ALLOW_INSECURE_AUTH=true$/m);
    expect(readFileSync(join(secretsDir(), 'carapa_mail_postgres'), 'utf8')).toMatch(/^[0-9a-f]{48}$/);
    const override = readFileSync(join(deployDir(), 'docker-compose.override.yml'), 'utf8');
    expect(override).toContain('image: testns/carapa-mail:9.9.9-test');
    expect(override).toContain('image: testns/carapa-mail-webmail:9.9.9-test');
    expect(override).toContain('image: testns/carapa-mail-postgres:9.9.9-test-pg18');
    expect(override).toContain(`- ${bundle}/webmail/entrypoint.sh:/webmail-entrypoint.sh:ro`);
    expect(dockerCalls()).toContain(`-f ${bundle}/docker-compose.postgres18.yml -f ${bundle}/docker-compose.webmail.yml -f`);

    // A re-run without flags keeps the variant.
    expect(run([]).code).toBe(0);
    expect(readFileSync(join(deployDir(), 'docker-compose.override.yml'), 'utf8')).toContain('testns/carapa-mail-postgres');
  });

  test('an existing secrets dir named in .env is kept', () => {
    mkdirSync(deployDir(), { recursive: true });
    const custom = join(root, 'my-secrets');
    writeFileSync(join(deployDir(), '.env'), `SECRETS_DIR=${custom}\nHTTP_PORT=3999\n`);
    const r = run([]);
    expect(r.code).toBe(0);
    expect(existsSync(join(custom, 'carapa_mail_token'))).toBe(true);
    expect(existsSync(secretsDir())).toBe(false);
    expect(r.out).toContain('http://localhost:3999/setup');
  });

  test('refuses to switch an existing SQLite install to PostgreSQL', () => {
    expect(run([]).code).toBe(0);
    const r = run(['--postgres']);
    expect(r.code).toBe(1);
    expect(r.err).toContain('uses sqlite');
  });

  test('refuses to start SQLite next to an existing PostgreSQL 18 volume', () => {
    const r = run([], { STUB_VOLUMES: 'carapa-mail_pgdata18' });
    expect(r.code).toBe(1);
    expect(r.err).toContain('--postgres');
    expect(dockerCalls()).not.toContain(' up ');
    expect(run(['--postgres'], { STUB_VOLUMES: 'carapa-mail_pgdata18' }).code).toBe(0);
  });

  test('refuses PostgreSQL 18 over a legacy PostgreSQL 17 volume', () => {
    const r = run(['--postgres'], { STUB_VOLUMES: 'carapa-mail_pgdata' });
    expect(r.code).toBe(1);
    expect(r.err).toContain('PostgreSQL 17');
    expect(dockerCalls()).not.toContain(' up ');
  });

  test('refuses a PostgreSQL major upgrade of an existing install', () => {
    expect(run(['--postgres']).code).toBe(0);
    const state = join(deployDir(), '.install-state');
    writeFileSync(state, readFileSync(state, 'utf8').replace('PG_MAJOR=18', 'PG_MAJOR=17'));
    const r = run([]);
    expect(r.code).toBe(1);
    expect(r.err).toContain('major upgrade is not automatic');
  });

  test('reports the logs command when /health never answers', () => {
    const r = run([], { STUB_HEALTH: '1' });
    expect(r.code).toBe(1);
    expect(r.err).toContain('did not become healthy');
    expect(r.err).toContain('logs --tail 100 carapamail');
  });

  test('--images prebuilt needs a MANIFEST.json', () => {
    rmSync(join(bundle, 'MANIFEST.json'));
    const r = run(['--images', 'prebuilt']);
    expect(r.code).toBe(1);
    expect(r.err).toContain('MANIFEST.json');
  });
});
