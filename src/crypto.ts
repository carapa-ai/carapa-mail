// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { execSync } from 'child_process';
import { STORE_DIR, TLS_CERT_PATH, TLS_KEY_PATH, PUBLIC_HOSTNAME, readSecret } from './config.js';
import { logger } from './logger.js';

const ALGORITHM = 'aes-256-gcm';
const IV_LENGTH = 12;
const AUTH_TAG_LENGTH = 16;
const KEY_FILE = '.encryption-key';

let encryptionKey: Buffer | null = null;

const HEX_KEY_RE = /^[0-9a-fA-F]{64}$/;

export type EncryptionKeySource = 'env' | 'secret' | 'store' | 'generate';

export interface ResolvedEncryptionKey {
  /** The chosen key, or null when `source` is 'generate' (the caller creates and persists one). */
  key: Buffer | null;
  source: EncryptionKeySource;
  /** Set when a configured key is ignored. Never contains key material. */
  warning?: string;
}

/**
 * Decide which master key to use. Pure: no I/O, no logging.
 *
 * Order: env var → Docker secret `carapa_mail_encryption_key` → `store/.encryption-key` → generate.
 * Data already encrypted with `store/.encryption-key` is never orphaned: when that file exists,
 * it wins over a differing or malformed secret (with a warning). The secret is only used when
 * there is no store key file yet. Without an env key, a configured secret that is not 64 hex
 * chars and has no store key to fall back on throws instead of generating a different key.
 *
 * `storeKeyHex` is the content of the store key file, or null when the file does not exist.
 * `storeKeyPath` is only used in error and warning messages.
 */
export function resolveEncryptionKey(opts: {
  envKey?: string;
  secretKey?: string;
  storeKeyHex?: string | null;
  storeKeyPath?: string;
}): ResolvedEncryptionKey {
  // The env value is validated as supplied: a whitespace-only value must throw, not fall through.
  const envKey = opts.envKey;
  const secretKey = opts.secretKey?.trim();
  const storeKeyHex = opts.storeKeyHex == null ? null : opts.storeKeyHex.trim();
  const storePath = opts.storeKeyPath ?? `store/${KEY_FILE}`;

  if (envKey) {
    if (!HEX_KEY_RE.test(envKey)) {
      throw new Error('CARAPA_MAIL_ENCRYPTION_KEY must be 64 hex characters (32 bytes)');
    }
    return { key: Buffer.from(envKey, 'hex'), source: 'env' };
  }

  const useStoreKey = (warning?: string): ResolvedEncryptionKey => {
    if (storeKeyHex === null || !HEX_KEY_RE.test(storeKeyHex)) {
      throw new Error(`Invalid encryption key in ${storePath}`);
    }
    return { key: Buffer.from(storeKeyHex, 'hex'), source: 'store', warning };
  };

  if (secretKey) {
    if (!HEX_KEY_RE.test(secretKey)) {
      if (storeKeyHex !== null) {
        return useStoreKey(
          `Docker secret carapa_mail_encryption_key is not 64 hex characters and is ignored; ` +
          `existing data is encrypted with ${storePath}. See README "Secrets".`,
        );
      }
      throw new Error('Docker secret carapa_mail_encryption_key must be 64 hex characters (32 bytes)');
    }
    if (storeKeyHex === null) {
      return { key: Buffer.from(secretKey, 'hex'), source: 'secret' };
    }
    if (storeKeyHex.toLowerCase() === secretKey.toLowerCase()) {
      return useStoreKey();
    }
    return useStoreKey(
      `Docker secret carapa_mail_encryption_key is ignored because existing data is encrypted ` +
      `with ${storePath}. See README "Secrets".`,
    );
  }

  if (storeKeyHex !== null) return useStoreKey();
  return { key: null, source: 'generate' };
}

/**
 * Resolve the master key from the given inputs and the store directory, generating and
 * persisting one only when nothing is configured. Does not cache.
 * The store key file is not touched when `envKey` is set.
 */
export function loadEncryptionKey(opts: { storeDir: string; envKey?: string; secretKey?: string }): Buffer {
  const keyPath = path.join(opts.storeDir, KEY_FILE);
  const resolved = resolveEncryptionKey({
    envKey: opts.envKey,
    secretKey: opts.secretKey,
    storeKeyHex: !opts.envKey && fs.existsSync(keyPath) ? fs.readFileSync(keyPath, 'utf-8') : null,
    storeKeyPath: keyPath,
  });
  if (resolved.warning) logger.warn('crypto', resolved.warning);
  if (resolved.key) return resolved.key;

  // Auto-generate and persist
  fs.mkdirSync(opts.storeDir, { recursive: true });
  const key = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, key.toString('hex') + '\n', { mode: 0o600 });
  console.log(`[crypto] Generated encryption key → ${keyPath}`);
  return key;
}

/**
 * Get or generate the master encryption key (cached).
 * Priority: CARAPA_MAIL_ENCRYPTION_KEY env var → Docker secret carapa_mail_encryption_key
 * (only when no store/.encryption-key exists yet) → persisted store/.encryption-key →
 * auto-generate and persist. See resolveEncryptionKey for the exact rules.
 */
export function getEncryptionKey(): Buffer {
  if (encryptionKey) return encryptionKey;
  encryptionKey = loadEncryptionKey({
    storeDir: STORE_DIR,
    envKey: process.env.CARAPA_MAIL_ENCRYPTION_KEY,
    // Env is handled first, so readSecret's env fallback never changes the outcome.
    secretKey: readSecret('CARAPA_MAIL_ENCRYPTION_KEY'),
  });
  return encryptionKey;
}

/**
 * Encrypt a plaintext string using AES-256-GCM.
 * Returns "iv:authTag:ciphertext" in hex encoding.
 */
export function encrypt(plaintext: string): string {
  const key = getEncryptionKey();
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf-8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

/**
 * Decrypt an "iv:authTag:ciphertext" hex string back to plaintext.
 */
export function decrypt(encoded: string): string {
  const key = getEncryptionKey();
  const parts = encoded.split(':');
  if (parts.length !== 3) {
    throw new Error('Invalid encrypted value format');
  }
  const iv = Buffer.from(parts[0], 'hex');
  const authTag = Buffer.from(parts[1], 'hex');
  const ciphertext = Buffer.from(parts[2], 'hex');
  const decipher = crypto.createDecipheriv(ALGORITHM, key, iv, { authTagLength: AUTH_TAG_LENGTH });
  decipher.setAuthTag(authTag);
  return decipher.update(ciphertext).toString('utf-8') + decipher.final('utf-8');
}

/**
 * Hash a password using scrypt.
 * Returns "salt:hash" in hex.
 */
export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

/**
 * Verify a password against a hash.
 */
export function verifyPassword(password: string, stored: string): boolean {
  const parts = stored.split(':');
  if (parts.length !== 2) return false;
  const [salt, hash] = parts;
  const key = crypto.scryptSync(password, salt, 64).toString('hex');
  return key === hash;
}

/**
 * Checks if TLS requirements are met. Returns ok:true if certs exist or can be generated.
 */
export function checkTlsRequirements(): { ok: boolean; message?: string } {
  const keyPath = TLS_KEY_PATH || path.join(STORE_DIR, 'server.key');
  const certPath = TLS_CERT_PATH || path.join(STORE_DIR, 'server.cert');

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    return { ok: true };
  }

  if (TLS_CERT_PATH || TLS_KEY_PATH) {
    return { ok: false, message: `Configured TLS paths not found: ${keyPath} or ${certPath}` };
  }

  try {
    execSync('openssl version', { stdio: 'ignore' });
    return { ok: true };
  } catch {
    return {
      ok: false,
      message: 'OpenSSL not found in PATH. Required to generate self-signed certificates for STARTTLS. Please install OpenSSL or provide your own certificates via TLS_CERT_PATH and TLS_KEY_PATH.'
    };
  }
}

/**
 * Ensures self-signed TLS certificates exist for STARTTLS.
 * Returns { key: string, cert: string } or null if unavailable.
 */
export function getTlsCertificate(): { key: string; cert: string } | null {
  const keyPath = TLS_KEY_PATH || path.join(STORE_DIR, 'server.key');
  const certPath = TLS_CERT_PATH || path.join(STORE_DIR, 'server.cert');

  if (fs.existsSync(keyPath) && fs.existsSync(certPath)) {
    try {
      return {
        key: fs.readFileSync(keyPath, 'utf-8'),
        cert: fs.readFileSync(certPath, 'utf-8'),
      };
    } catch {
      return null;
    }
  }

  if (TLS_CERT_PATH || TLS_KEY_PATH) {
    return null;
  }

  try {
    const hostname = PUBLIC_HOSTNAME || 'localhost';
    const subj = `/CN=${hostname}`;
    const san = `subjectAltName=DNS:${hostname},IP:127.0.0.1`;
    execSync(
      `openssl req -x509 -newkey rsa:2048 -keyout "${keyPath}" -out "${certPath}" -days 3650 -nodes -subj "${subj}" -addext "${san}"`,
      { stdio: 'pipe' }
    );
    return {
      key: fs.readFileSync(keyPath, 'utf-8'),
      cert: fs.readFileSync(certPath, 'utf-8'),
    };
  } catch (err) {
    return null;
  }
}
