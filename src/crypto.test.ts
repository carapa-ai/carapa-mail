// Required Notice: Copyright Regun Software SRL (https://carapa.ai)

import { expect, test, describe, beforeAll } from 'bun:test';
import fs from 'fs';
import os from 'os';
import path from 'path';
import { encrypt, decrypt, hashPassword, verifyPassword, getEncryptionKey, resolveEncryptionKey, loadEncryptionKey } from './crypto.js';

describe('Crypto', () => {
  beforeAll(() => {
    // Ensure a key is available (auto-generates if needed)
    getEncryptionKey();
  });

  describe('encrypt / decrypt', () => {
    test('roundtrip preserves plaintext', () => {
      const plaintext = 'my-secret-password-123!';
      const encrypted = encrypt(plaintext);
      const decrypted = decrypt(encrypted);
      expect(decrypted).toBe(plaintext);
    });

    test('encrypted format is iv:tag:ciphertext', () => {
      const encrypted = encrypt('test');
      const parts = encrypted.split(':');
      expect(parts).toHaveLength(3);
      // IV is 12 bytes = 24 hex chars
      expect(parts[0]).toHaveLength(24);
      // Auth tag is 16 bytes = 32 hex chars
      expect(parts[1]).toHaveLength(32);
      // Ciphertext is non-empty
      expect(parts[2].length).toBeGreaterThan(0);
    });

    test('same plaintext produces different ciphertexts (random IV)', () => {
      const a = encrypt('same-input');
      const b = encrypt('same-input');
      expect(a).not.toBe(b);
      // But both decrypt to the same value
      expect(decrypt(a)).toBe(decrypt(b));
    });

    test('handles empty string', () => {
      const encrypted = encrypt('');
      expect(decrypt(encrypted)).toBe('');
    });

    test('handles unicode', () => {
      const plaintext = 'пароль 密码 🔑';
      expect(decrypt(encrypt(plaintext))).toBe(plaintext);
    });

    test('tampered ciphertext throws', () => {
      const encrypted = encrypt('secret');
      const parts = encrypted.split(':');
      // Flip a byte in the ciphertext
      const ct = Buffer.from(parts[2], 'hex');
      ct[0] ^= 0xff;
      const tampered = `${parts[0]}:${parts[1]}:${ct.toString('hex')}`;
      expect(() => decrypt(tampered)).toThrow();
    });

    test('invalid format throws', () => {
      expect(() => decrypt('not:valid')).toThrow('Invalid encrypted value format');
      expect(() => decrypt('only-one-part')).toThrow('Invalid encrypted value format');
    });
  });

  describe('hashPassword / verifyPassword', () => {
    test('correct password verifies', () => {
      const hash = hashPassword('mypassword');
      expect(verifyPassword('mypassword', hash)).toBe(true);
    });

    test('wrong password does not verify', () => {
      const hash = hashPassword('mypassword');
      expect(verifyPassword('wrongpassword', hash)).toBe(false);
    });

    test('hash format is salt:hash', () => {
      const hash = hashPassword('test');
      const parts = hash.split(':');
      expect(parts).toHaveLength(2);
      // Salt is 16 bytes = 32 hex chars
      expect(parts[0]).toHaveLength(32);
      // Hash is 64 bytes = 128 hex chars
      expect(parts[1]).toHaveLength(128);
    });

    test('same password produces different hashes (random salt)', () => {
      const a = hashPassword('same');
      const b = hashPassword('same');
      expect(a).not.toBe(b);
      // But both verify
      expect(verifyPassword('same', a)).toBe(true);
      expect(verifyPassword('same', b)).toBe(true);
    });

    test('handles empty password', () => {
      const hash = hashPassword('');
      expect(verifyPassword('', hash)).toBe(true);
      expect(verifyPassword('notempty', hash)).toBe(false);
    });

    test('invalid hash format returns false', () => {
      expect(verifyPassword('test', 'no-colon-here')).toBe(false);
      expect(verifyPassword('test', '')).toBe(false);
    });
  });
});

describe('resolveEncryptionKey', () => {
  const ENV = 'a'.repeat(64);
  const SECRET = 'b'.repeat(64);
  const STORE = 'c'.repeat(64);

  test('1: env key wins over secret and store key', () => {
    const r = resolveEncryptionKey({ envKey: ENV, secretKey: SECRET, storeKeyHex: STORE });
    expect(r.source).toBe('env');
    expect(r.key!.toString('hex')).toBe(ENV);
    expect(r.warning).toBeUndefined();
  });

  test('1: invalid env key throws', () => {
    expect(() => resolveEncryptionKey({ envKey: 'abc', secretKey: SECRET })).toThrow(
      'CARAPA_MAIL_ENCRYPTION_KEY must be 64 hex characters',
    );
  });

  test('1: whitespace-only env key throws instead of falling through', () => {
    for (const envKey of ['   ', '\n', ENV + '\n', ' ' + ENV]) {
      expect(() => resolveEncryptionKey({ envKey, secretKey: SECRET, storeKeyHex: STORE })).toThrow(
        'CARAPA_MAIL_ENCRYPTION_KEY must be 64 hex characters',
      );
      expect(() => resolveEncryptionKey({ envKey })).toThrow('CARAPA_MAIL_ENCRYPTION_KEY');
    }
  });

  test('2a: store key differing from the secret is kept, with a warning', () => {
    const r = resolveEncryptionKey({ secretKey: SECRET, storeKeyHex: STORE + '\n' });
    expect(r.source).toBe('store');
    expect(r.key!.toString('hex')).toBe(STORE);
    expect(r.warning).toContain('ignored');
    expect(r.warning).toContain('README');
    expect(r.warning).not.toContain(SECRET);
    expect(r.warning).not.toContain(STORE);
  });

  test('2b: store key equal to the secret is used without a warning', () => {
    const r = resolveEncryptionKey({ secretKey: SECRET.toUpperCase(), storeKeyHex: SECRET + '\n' });
    expect(r.source).toBe('store');
    expect(r.key!.toString('hex')).toBe(SECRET);
    expect(r.warning).toBeUndefined();
  });

  test('2c: secret is used when there is no store key', () => {
    const r = resolveEncryptionKey({ secretKey: SECRET, storeKeyHex: null });
    expect(r.source).toBe('secret');
    expect(r.key!.toString('hex')).toBe(SECRET);
    expect(r.warning).toBeUndefined();
  });

  test('2d: malformed secret with a store key keeps the store key and warns', () => {
    const r = resolveEncryptionKey({ secretKey: 'not-hex', storeKeyHex: STORE });
    expect(r.source).toBe('store');
    expect(r.key!.toString('hex')).toBe(STORE);
    expect(r.warning).toContain('carapa_mail_encryption_key');
    expect(r.warning).not.toContain('not-hex');
  });

  test('2d: malformed secret without a store key throws and never generates', () => {
    expect(() => resolveEncryptionKey({ secretKey: 'short', storeKeyHex: null })).toThrow(
      'carapa_mail_encryption_key',
    );
  });

  test('3: store key is used when no env key or secret is set', () => {
    for (const secretKey of [undefined, '']) {
      const r = resolveEncryptionKey({ secretKey, storeKeyHex: STORE });
      expect(r.source).toBe('store');
      expect(r.key!.toString('hex')).toBe(STORE);
      expect(r.warning).toBeUndefined();
    }
  });

  test('3: invalid store key throws', () => {
    expect(() => resolveEncryptionKey({ storeKeyHex: 'zz', storeKeyPath: '/x/.encryption-key' })).toThrow(
      'Invalid encryption key in /x/.encryption-key',
    );
  });

  test('4: nothing configured asks the caller to generate', () => {
    const r = resolveEncryptionKey({ storeKeyHex: null });
    expect(r.source).toBe('generate');
    expect(r.key).toBeNull();
  });
});

describe('loadEncryptionKey (temp store dir)', () => {
  const ENV = 'a'.repeat(64);
  const SECRET = 'b'.repeat(64);
  const STORE = 'c'.repeat(64);

  function withDir<T>(fn: (dir: string, keyFile: string) => T): T {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'crypto-key-'));
    try {
      return fn(dir, path.join(dir, '.encryption-key'));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }

  test('env key does not touch an unreadable store key path', () =>
    withDir((dir, keyFile) => {
      fs.mkdirSync(keyFile); // reading it would throw EISDIR
      expect(loadEncryptionKey({ storeDir: dir, envKey: ENV, secretKey: SECRET }).toString('hex')).toBe(ENV);
    }));

  test('whitespace-only env key throws and does not generate a key file', () =>
    withDir((dir, keyFile) => {
      expect(() => loadEncryptionKey({ storeDir: dir, envKey: '   ' })).toThrow('CARAPA_MAIL_ENCRYPTION_KEY');
      expect(fs.existsSync(keyFile)).toBe(false);
    }));

  test('secret is used without writing a store key file', () =>
    withDir((dir, keyFile) => {
      expect(loadEncryptionKey({ storeDir: dir, secretKey: SECRET }).toString('hex')).toBe(SECRET);
      expect(fs.existsSync(keyFile)).toBe(false);
    }));

  test('existing store key beats a differing secret', () =>
    withDir((dir, keyFile) => {
      fs.writeFileSync(keyFile, STORE + '\n');
      expect(loadEncryptionKey({ storeDir: dir, secretKey: SECRET }).toString('hex')).toBe(STORE);
      expect(fs.readFileSync(keyFile, 'utf-8')).toBe(STORE + '\n');
    }));

  test('malformed secret without a store key throws and does not generate', () =>
    withDir((dir, keyFile) => {
      expect(() => loadEncryptionKey({ storeDir: dir, secretKey: 'nope' })).toThrow('carapa_mail_encryption_key');
      expect(fs.existsSync(keyFile)).toBe(false);
    }));

  test('nothing configured generates and persists a key with mode 0600', () =>
    withDir((dir, keyFile) => {
      const key = loadEncryptionKey({ storeDir: dir });
      expect(fs.readFileSync(keyFile, 'utf-8').trim()).toBe(key.toString('hex'));
      expect(fs.statSync(keyFile).mode & 0o777).toBe(0o600);
      // A second load returns the persisted key.
      expect(loadEncryptionKey({ storeDir: dir }).equals(key)).toBe(true);
    }));
});
