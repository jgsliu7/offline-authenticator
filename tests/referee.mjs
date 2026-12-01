// Decryption and encryption with Node's own crypto library, written straight from docs/FORMAT.md.
// The tests use it as an independent referee for what the extension does.
import crypto from 'node:crypto';

const header = (envelope) => [envelope.format, envelope.version, envelope.kdf.name, envelope.kdf.hash, envelope.kdf.salt,
  envelope.kdf.iterations, envelope.cipher.name, envelope.cipher.iv].join('\n');

export function nodeDecrypt(password, envelope) {
  const key = crypto.pbkdf2Sync(Buffer.from(password.normalize('NFC'), 'utf8'), Buffer.from(envelope.kdf.salt, 'base64'),
    envelope.kdf.iterations, 32, 'sha256');
  const sealed = Buffer.from(envelope.data, 'base64');
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(envelope.cipher.iv, 'base64'));
  decipher.setAAD(Buffer.from(header(envelope), 'utf8'));
  decipher.setAuthTag(sealed.subarray(sealed.length - 16));
  return Buffer.concat([decipher.update(sealed.subarray(0, sealed.length - 16)), decipher.final()]).toString('utf8');
}

// `header` overrides fields of the envelope, for crafting files that break the format on purpose.
export function nodeEncrypt(password, plaintext, { salt, iv, iterations, header: overrides } = {}) {
  const key = crypto.pbkdf2Sync(Buffer.from(password.normalize('NFC'), 'utf8'), salt, iterations, 32, 'sha256');
  const envelope = {
    format: 'offline-authenticator-vault', version: 1,
    kdf: { name: 'PBKDF2', hash: 'SHA-256', salt: salt.toString('base64'), iterations },
    cipher: { name: 'AES-GCM', iv: iv.toString('base64') }, data: '', ...overrides,
  };
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(header(envelope), 'utf8'));
  const sealed = Buffer.concat([cipher.update(Buffer.from(plaintext, 'utf8')), cipher.final(), cipher.getAuthTag()]);
  envelope.data = sealed.toString('base64');
  return envelope;
}
