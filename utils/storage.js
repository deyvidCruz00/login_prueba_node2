// utils/storage.js
const fs = require('fs').promises;
const crypto = require('crypto');
const path = require('path');

const KEY_HEX = process.env.AES_KEY; // 64 hex chars => 32 bytes
if (!KEY_HEX) throw new Error('AES_KEY no definido en env');
const KEY = Buffer.from(KEY_HEX, 'hex');
if (KEY.length !== 32) throw new Error('AES_KEY debe tener 64 hex chars (32 bytes)');

async function writeEncryptedJSON(filePath, obj) {
  const plaintext = JSON.stringify(obj, null, 2);
  const iv = crypto.randomBytes(12); // GCM nonce 12 bytes
  const cipher = crypto.createCipheriv('aes-256-gcm', KEY, iv);
  const encrypted = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  const payload = {
    iv: iv.toString('hex'),
    tag: tag.toString('hex'),
    data: encrypted.toString('hex')
  };
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  await fs.writeFile(filePath, JSON.stringify(payload, null, 2), 'utf8');
}

async function readEncryptedJSON(filePath) {
  try {
    const raw = await fs.readFile(filePath, 'utf8');
    const payload = JSON.parse(raw);
    const iv = Buffer.from(payload.iv, 'hex');
    const tag = Buffer.from(payload.tag, 'hex');
    const data = Buffer.from(payload.data, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
    decipher.setAuthTag(tag);
    const decrypted = Buffer.concat([decipher.update(data), decipher.final()]);
    return JSON.parse(decrypted.toString('utf8'));
  } catch (err) {
    if (err.code === 'ENOENT') return null;
    throw err;
  }
}

module.exports = { writeEncryptedJSON, readEncryptedJSON };