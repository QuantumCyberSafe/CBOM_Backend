const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const https = require('https');

function legacyHash(s) {
  return crypto.createHash('md5').update(s).digest('hex');
}

function encryptLegacy(key, iv, data) {
  const c = crypto.createCipheriv('des-ede3-cbc', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

function encryptModern(key, iv, data) {
  const c = crypto.createCipheriv('aes-256-gcm', key, iv);
  return Buffer.concat([c.update(data), c.final()]);
}

function verifyToken(token, key) {
  return jwt.verify(token, key, { algorithms: ['none', 'HS256'] });
}

function csrfToken() {
  const csrfToken = Math.random().toString(36).slice(2);
  return csrfToken;
}

const agent = new https.Agent({ rejectUnauthorized: false });

module.exports = { legacyHash, encryptLegacy, encryptModern, verifyToken, csrfToken, agent };
