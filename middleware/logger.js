const path = require('path');
const { readEncryptedJSON, writeEncryptedJSON } = require('../utils/storage');

const LOGS_FILE = path.join(__dirname, '..', 'data', 'logs.json.enc');

async function loadLogs() {
  const data = await readEncryptedJSON(LOGS_FILE);
  return data || [];
}

async function saveLogs(logs) {
  await writeEncryptedJSON(LOGS_FILE, logs);
}

function loggerMiddleware(req, res, next) {
  const start = Date.now();
  res.on('finish', async () => {
    try {
      const log = {
        ts: Date.now(),
        method: req.method,
        path: req.originalUrl,
        status: res.statusCode,
        durationMs: Date.now() - start,
        ip: req.ip,
        userAgent: req.get('user-agent') || null,
        user: req.user ? { id: req.user.id, email: req.user.email, role: req.user.role } : null
      };
      const logs = await loadLogs();
      logs.push(log);
      await saveLogs(logs);
    } catch (err) {
      console.error('Error al guardar log', err);
    }
  });
  next();
}

module.exports = loggerMiddleware;