// Logger estruturado para uso no código principal (lib/, app/api/)
// No Electron, usa electron-log; no servidor Next.js, usa console estruturado
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const isElectron = typeof process !== 'undefined' && process.versions?.electron;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

let electronLog = null;
if (isElectron) {
  try { electronLog = require('electron-log'); } catch {}
}
}

function format(level, msg, meta = {}) {
  return JSON.stringify({
    level,
    msg,
    ...meta,
    ts: new Date().toISOString(),
    pid: process.pid
  });
}

export function info(msg, meta = {}) {
  const out = format('info', msg, meta);
  if (electronLog) electronLog.info(out); else console.log(out);
}

export function warn(msg, meta = {}) {
  const out = format('warn', msg, meta);
  if (electronLog) electronLog.warn(out); else console.warn(out);
}

export function error(msg, err, meta = {}) {
  const out = format('error', msg, { error: err?.message, stack: err?.stack, ...meta });
  if (electronLog) electronLog.error(out); else console.error(out);
}

export function debug(msg, meta = {}) {
  if (!IS_PRODUCTION) {
    const out = format('debug', msg, meta);
    if (electronLog) electronLog.debug(out); else console.debug(out);
  }
}

/** Log de auditoria para ações sensíveis (uninstall, block, dns change) */
export function audit(action, details) {
  info('audit', { action, ...details, user: 'local' });
}

/** Log de telemetria opcional (opt-in) */
export function telemetry(event, data = {}) {
  if (process.env.DROIDSENTRY_TELEMETRY === '1') {
    info('telemetry', { event, ...data, version: process.env.npm_package_version });
  }
}