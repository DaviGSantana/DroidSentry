import { execFile } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

function findAdb() {
  if (process.env.ADB_PATH) return process.env.ADB_PATH;
  const local = path.join(process.cwd(), 'tools', 'platform-tools', process.platform === 'win32' ? 'adb.exe' : 'adb');
  if (fs.existsSync(local)) return local;
  const sdk = process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Android', 'Sdk', 'platform-tools', 'adb.exe');
  return sdk && fs.existsSync(sdk) ? sdk : 'adb';
}

export const SERIAL_RE = /^[A-Za-z0-9._:-]+$/;
export const PKG_RE = /^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$/;

export function adb(args, { timeout = 60000 } = {}) {
  return new Promise((resolve, reject) => {
    execFile(findAdb(), args, { timeout, maxBuffer: 64 * 1024 * 1024, windowsHide: true }, (err, stdout, stderr) => {
      if (!err) return resolve(stdout.replace(/\r/g, ''));
      if (err.code === 'ENOENT') return reject(new Error('ADB não encontrado. Instale o Android Platform Tools e adicione ao PATH, ou defina ADB_PATH.'));
      reject(new Error((stderr || stdout || err.message).trim()));
    });
  });
}

// Os argumentos de "adb shell" passam pelo shell do aparelho: valide tudo que for variável.
export function shell(serial, args, opts) {
  if (!SERIAL_RE.test(serial)) throw new Error('Serial inválido');
  return adb(['-s', serial, 'shell', ...args], opts);
}
