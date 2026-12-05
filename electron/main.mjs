import { app, BrowserWindow, Menu, dialog, shell, utilityProcess } from 'electron';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import pkg from 'electron-updater';
import log from 'electron-log';
const { autoUpdater } = pkg;

const here = path.dirname(fileURLToPath(import.meta.url));
const selftest = process.argv.includes('--selftest');
let server = null, window = null, quitting = false;

// ===== Structured Logging =====
log.initialize({ preload: true });
log.transports.file.level = 'info';
log.transports.file.maxSize = 5 * 1024 * 1024; // 5MB
log.transports.file.format = '[{y}-{m}-{d} {h}:{i}:{s}.{ms}] [{level}] {text}';
log.transports.console.level = selftest ? 'error' : 'info';

function logInfo(msg, meta = {}) { log.info(JSON.stringify({ event: msg, ...meta, ts: new Date().toISOString() })); }
function logError(msg, err, meta = {}) { log.error(JSON.stringify({ event: msg, error: err?.message, stack: err?.stack, ...meta, ts: new Date().toISOString() })); }

export { logInfo, logError };

// ===== Auto-updater =====
autoUpdater.logger = log;
autoUpdater.autoDownload = false; // Perguntar antes de baixar
autoUpdater.autoInstallOnAppQuit = true;

autoUpdater.on('checking-for-update', () => logInfo('update_check'));
autoUpdater.on('update-available', (info) => logInfo('update_available', { version: info.version }));
autoUpdater.on('update-not-available', () => logInfo('update_not_available'));
autoUpdater.on('error', (err) => logError('update_error', err));
autoUpdater.on('download-progress', (p) => logInfo('update_progress', { percent: p.percent, transferred: p.transferred, total: p.total }));
autoUpdater.on('update-downloaded', (info) => {
  logInfo('update_downloaded', { version: info.version });
  if (window) {
    dialog.showMessageBox(window, {
      type: 'info',
      title: 'Atualização pronta',
      message: `Versão ${info.version} baixada. Será instalada ao fechar o programa.`,
      buttons: ['OK']
    });
  }
});

function startServer() {
  return new Promise((resolve, reject) => {
    // Os dados graváveis (quarentena, histórico, logs) ficam na pasta do usuário,
    // nunca na pasta de instalação (que pode ser somente-leitura).
    const dataDir = path.join(app.getPath('userData'), 'data');
    fs.mkdirSync(dataDir, { recursive: true });
    const env = { ...process.env, DROIDSENTRY_DATA: dataDir };
    server = utilityProcess.fork(path.join(here, 'server.mjs'), [], { serviceName: 'DroidSentry', env });
    const timer = setTimeout(() => reject(new Error('A interface não respondeu a tempo')), 60000);
    server.on('message', (m) => { clearTimeout(timer); if (m.port) resolve(`http://127.0.0.1:${m.port}`); else reject(new Error(m.error)); });
    server.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`O motor da interface encerrou (código ${code})`));
      if (window && !quitting) { dialog.showErrorBox('DroidSentry', 'O motor da interface parou. Abra o programa de novo.'); app.quit(); }
    });
  });
}

function createWindow(url) {
  window = new BrowserWindow({
    width: 1360, height: 860, minWidth: 900, minHeight: 600, show: false, title: 'DroidSentry', backgroundColor: '#eef0f3',
    icon: path.join(here, 'icon.png'),
    webPreferences: { contextIsolation: true, sandbox: true, nodeIntegration: false },
  });
  // a janela só mostra a própria interface; links externos vão para o navegador
  window.webContents.setWindowOpenHandler(({ url: target }) => {
    if (target.startsWith('https://')) shell.openExternal(target);
    return { action: 'deny' };
  });
  window.webContents.on('will-navigate', (event, target) => { if (!target.startsWith(`${url}/`)) event.preventDefault(); });
  window.webContents.session.setPermissionRequestHandler((_wc, _permission, done) => done(false));
  window.once('ready-to-show', () => window.show());
  window.on('closed', () => { window = null; });
  return window.loadURL(`${url}/`);
}

if (!selftest && !app.requestSingleInstanceLock()) {
  app.quit();
} else {
  app.on('second-instance', () => { if (window) { window.restore(); window.focus(); } });
  app.on('window-all-closed', () => app.quit());
  app.on('before-quit', () => { quitting = true; server?.kill(); });
  app.whenReady().then(async () => {
    Menu.setApplicationMenu(null);
    try {
      const url = await startServer();
      logInfo('server_started', { url });
      if (selftest) {
        const r = await fetch(`${url}/`);
        if (!r.ok) throw new Error(`HTTP ${r.status}`);
        quitting = true; server.kill(); app.exit(0);
        return;
      }
      await createWindow(url);
      logInfo('window_created');

      // Check for updates after window loads (não bloqueia UI)
      setTimeout(() => { autoUpdater.checkForUpdates().catch((e) => logError('update_check_failed', e)); }, 5000);
    } catch (e) {
      logError('startup_failed', e);
      if (selftest) { console.error(e.message); app.exit(1); return; }
      dialog.showErrorBox('DroidSentry não abriu', `${e.message}\n\nRode o install.bat de novo.`);
      app.quit();
    }
  });
}

// Export para uso nos testes
export const __test__ = { logInfo, logError };
