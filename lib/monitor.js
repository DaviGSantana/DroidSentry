// Vigia o USB por uma única conexão com o servidor ADB (host:track-devices).
// O servidor avisa quando algo muda: nada de abrir processos a cada poucos segundos,
// e este módulo nunca encerra o servidor.
import net from 'node:net';
import fs from 'node:fs';
import path from 'node:path';
import { adb } from './adb.js';
import { parseDevices } from './parse.js';
import { dataFile } from './paths.js';

export const GRACE_MS = 5000; // quedas mais curtas que isto não derrubam a tela
const FLAP_WINDOW_MS = 10000; // janela para detectar flapping (10s)
const FLAP_THRESHOLD = 3;     // 3+ mudanças de estado em 10s = flapping

export function createMonitor({ port = Number(process.env.ANDROID_ADB_SERVER_PORT) || 5037, start = () => adb(['start-server']), grace = GRACE_MS, logFile = null, confirmUsbGoneFn = null, checkInterval = 5000 } = {}) {
  const seen = new Map(); // serial -> { serial, state, model, goneAt, usbPresent, lastStateChange, stateChanges }
  const events = [];
  let socket = null, stopped = false, linked = false, everLinked = false, error = '', retry = 0, connectTimer = null, checkTimer = null, service = 'host:track-devices-l';

  function log(type, text, serial = null, meta = {}) {
    const e = { at: new Date().toISOString(), type, text, serial, ...meta };
    events.push(e);
    if (events.length > 200) events.shift();
    if (logFile) {
      try { fs.mkdirSync(path.dirname(logFile), { recursive: true }); fs.appendFileSync(logFile, `${e.at}\t${type}\t${serial ?? ''}\t${text}\n`); } catch { /* registro é opcional */ }
    }
  }

  function isTransientState(state) {
    return state === 'offline' || state === 'authorizing' || state === 'unauthorized';
  }

  function update(list) {
    const now = Date.now();
    const present = new Set(list.map((d) => d.serial));

    for (const d of list) {
      const old = seen.get(d.serial);
      if (!old) {
        log('entrou', `Aparelho apareceu (${d.state})`, d.serial);
        seen.set(d.serial, { ...d, model: d.model ?? null, goneAt: null, usbPresent: true, lastStateChange: now, stateChanges: 1 });
      } else {
        const stateChanged = old.state !== d.state;
        if (stateChanged) {
          // Conta mudanças de estado para detectar flapping
          const windowStart = now - FLAP_WINDOW_MS;
          const recentChanges = (old.stateChanges || 0) + 1;
          const isFlapping = recentChanges >= FLAP_THRESHOLD && old.lastStateChange > windowStart;

          log('estado', `Estado mudou de ${old.state} para ${d.state}`, d.serial, { flapping: isFlapping, changeCount: recentChanges });

          if (old.goneAt) {
            log('voltou', `Voltou depois de ${((now - old.goneAt) / 1000).toFixed(1)} s`, d.serial);
          }

          seen.set(d.serial, {
            ...d,
            model: d.model ?? old.model ?? null,
            goneAt: null,
            usbPresent: true,
            lastStateChange: now,
            stateChanges: recentChanges
          });
        } else {
          // Mesmo estado - reseta contador de flapping
          seen.set(d.serial, { ...old, ...d, model: d.model ?? old.model ?? null, goneAt: null, usbPresent: true, stateChanges: 0 });
        }
      }
    }

    // Dispositivo sumiu da lista do ADB - pode ter saído do USB OU o ADB não o vê mais
    for (const [serial, d] of seen) {
      if (present.has(serial) || d.goneAt) continue;
      d.goneAt = now;
      // NÃO loga "saiu" aqui - espera o grace period e confirma com USB do Windows se possível
      log('ausente', `Aparelho não está mais na lista do ADB (estado anterior: ${d.state})`, serial, { wasFlapping: (d.stateChanges || 0) >= FLAP_THRESHOLD });
    }
  }

  async function confirmUsbGone(serial) {
    // Função customizada (para testes ou desabilitado)
    if (typeof confirmUsbGoneFn === 'function') {
      try { return await confirmUsbGoneFn(serial); } catch { return false; }
    }
    // Padrão: só no Windows, tenta confirmar
    if (process.platform !== 'win32') return false;
    try {
      const { usbDevices } = await import('./diagnose.js');
      const usb = await usbDevices();
      if (!usb) return false;
      const found = usb.some(u => u.vid && u.adb);
      return !found;
    } catch {
      return false;
    }
  }

  function connect() {
    if (stopped) return;
    let buffer = Buffer.alloc(0), accepted = false;
    socket = net.connect(port, '127.0.0.1');
    socket.on('connect', () => socket.write(`${service.length.toString(16).padStart(4, '0')}${service}`));
    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);
      if (!accepted) {
        if (buffer.length < 4) return;
        if (buffer.subarray(0, 4).toString() !== 'OKAY') {
          service = 'host:track-devices'; // servidores antigos não têm a versão com modelo
          socket.destroy();
          return;
        }
        accepted = true; linked = true; everLinked = true; error = ''; retry = 0;
        buffer = buffer.subarray(4);
      }
      while (buffer.length >= 4) {
        const size = parseInt(buffer.subarray(0, 4).toString(), 16);
        if (!Number.isFinite(size)) { socket.destroy(); return; }
        if (buffer.length < 4 + size) return;
        const body = buffer.subarray(4, 4 + size).toString();
        buffer = buffer.subarray(4 + size);
        update(parseDevices(`List of devices attached\n${body}`));
      }
    });
    socket.on('error', () => { /* tratado no close */ });
    socket.on('close', async () => {
      if (stopped) return;
      if (linked) {
        linked = false;
        update([]);
        log('servidor', 'O servidor ADB foi encerrado (outro programa que usa ADB, ou o botão Reiniciar conexão).');
      }
      // só pede para iniciar quando não há servidor respondendo; "start-server" não mata um que já exista
      if (retry > 0 || !everLinked) {
        try { await start(); error = ''; } catch (e) { error = e.message; }
      }
      retry += 1;
      connectTimer = setTimeout(connect, Math.min(500 * retry, 5000));
    });
  }

  // Verifica periodicamente dispositivos "ausentes" para confirmar se realmente saíram do USB
  async function checkGoneDevices() {
    if (stopped) return;
    const now = Date.now();
    for (const [serial, d] of seen) {
      if (!d.goneAt) continue;
      const away = now - d.goneAt;
      if (away < grace) continue; // ainda dentro do grace period

      // Grace period passou - confirma se realmente saiu do USB
      const reallyGone = await confirmUsbGone(serial);
      if (reallyGone) {
        log('saiu', 'O aparelho saiu do USB (confirmado pelo Windows).', serial);
        seen.delete(serial); // remove para não logar repetidamente
      } else {
        log('desconectado-adb', 'O ADB não vê o aparelho, mas o Windows ainda detecta a interface USB. Pode ser problema de autorização ou cabo.', serial);
        // Não remove do seen - mantém como "reconectando" para tentar recuperar
      }
    }
    checkTimer = setTimeout(checkGoneDevices, checkInterval);
  }

  return {
    start() {
      connect();
      checkTimer = setTimeout(checkGoneDevices, checkInterval);
      return this;
    },
    stop() { stopped = true; clearTimeout(connectTimer); clearTimeout(checkTimer); socket?.destroy(); },
    snapshot() {
      const now = Date.now();
      const devices = [];
      for (const d of seen.values()) {
        const away = d.goneAt ? now - d.goneAt : 0;
        // Se grace passou mas USB presente (ou não confirmado), mantém como reconectando
        if (d.goneAt && away > grace && d.usbPresent !== true) continue; // já confirmou saída
        let state = d.state;
        if (d.goneAt) state = 'reconectando';
        else if ((d.stateChanges || 0) >= FLAP_THRESHOLD && d.lastStateChange > now - FLAP_WINDOW_MS) state = 'flapping';
        devices.push({ serial: d.serial, model: d.model, state, usbPresent: d.usbPresent });
      }
      const lastHour = now - 3600_000;
      const drops = events.filter((e) => (e.type === 'saiu' || e.type === 'ausente') && Date.parse(e.at) > lastHour).length;
      const flaps = events.filter((e) => e.type === 'estado' && e.flapping && Date.parse(e.at) > lastHour).length;
      return { devices, linked, error, drops, flaps, events: events.slice(-40).reverse() };
    },
  };
}

export function monitor() {
  globalThis.__dsMonitor ??= createMonitor({ logFile: dataFile('conexao.log') }).start();
  return globalThis.__dsMonitor;
}