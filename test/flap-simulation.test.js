import test from 'node:test';
import assert from 'node:assert';
import net from 'node:net';
import { createMonitor } from '../lib/monitor.js';

const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
const frame = (s) => `${s.length.toString(16).padStart(4, '0')}${s}`;

test('monitor: simula ciclo offline > authorizing > device e não derruba aparelho', async () => {
  const requests = [];
  const server = net.createServer((s) => {
    s.on('data', (d) => {
      requests.push(d.toString());
      // Simula: offline -> authorizing -> offline -> device (flapping de autorização)
      s.write('OKAY' + frame('SER1  offline\n'));
      setTimeout(() => s.write('OKAY' + frame('SER1  authorizing\n')), 100);
      setTimeout(() => s.write('OKAY' + frame('SER1  offline\n')), 200);
      setTimeout(() => s.write('OKAY' + frame('SER1  device model:RMX3834\n')), 300);
    });
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));

  const m = createMonitor({
    port: server.address().port,
    start: async () => {},
    grace: 5000
  }).start();

  await wait(1500); // tempo para o ciclo completo

  const snap = m.snapshot();
  console.log('Snapshot:', JSON.stringify(snap.devices, null, 2));
  console.log('Events:', snap.events.map(e => `${e.type}: ${e.text}`).join(' | '));

  // O aparelho NÃO deve ser marcado como "saiu" durante o flapping
  const saiuEvents = snap.events.filter(e => e.type === 'saiu');
  assert.strictEqual(saiuEvents.length, 0, 'Não deve registrar "saiu" durante flapping de autorização');

  // Deve estar como device ou reconectando
  assert.ok(snap.devices.length === 1);
  assert.ok(['device', 'reconectando'].includes(snap.devices[0].state));

  m.stop();
  server.close();
});

test('monitor: queda real (> grace) registra "saiu"', async () => {
  let client;
  const server = net.createServer((s) => {
    client = s;
    s.on('data', (d) => {
      // Responde ao handshake inicial e a cada reconexão
      if (d.toString().includes('track-devices')) {
        s.write('OKAY' + frame('SER1  device model:RMX3834\n'));
      }
    });
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));

  // Mock confirmUsbGone para retornar true imediatamente (simula USB realmente desconectado)
  // checkInterval curto para o teste não esperar 5s
  const m = createMonitor({ port: server.address().port, start: async () => {}, grace: 200, confirmUsbGoneFn: async () => true, checkInterval: 50 }).start();
  await wait(300);
  assert.strictEqual(m.snapshot().devices[0].state, 'device');

  // Simula dispositivo sumindo da lista do ADB (sem fechar a conexão)
  client.write(frame(''));
  await wait(500);

  const snap = m.snapshot();
  const saiuEvents = snap.events.filter(e => e.type === 'saiu');
  assert.strictEqual(saiuEvents.length, 1, 'Deve registrar "saiu" após grace period');
  assert.strictEqual(snap.devices.length, 0);

  m.stop();
  server.close();
});

test('monitor: USB presente no Windows → estado "reconectando", nunca "device"', async () => {
  let client;
  const server = net.createServer((s) => {
    client = s;
    s.on('data', (d) => {
      if (d.toString().includes('track-devices')) {
        s.write('OKAY' + frame('SER1  device model:RMX3834\n'));
      }
    });
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));

  // Mock confirmUsbGoneFn retorna false (Windows ainda vê o USB)
  const m = createMonitor({ port: server.address().port, start: async () => {}, grace: 200, confirmUsbGoneFn: async () => false, checkInterval: 50 }).start();
  await wait(300);
  assert.strictEqual(m.snapshot().devices[0].state, 'device');

  client.write(frame(''));
  await wait(500);

  const snap = m.snapshot();
  // Deve estar como "reconectando" (ADB não vê, mas USB presente)
  assert.strictEqual(snap.devices[0].state, 'reconectando');
  assert.strictEqual(snap.devices[0].usbPresent, true);
  // NÃO deve ter logado "saiu"
  const saiuEvents = snap.events.filter(e => e.type === 'saiu');
  assert.strictEqual(saiuEvents.length, 0);
  // Deve ter logado "desconectado-adb"
  const desconectadoEvents = snap.events.filter(e => e.type === 'desconectado-adb');
  assert.ok(desconectadoEvents.length > 0, 'Deve registrar "desconectado-adb" quando USB presente');

  m.stop();
  server.close();
});

test('monitor: consulta Windows falha → estado "reconectando", nunca "device"', async () => {
  let client;
  const server = net.createServer((s) => {
    client = s;
    s.on('data', (d) => {
      if (d.toString().includes('track-devices')) {
        s.write('OKAY' + frame('SER1  device model:RMX3834\n'));
      }
    });
  });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));

  // Mock confirmUsbGoneFn lança erro (consulta Windows falha)
  const m = createMonitor({ port: server.address().port, start: async () => {}, grace: 200, confirmUsbGoneFn: async () => { throw new Error('WMI failed'); }, checkInterval: 50 }).start();
  await wait(300);
  assert.strictEqual(m.snapshot().devices[0].state, 'device');

  client.write(frame(''));
  await wait(500);

  const snap = m.snapshot();
  // Deve estar como "reconectando" (não conseguiu confirmar saída)
  assert.strictEqual(snap.devices[0].state, 'reconectando');
  // NÃO deve ter logado "saiu"
  const saiuEvents = snap.events.filter(e => e.type === 'saiu');
  assert.strictEqual(saiuEvents.length, 0);
  // Deve ter logado "desconectado-adb"
  const desconectadoEvents = snap.events.filter(e => e.type === 'desconectado-adb');
  assert.ok(desconectadoEvents.length > 0, 'Deve registrar "desconectado-adb" quando consulta falha');

  m.stop();
  server.close();
});