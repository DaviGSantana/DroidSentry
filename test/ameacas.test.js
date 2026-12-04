import test from 'node:test';
import assert from 'node:assert';
import net from 'node:net';
import { createMonitor } from '../lib/monitor.js';
import { parseProcNet, parseForeground, owner } from '../lib/parse.js';
import { adwareFindings, trust, CAP } from '../lib/adware.js';
import { score } from '../lib/score.js';
import { disguise } from '../lib/history.js';
import { createSession, adNetwork, evidenceFrom } from '../lib/hunt.js';
import { enrich, cymruName } from '../lib/intel.js';
import { audit } from '../lib/audit.js';
import { loadIocs } from '../lib/ioc.js';

const wait = (ms) => new Promise((ok) => setTimeout(ok, ms));
const frame = (s) => `${s.length.toString(16).padStart(4, '0')}${s}`;

test('monitor: queda curta não derruba, longa sim, e o servidor nunca é morto', async () => {
  let client;
  const requests = [];
  const server = net.createServer((s) => { client = s; s.on('data', (d) => { requests.push(d.toString()); s.write('OKAY' + frame('SER1  device model:RMX3834\n')); }); });
  await new Promise((ok) => server.listen(0, '127.0.0.1', ok));
  let starts = 0;
  // Mock confirmUsbGone para testes - retorna true para simular USB desconectado
  // checkInterval curto para o teste não esperar 5s
  const m = createMonitor({ port: server.address().port, start: async () => { starts++; }, grace: 150, confirmUsbGoneFn: async () => true, checkInterval: 50 }).start();
  await wait(80);
  assert.deepStrictEqual(m.snapshot().devices.map((d) => [d.serial, d.state, d.model]), [['SER1', 'device', 'RMX3834']]);
  assert.strictEqual(requests[0], frame('host:track-devices-l'));
  client.write(frame(''));
  await wait(40);
  assert.strictEqual(m.snapshot().devices[0].state, 'reconectando');
  client.write(frame('SER1  device model:RMX3834\n').slice(0, 3)); // quadro partido
  client.write(frame('SER1  device model:RMX3834\n').slice(3));
  await wait(40);
  assert.strictEqual(m.snapshot().devices[0].state, 'device');
  // Queda curta (< grace) aparece no registro (ausente) e no contador de quedas,
  // mas NÃO derruba o aparelho (não loga "saiu", não remove da lista)
  assert.strictEqual(m.snapshot().drops, 1);
  const shortDropEvents = m.snapshot().events.filter(e => e.type === 'ausente');
  assert.strictEqual(shortDropEvents.length, 1, 'Deve registrar "ausente" para queda curta');
  const saiuEvents = m.snapshot().events.filter(e => e.type === 'saiu');
  assert.strictEqual(saiuEvents.length, 0, 'Não deve registrar "saiu" para queda curta');
  client.write(frame(''));
  await wait(220);
  assert.strictEqual(m.snapshot().devices.length, 0);
  assert.strictEqual(starts, 0);
  m.stop(); client.destroy(); server.close();
});

const app = (pkg, granted, day = '2026-12-01', installer = 'com.android.vending', signals = {}) => ({ pkg, granted, installer, signals, firstInstall: `${day} 10:00:00` });
const AD = 'ACCESS_ADSERVICES_AD_ID';

test('adware: leva, limpador e repetidos pontuam; grandes e Google não', () => {
  const apps = [
    app('com.procleaner.clean', [AD, 'RECEIVE_BOOT_COMPLETED', 'FOREGROUND_SERVICE_SPECIAL_USE', 'REQUEST_DELETE_PACKAGES']),
    app('com.pdfviewer.a', [AD, 'USE_FULL_SCREEN_INTENT']), app('com.gamma.pdf', [AD]), app('com.jogo.x', [AD], '2026-12-02'),
    app('com.facebook.katana', [AD, 'USE_FULL_SCREEN_INTENT']), app('com.antigo.jogo', [AD], '2025-01-01'),
  ];
  const f = adwareFindings(apps);
  assert.ok(score({}, f.get('com.procleaner.clean')).score >= 25);
  assert.ok(f.get('com.procleaner.clean').reduce((s, x) => s + x.points, 0) <= CAP);
  assert.strictEqual(score({}, f.get('com.procleaner.clean')).level, 'atencao');
  assert.ok(f.get('com.gamma.pdf').some((x) => x.detail.includes('leitor de PDF')));
  assert.strictEqual(f.get('com.facebook.katana'), undefined);
  assert.deepStrictEqual(f.get('com.antigo.jogo'), []);
  const google = { pkg: 'com.google.android.safetycore', installer: 'com.android.vending', signals: { hidden: true } };
  assert.ok(trust(google));
  assert.strictEqual(disguise(google), null);
  assert.strictEqual(score(google.signals, [], trust(google)).score, 0);
  assert.strictEqual(trust({ ...google, signals: { accessibility: true } }), null);
  assert.strictEqual(trust({ ...google, installer: 'null' }), null);
});

const line = (local, uid, st = '01', ip = '0101FA8E', port = '24A1') => `   0: 0100A8C0:${local} ${ip}:${port} ${st} 0:0 0:0 0 ${uid} 0 1`;

test('socket encerrado não é atribuído a ninguém', () => {
  const [c] = parseProcNet(line('9999', 0, '09'));
  assert.strictEqual(c.state, 'LAST_ACK');
  assert.match(owner(c, new Map([[0, ['x']]])), /não informado/);
});

test('caçada: atribui dono, acha baliza e anúncio sobre outro app', () => {
  const s = createSession({ serial: 'S', byUid: new Map([[10001, ['com.mau.app']]]), launcher: 'com.launcher', db: { ips: new Map(), rep: { ips: new Map([['142.250.1.1', 'lista X']]) } } });
  let t = 1_700_000_000_000;
  for (let i = 0; i < 8; i++, t += 10000) s.addConnections(parseProcNet(line((4000 + i).toString(16), 10001)), t);
  s.addConnections(parseProcNet(line('9999', 0, '09')), t);
  const fg = (txt) => s.addScreen(parseForeground(`  topResumedActivity=ActivityRecord{1 u0 ${txt} t1}`), t += 1000);
  fg('com.banco/.Main');
  fg('com.mau.app/com.google.android.gms.ads.AdActivity');
  fg('com.launcher/.Home');
  fg('com.jogo/.Main');
  fg('com.jogo/com.applovin.adview.AppLovinFullscreenActivity');
  const r = s.summary();
  assert.deepStrictEqual(r.destinations[0].apps, ['com.mau.app']);
  assert.strictEqual(r.destinations[0].beacon, 10);
  assert.ok(r.destinations[0].flags.some((f) => f.includes('Porta incomum (9377)')));
  assert.deepStrictEqual(r.ads.map((a) => a.where), ['sobre outro app', 'dentro do app']);
  const ev = evidenceFrom(r);
  assert.strictEqual(ev['com.mau.app'].length, 2);
  assert.strictEqual(ev['com.jogo'], undefined);
  assert.strictEqual(evidenceFrom(r, ev)['com.mau.app'].length, 2);
  assert.strictEqual(adNetwork('com.x.MainActivity'), null);
});

test('infraestrutura: consulta Cymru e não consulta rede local', async () => {
  assert.strictEqual(cymruName('1.2.3.4'), '4.3.2.1.origin.asn.cymru.com');
  assert.ok(cymruName('2001:db8::1').startsWith('1.0.0.0.'));
  const asked = [];
  const dns = { reverse: async () => ['h.example'], resolveTxt: async (n) => { asked.push(n); return n.startsWith('AS') ? [['64500 | ZZ | x | d | EXEMPLO-NET']] : [['64500 | 8.8.8.0/24 | ZZ | arin | d']]; } };
  const r = await enrich(['8.8.8.8', '192.168.0.1', 'nao-e-ip'], dns);
  const pub = r.results.find((x) => x.ip === '8.8.8.8');
  assert.deepStrictEqual([pub.asn, pub.owner, pub.host], ['64500', 'EXEMPLO-NET', 'h.example']);
  assert.strictEqual(r.results.length, 2);
  assert.ok(!asked.some((n) => n.includes('168.192')));
});

test('campanhas incluídas entram nas bases', () => {
  const db = loadIocs();
  assert.strictEqual(db.campaign.get('com.android.system.lite'), 'Midnight Mimosa');
  assert.ok(!db.campaign.has('com.android.settings'));
});

test('auditoria: falha vira "não verificado", nunca "ok"', async () => {
  const old = process.env.ADB_PATH;
  process.env.ADB_PATH = '/nao/existe';
  try {
    const r = await audit('SER1');
    assert.ok(r.checks.every((c) => c.status === 'erro'));
    assert.strictEqual(r.index, null);
  } finally { if (old === undefined) delete process.env.ADB_PATH; else process.env.ADB_PATH = old; }
});
