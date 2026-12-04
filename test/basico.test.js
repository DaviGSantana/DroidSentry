import test from 'node:test';
import assert from 'node:assert';
import { parseProcNet, parseAdmins, parsePackages } from '../lib/parse.js';
import { score } from '../lib/score.js';

test('lê endereço little-endian de /proc/net/tcp', () => {
  const [c] = parseProcNet('   0: 0100A8C0:9999 0101FA8E:01BB 01 0:0 0:0 0 10201 0 1');
  assert.deepStrictEqual([c.ip, c.port, c.uid], ['142.250.1.1', 443, 10201]);
});
test('lê IPv4 mapeado em IPv6', () => {
  const [c] = parseProcNet('   0: 00000000000000000000000000000000:9999 0000000000000000FFFF00000101FA8E:01BB 01 0:0 0:0 0 10201 0 1');
  assert.strictEqual(c.ip, '142.250.1.1');
});
test('lê administradores e instalador', () => {
  assert.ok(parseAdmins('  Enabled Device Admins (User 0):\n    com.a.b/.Admin:\n      uid=1\n  x=1').has('com.a.b'));
  assert.strictEqual(parsePackages('package:com.a.b  installer=null uid:10001')[0].uid, 10001);
});
test('heurística nunca confirma; indicador forte confirma', () => {
  const tudo = { accessibility: true, admin: true, overlay: true, sms: true, hidden: true, sideload: true };
  assert.strictEqual(score(tudo).level, 'alto');
  assert.strictEqual(score({}, [{ points: 100, confirmed: true }]).level, 'confirmado');
});

test('quarentena cifra e devolve o mesmo arquivo', async () => {
  const fs = await import('node:fs'), os = await import('node:os'), path = await import('node:path');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsq-')), old = process.cwd();
  process.chdir(dir);
  try {
    const q = await import('../lib/quarantine.js');
    fs.writeFileSync('a.apk', 'conteudo de teste');
    const id = q.store(['a.apk'], { pkg: 'com.a.b' });
    assert.ok(!fs.readFileSync(path.join('data', 'quarentena', id, '0.quar')).includes('conteudo'));
    assert.strictEqual(fs.readFileSync(q.extract(id, dir)[0], 'utf8'), 'conteudo de teste');
    assert.throws(() => q.get('../..'));
    q.remove(id);
    assert.strictEqual(q.list().length, 0);
  } finally { process.chdir(old); fs.rmSync(dir, { recursive: true, force: true }); }
});

test('detecta capacidade ganha entre verificações e ignora sinal não verificado', async () => {
  const h = await import('../lib/history.js');
  const app = (signals) => ({ pkg: 'com.a.b', signals, firstInstall: '2024-01-02 03:04:05' });
  const t1 = '2026-12-01T10:00:00.000Z', t2 = '2026-12-02T10:00:00.000Z';
  const a = h.diff({ last: null, apps: {}, events: [] }, [app({ accessibility: false })], new Set(), t1);
  assert.strictEqual(a.events.length, 0);
  const falhou = h.diff(a, [app({ accessibility: false, admin: false })], new Set(['accessibility']), t2);
  assert.strictEqual(falhou.apps['com.a.b'].signals.accessibility, false);
  const b = h.diff(a, [app({ accessibility: true })], new Set(), t2);
  assert.strictEqual(b.events[0].type, 'ganhou');
  assert.strictEqual(h.recentGains(b, app({ accessibility: true }), t2).length, 1);
});

test('lê registros de intrusão com ns, ms e IP com barra', async () => {
  const { parseIntrusionLogs } = await import('../lib/intrusion.js');
  const { zipSync, strToU8 } = await import('fflate');
  const lines = [
    '{"security_event":{"event_id":17,"event_time":1700000000000000000,"package_installed":{"package_name":"com.a.b"}}}',
    '{"dns_event":{"event_time":1700000000000,"package_name":"com.a.b","hostname":"x.ruim.example"}}',
    '{"connect_event":{"event_time":1700000000000,"package_name":"com.a.b","port":443,"ip_address":"/192.0.2.1"}}',
    'lixo',
  ].join('\n');
  const db = { domains: new Map([['ruim.example', 'T']]), ips: new Map([['192.0.2.1', 'T']]) };
  const r = parseIntrusionLogs([{ name: 'a.zip', bytes: zipSync({ 'l.txt': strToU8(lines) }) }], db);
  assert.deepStrictEqual(r.events.map((e) => e.type), ['instalado', 'ameaca', 'ameaca']);
  assert.strictEqual(r.events[0].at, '2023-11-14T22:13:20.000Z');
  assert.strictEqual(r.count.ignoradas, 1);
});

test('achados do laboratório nunca confirmam sozinhos', async () => {
  const { labFindings } = await import('../lib/lab.js');
  const f = labFindings({ chains: [{ title: 'a' }, { title: 'b' }, { title: 'c' }], concealment: ['Código executável escondido em x'], yara: [{ rule: 'r', points: 900 }] });
  assert.strictEqual(f.length, 4);
  assert.ok(f.every((x) => !x.confirmed && x.points <= 40));
});

test('análise salva vale só para a mesma versão do app', async () => {
  const { apply } = await import('../lib/analyses.js');
  const saved = { 'com.a.b': { updated: 'x', complete: true, findings: [{ kind: 'Hash', points: 100, confirmed: true }] } };
  assert.strictEqual(apply(saved, { pkg: 'com.a.b', lastUpdate: 'x', findings: [] }).findings.length, 1);
  assert.strictEqual(apply(saved, { pkg: 'com.a.b', lastUpdate: 'y', findings: [] }).analyzed, false);
});

test('diagnóstico distingue cabo, driver e autorização', async () => {
  const { conclude } = await import('../lib/diagnose.js');
  assert.match(conclude([], []).title, /não detectou nenhum celular/);
  assert.match(conclude([], [{ vid: '04E8', adb: true, code: 28 }]).title, /Falta o driver/);
  assert.match(conclude([], [{ vid: '04E8', adb: false, code: 0 }]).title, /sem a interface de depuração/);
  assert.match(conclude([{ state: 'unauthorized' }], null).title, /autorização/);
});
