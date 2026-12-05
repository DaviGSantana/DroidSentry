// Caçada ao vivo: amostra conexões e a tela em primeiro plano várias vezes por minuto,
// para atribuir cada destino a um app enquanto o socket ainda tem dono.
// Também integra pacotes do PCAPdroid para ver TODO o tráfego (incluindo UDP/DNS).
import fs from 'node:fs';
import path from 'node:path';
import { shell, SERIAL_RE } from './adb.js';
import * as P from './parse.js';
import { loadIocs, ipThreat } from './ioc.js';
import { parsePcapPacket, DLT_EN10MB } from './pcapdroid.js';
import { dataFile } from './paths.js';

const AD_ACTIVITY = [
  [/com\.google\.android\.gms\.ads\./, 'Google AdMob'], [/com\.applovin\./, 'AppLovin'], [/com\.bytedance\.sdk\.openadsdk|com\.pgl\.|com\.pangle/, 'Pangle'],
  [/com\.mbridge\.|com\.mintegral\./, 'Mintegral'], [/com\.unity3d\.(ads|services\.ads)/, 'Unity Ads'], [/com\.vungle\./, 'Vungle'], [/com\.ironsource\./, 'ironSource'],
  [/com\.facebook\.ads\./, 'Meta Audience Network'], [/com\.inmobi\./, 'InMobi'], [/sg\.bigo\.ads/, 'BIGO Ads'], [/com\.kwad\.|com\.kwai\.network/, 'Kwai'],
  [/com\.fyber\.|com\.chartboost\.|com\.tapjoy\.|com\.smaato\.|com\.yandex\.mobile\.ads|com\.my\.target\./, 'outra rede de anúncios'],
];
export const adNetwork = (activity) => AD_ACTIVITY.find(([re]) => re.test(activity))?.[1] ?? null;

const USUAL = new Set([53, 80, 123, 443, 853, 5222, 5223, 5228, 5229, 5230]);
const SOCKETS = ['cat', '/proc/net/tcp', '/proc/net/tcp6', '/proc/net/udp', '/proc/net/udp6'];

export function createSession({ serial, byUid, launcher = null, db = loadIocs() }) {
  const dest = new Map(), screens = [], ads = [];
  let samples = 0, gaps = 0, previousApp = null, lastScreen = '';

  function addConnections(conns, now) {
    samples += 1;
    for (const c of conns) {
      if (c.state === 'LISTEN' || c.state === 'SYN_RECV') continue;
      const key = `${c.ip}|${c.port}`;
      let d = dest.get(key);
      if (!d) { d = { ip: c.ip, port: c.port, apps: new Set(), states: new Set(), sockets: new Set(), starts: [], first: now, last: now, seen: 0 }; dest.set(key, d); }
      d.last = now; d.seen += 1; d.states.add(c.state);
      if (!(c.uid === 0 && P.CLOSING.has(c.state))) d.apps.add(P.owner(c, byUid));
      const socket = `${c.local}`;
      if (!d.sockets.has(socket)) { d.sockets.add(socket); if (samples > 1) d.starts.push(now); }
    }
  }

  /** Adiciona pacotes vindos do PCAPdroid (parseados pelo pcapdroid.js) */
  function addPcapPackets(packets, now) {
    samples += 1;
    for (const p of packets) {
      // p: {srcPort, dstPort, proto, ipSrc, ipDst, timestamp}
      // Criar entrada para ipSrc (origem no celular) e ipDst (destino remoto)
      for (const [ip, port, dir] of [[p.ipSrc, p.srcPort, 'out'], [p.ipDst, p.dstPort, 'in']]) {
        if (ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) continue; // ignora LAN/localhost
        const key = `${ip}|${port}`;
        let d = dest.get(key);
        if (!d) { d = { ip, port, apps: new Set(), states: new Set(), sockets: new Set(), starts: [], first: now, last: now, seen: 0 }; dest.set(key, d); }
        d.last = now; d.seen += 1; d.states.add(dir);
        // Sem UID no PCAP, mas podemos inferir app pelo socket se tivermos o byUid
        if (samples > 1) d.starts.push(now);
      }
    }
  }

  function addScreen(fg, now) {
    if (!fg) return;
    const key = `${fg.pkg}/${fg.activity}`;
    const network = adNetwork(fg.activity);
    if (key !== lastScreen) {
      lastScreen = key;
      screens.push({ at: now, ...fg, network });
      if (screens.length > 300) screens.shift();
      if (network) {
        const where = !previousApp || previousApp === fg.pkg ? 'dentro do app' : previousApp === launcher ? 'logo após a tela inicial' : 'sobre outro app';
        ads.push({ at: now, pkg: fg.pkg, activity: fg.activity, network, previous: previousApp, where });
      }
    }
    if (!network) previousApp = fg.pkg;
  }

  /** Intervalos quase iguais entre conexões novas = comportamento de baliza (C2, telemetria ou sincronização) */
  function beacon(starts) {
    if (starts.length < 5) return null;
    const gapsMs = starts.slice(1).map((t, i) => t - starts[i]).filter((g) => g > 0);
    if (gapsMs.length < 4) return null;
    const mean = gapsMs.reduce((a, b) => a + b, 0) / gapsMs.length;
    const cv = Math.sqrt(gapsMs.reduce((s, g) => s + (g - mean) ** 2, 0) / gapsMs.length) / mean;
    return mean >= 5000 && cv < 0.2 ? Math.round(mean / 1000) : null;
  }

  function summary() {
    const destinations = [...dest.values()].map((d) => {
      const threat = ipThreat(db, d.ip);
      const every = beacon(d.starts);
      const flags = [];
      if (threat) flags.push(`${threat.strong ? 'Indicador' : 'Reputação ruim'}: ${threat.name}`);
      if (!USUAL.has(d.port)) flags.push(`Porta incomum (${d.port})`);
      if (every) flags.push(`Conexões a cada ~${every}s`);
      return {
        ip: d.ip, port: d.port, apps: [...d.apps], states: [...d.states], connections: d.sockets.size, seen: d.seen,
        first: new Date(d.first).toISOString(), last: new Date(d.last).toISOString(), threat, beacon: every, flags,
        weight: (threat?.strong ? 100 : threat ? 60 : 0) + (every ? 20 : 0) + (USUAL.has(d.port) ? 0 : 10),
      };
    }).sort((a, b) => b.weight - a.weight || b.connections - a.connections);
    return { samples, gaps, destinations, screens: screens.slice(-60).reverse().map((s) => ({ ...s, at: new Date(s.at).toISOString() })), ads: ads.map((a) => ({ ...a, at: new Date(a.at).toISOString() })) };
  }

  return { serial, addConnections, addScreen, addPcapPackets, miss: () => { gaps += 1; }, summary };
}

const dir = () => dataFile('cacadas');
const safe = (s) => s.replace(/[^A-Za-z0-9._-]/g, '_');
const evidenceFile = (serial) => path.join(dir(), `${safe(serial)}.evidencias.json`);

export function loadEvidence(serial) {
  try { return JSON.parse(fs.readFileSync(evidenceFile(serial), 'utf8')); } catch { return {}; }
}

/** O que a caçada viu vira achado nos apps nas próximas verificações */
export function evidenceFrom(summary, previous = {}) {
  const out = structuredClone(previous);
  const add = (pkg, f) => {
    out[pkg] ??= [];
    if (!out[pkg].some((x) => x.detail === f.detail)) out[pkg].push(f);
  };
  for (const a of summary.ads) {
    if (a.where === 'sobre outro app') add(a.pkg, { kind: 'Anúncio capturado', detail: `Abriu anúncio (${a.network}) por cima de outro app`, points: 40, confirmed: false });
    else if (a.where === 'logo após a tela inicial') add(a.pkg, { kind: 'Anúncio capturado', detail: `Abriu anúncio (${a.network}) logo após a tela inicial; confira se foi você que abriu o app`, points: 15, confirmed: false });
  }
  for (const d of summary.destinations.filter((x) => x.threat)) {
    for (const name of d.apps.flatMap((x) => x.split(', ')).filter((x) => /^[A-Za-z]\w*(\.\w+)+$/.test(x))) {
      add(name, { kind: 'Conexão', detail: `Conectou a ${d.ip} (${d.threat.name})`, points: d.threat.strong ? 60 : 30, confirmed: false });
    }
  }
  return out;
}

export const state = () => (globalThis.__dsHunt ??= { current: null });

function persist(run) {
  const summary = run.session.summary();
  fs.mkdirSync(dir(), { recursive: true });
  fs.writeFileSync(path.join(dir(), `${safe(run.session.serial)}-${run.startedAt.replace(/[:.]/g, '-')}.json`), JSON.stringify({ startedAt: run.startedAt, endedAt: new Date().toISOString(), ...summary }, null, 2));
  fs.writeFileSync(evidenceFile(run.session.serial), JSON.stringify(evidenceFrom(summary, loadEvidence(run.session.serial))));
}

async function loop(run) {
  const serial = run.session.serial;
  while (run.running && Date.now() < run.until) {
    const now = Date.now();
    try {
      // a tela é lida em toda volta; os sockets, alternando, para pesar pouco no celular
      run.session.addScreen(P.parseForeground(await shell(serial, ['dumpsys', 'activity', 'activities'], { timeout: 8000 })), Date.now());
      run.session.addConnections(P.parseProcNet(await shell(serial, SOCKETS, { timeout: 8000 })), Date.now());
      run.error = '';
    } catch (e) {
      run.session.miss();
      run.error = e.message.split('\n')[0];
    }
    await new Promise((ok) => setTimeout(ok, Math.max(200, 1500 - (Date.now() - now))));
  }
  run.running = false;
  try { persist(run); } catch (e) { run.error = `Não foi possível salvar a caçada: ${e.message}`; }
}

export function status() {
  const run = state().current;
  if (!run) return { running: false, serial: null };
  return { running: run.running, serial: run.session.serial, startedAt: run.startedAt, until: new Date(run.until).toISOString(), error: run.error, ...run.session.summary() };
}

export async function start(serial, minutes, allPackages) {
  if (!SERIAL_RE.test(serial)) throw new Error('Serial inválido');
  if (state().current?.running || state().starting) throw new Error('Já existe uma caçada em andamento');
  state().starting = true;
  try {
    const byUid = new Map();
    for (const a of await allPackages(serial)) byUid.set(a.uid, [...(byUid.get(a.uid) ?? []), a.pkg]);
    const home = await shell(serial, ['cmd', 'package', 'resolve-activity', '--brief', '-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.HOME']).catch(() => '');
    const launcher = /^([A-Za-z]\w*(?:\.\w+)+)\//m.exec(home)?.[1] ?? null;
    const limit = Math.min(60, Math.max(1, Number(minutes) || 5));
    const run = { session: createSession({ serial, byUid, launcher }), running: true, startedAt: new Date().toISOString(), until: Date.now() + limit * 60000, error: '' };
    state().current = run;
    loop(run);
  } finally { state().starting = false; }
  return status();
}

export function stop() {
  if (state().current) state().current.running = false;
  return status();
}
