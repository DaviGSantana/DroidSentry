// Baixa as bases públicas de ameaças. Cada fonte falha sozinha: o que não baixar mantém a cópia anterior.
import fs from 'node:fs';
import { parse } from 'yaml';

const get = async (url) => {
  const r = await fetch(url, { signal: AbortSignal.timeout(90000) });
  if (!r.ok) throw new Error(`HTTP ${r.status}`);
  return r.text();
};
fs.mkdirSync('iocs', { recursive: true });
const read = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch { return null; } };
let failures = 0;

// 1. Stalkerware (associação Echap)
try {
  const BASE = 'https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/';
  const db = { packages: [], certs: [], hashes: [], domains: [], ips: [] };
  const add = (k, list, name) => (list ?? []).forEach((v) => db[k].push([String(v), name]));
  for (const app of parse(await get(`${BASE}ioc.yaml`))) {
    add('packages', app.packages, app.name);
    add('certs', app.certificates, app.name);
    add('domains', [...(app.websites ?? []), ...(app.c2?.domains ?? [])], app.name);
    add('ips', app.c2?.ips, app.name);
  }
  for (const line of (await get(`${BASE}samples.csv`)).split('\n').slice(1)) {
    const cols = line.trim().split(',');
    if (/^[a-f0-9]{64}$/i.test(cols[0])) db.hashes.push([cols[0], cols.at(-1)]);
  }
  fs.writeFileSync('iocs/stalkerware.json', JSON.stringify(db));
  console.log(`Stalkerware (Echap): ${Object.values(db).reduce((n, l) => n + l.length, 0)} indicadores`);
} catch (e) { failures++; console.log(`Stalkerware (Echap): falhou (${e.message})`); }

// 2. Infraestrutura de ameaças e publicidade
const HAGEZI = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/';
const FEEDS = [
  { name: 'abuse.ch Feodo (C2 de botnets)', kind: 'ip', url: 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt' },
  { name: 'abuse.ch URLhaus (distribuição de malware)', kind: 'domain', url: 'https://urlhaus.abuse.ch/downloads/hostfile/' },
  { name: 'HaGeZi Threat Intelligence (IPs)', kind: 'ip', url: `${HAGEZI}ips/tif.txt` },
  { name: 'IPsum (IPs em 3 ou mais listas)', kind: 'ip', url: 'https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt' },
  { name: 'HaGeZi Threat Intelligence (domínios)', kind: 'domain', url: `${HAGEZI}wildcard/tif.mini-onlydomains.txt` },
  { name: 'HaGeZi Pop-up Ads', kind: 'ads', url: `${HAGEZI}wildcard/popupads-onlydomains.txt` },
];
const PRIVATE = /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/;

function values(text, kind) {
  const out = new Set();
  for (let line of text.split('\n')) {
    line = line.split('#')[0].trim().toLowerCase();
    if (!line) continue;
    const v = line.split(/\s+/).at(-1); // aceita formato "hosts"
    if (kind === 'ip' ? /^\d{1,3}(\.\d{1,3}){3}$/.test(v) && !PRIVATE.test(v) : /^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(v) && !/^[\d.]+$/.test(v)) out.add(v);
  }
  return [...out];
}

const old = new Map((read('iocs/feeds.json')?.feeds ?? []).map((f) => [f.name, f]));
const feeds = [];
for (const f of FEEDS) {
  try {
    const list = values(await get(f.url), f.kind);
    // lista vazia costuma ser página de erro: mantém a anterior
    if (!list.length) throw new Error('resposta sem indicadores');
    feeds.push({ name: f.name, kind: f.kind, values: list, updated: new Date().toISOString() });
    console.log(`${f.name}: ${list.length}`);
  } catch (e) {
    failures++;
    const prev = old.get(f.name);
    feeds.push({ name: f.name, kind: f.kind, values: prev?.values ?? [], updated: prev?.updated ?? null, error: e.message });
    console.log(`${f.name}: falhou (${e.message})`);
  }
}
fs.writeFileSync('iocs/feeds.json', JSON.stringify({ updated: new Date().toISOString(), feeds }));
if (failures === FEEDS.length + 1) process.exit(1);
