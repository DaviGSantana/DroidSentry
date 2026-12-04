import fs from 'node:fs';
import path from 'node:path';

const dir = () => path.join(process.cwd(), 'iocs');
const KEYS = ['packages', 'certs', 'hashes', 'domains', 'ips'];

function lines(file) {
  try {
    return fs.readFileSync(path.join(dir(), file), 'utf8').split('\n').map((l) => l.split('#')[0].trim().toLowerCase()).filter(Boolean);
  } catch { return []; }
}

const json = (file) => { try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return null; } };
const stamp = (file) => { try { return fs.statSync(file).mtimeMs; } catch { return 0; } };
let cache = null;

/**
 * Cada base é um mapa indicador -> nome da ameaça.
 * Os mapas principais confirmam ou pesam muito (stalkerware, campanhas, listas próprias).
 * "rep" são listas de reputação (indício) e "ads" domínios de publicidade (contexto).
 */
export function loadIocs() {
  const files = [path.join(dir(), 'stalkerware.json'), path.join(dir(), 'feeds.json'), path.join(process.cwd(), 'rules', 'campanhas.json'), ...KEYS.map((k) => path.join(dir(), `${k}.txt`))];
  const key = files.map((f) => `${f}:${stamp(f)}`).join();
  if (cache?.key === key) return cache.db;

  const db = { packages: new Map(), certs: new Map(), hashes: new Map(), domains: new Map(), ips: new Map(), md5: new Map(), campaign: new Map(), rep: { domains: new Map(), ips: new Map() }, ads: new Set() };
  const stalker = json(files[0]);
  for (const k of KEYS) for (const [v, name] of stalker?.[k] ?? []) db[k].set(v.toLowerCase(), name);
  for (const c of json(files[2]) ?? []) {
    for (const p of c.packages) { db.campaign.set(p, c.name); db.packages.set(p, c.name); }
    for (const d of c.domains) db.domains.set(d, c.name);
    for (const ip of c.ips) db.ips.set(ip, c.name);
    for (const h of c.md5) db.md5.set(h, c.name);
  }
  for (const k of KEYS) for (const v of lines(`${k}.txt`)) db[k].set(v, 'lista própria');
  for (const f of json(files[1])?.feeds ?? []) {
    for (const v of f.values ?? []) {
      if (f.kind === 'ads') db.ads.add(v);
      else db.rep[f.kind === 'ip' ? 'ips' : 'domains'].set(v, f.name);
    }
  }
  cache = { key, db };
  return db;
}

export function feedOk() {
  return (json(path.join(dir(), 'stalkerware.json'))?.hashes?.length ?? 0) > 0;
}

export function feedStatus() {
  const f = json(path.join(dir(), 'feeds.json'));
  return { updated: f?.updated ?? null, feeds: (f?.feeds ?? []).map((x) => ({ name: x.name, kind: x.kind, count: x.values.length, error: x.error ?? null, updated: x.updated })) };
}

export const iocCount = (db) => KEYS.reduce((n, k) => n + db[k].size, 0) + db.rep.domains.size + db.rep.ips.size + db.ads.size;

function walk(map, host) {
  const parts = host.toLowerCase().split('.');
  for (let i = 0; i < parts.length - 1; i++) {
    const d = parts.slice(i).join('.');
    if (map.has(d)) return d;
  }
  return null;
}

export function matchDomain(db, host) {
  const d = walk(db.domains, host);
  return d ? { domain: d, name: db.domains.get(d) } : null;
}

export function matchReputation(db, host) {
  const d = db.rep && walk(db.rep.domains, host);
  return d ? { domain: d, name: db.rep.domains.get(d) } : null;
}

export const matchAd = (db, host) => (db.ads ? walk(db.ads, host) : null);

export const ipThreat = (db, ip) => {
  if (db.ips.has(ip)) return { name: db.ips.get(ip), strong: true };
  const rep = db.rep?.ips.get(ip);
  return rep ? { name: rep, strong: false } : null;
};
