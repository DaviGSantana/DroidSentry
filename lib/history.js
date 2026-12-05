import fs from 'node:fs';
import path from 'node:path';
import { SIGNALS } from './score.js';
import { dataFile } from './paths.js';

const RECENT_MS = 7 * 24 * 3600 * 1000;
const WATCHED = ['accessibility', 'admin', 'notifications']; // ganhar um destes depois de instalado chama atenção
const label = (id) => SIGNALS.find((s) => s.id === id).label;
const fileOf = (serial) => dataFile('historico', `${serial.replace(/[^A-Za-z0-9._-]/g, '_')}.json`);

export function load(serial) {
  try { return JSON.parse(fs.readFileSync(fileOf(serial), 'utf8')); }
  catch (e) {
    if (e.code === 'ENOENT') return { last: null, apps: {}, events: [] };
    throw new Error(`Histórico ilegível em ${fileOf(serial)}. Mova o arquivo e verifique de novo.`);
  }
}

/** Compara com a verificação anterior. unchecked = sinais que falharam agora e não podem virar "mudança". */
export function diff(history, apps, unchecked, now) {
  const events = [], next = {};
  for (const a of apps) {
    const old = history.apps[a.pkg];
    const signals = { ...a.signals };
    if (a.disabled && old) signals.hidden = old.signals.hidden;
    for (const id of unchecked) signals[id] = old?.signals[id] ?? null;
    next[a.pkg] = { signals, updated: a.lastUpdate ?? null };
    if (!history.last) continue;
    const ev = (type, text, extra) => events.push({ type, pkg: a.pkg, text, at: now, since: history.last, ...extra });
    if (!old) { ev('novo', 'App novo desde a verificação anterior'); continue; }
    for (const s of SIGNALS) {
      if (old.signals[s.id] === false && signals[s.id] === true) ev('ganhou', `Passou a ter: ${s.label}`, { signal: s.id });
      if (old.signals[s.id] === true && signals[s.id] === false) ev('perdeu', `Deixou de ter: ${s.label}`, { signal: s.id });
    }
    if (old.updated && a.lastUpdate && old.updated !== a.lastUpdate) ev('atualizado', 'App atualizado');
  }
  if (history.last) {
    const present = new Set(apps.map((a) => a.pkg));
    for (const pkg of Object.keys(history.apps).filter((p) => !present.has(p))) {
      events.push({ type: 'removido', pkg, text: 'App não está mais instalado', at: now, since: history.last });
    }
  }
  return { last: now, apps: next, events: [...history.events, ...events].slice(-1000) };
}

export function save(serial, history) {
  fs.mkdirSync(path.dirname(fileOf(serial)), { recursive: true });
  fs.writeFileSync(fileOf(serial), JSON.stringify(history));
}

/** Achados de contexto: capacidade sensível ganha há pouco, ainda ativa */
export function recentGains(history, app, now) {
  return history.events
    .filter((e) => e.pkg === app.pkg && e.type === 'ganhou' && WATCHED.includes(e.signal) && app.signals[e.signal] && new Date(now) - new Date(e.at) < RECENT_MS)
    .map((e) => ({
      kind: 'Mudança recente',
      detail: `${label(e.signal)}: ativado entre ${new Date(e.since).toLocaleString('pt-BR')} e ${new Date(e.at).toLocaleString('pt-BR')}${app.firstInstall ? `; app instalado em ${app.firstInstall.slice(0, 10).split('-').reverse().join('/')}` : ''}`,
      points: 20,
      confirmed: false,
    }));
}

const GENERIC = /(system|sync|update|service|device\.?health|wifi|settings|security)/i;

/** App do usuário, de fora de loja ou sem ícone, com nome que imita componente do sistema */
export function disguise(app) {
  if (!(app.signals.sideload || app.signals.hidden)) return null;
  if (app.installer === 'com.android.vending' && app.pkg.startsWith('com.google.')) return null; // a Play reserva este prefixo
  const imitates = /^com\.(android|google)\./.test(app.pkg) || GENERIC.test(app.pkg);
  return imitates ? { kind: 'Disfarce', detail: 'Nome parecido com componente do sistema, mas foi instalado como app comum', points: 20, confirmed: false } : null;
}
