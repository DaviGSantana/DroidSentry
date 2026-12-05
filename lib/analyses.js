import fs from 'node:fs';
import path from 'node:path';
import { dataFile } from './paths.js';

// Resultado das análises de APK, para não sumir ao verificar de novo ou recarregar a página
const fileOf = (serial) => dataFile('analises', `${serial.replace(/[^A-Za-z0-9._-]/g, '_')}.json`);

export function load(serial) {
  try { return JSON.parse(fs.readFileSync(fileOf(serial), 'utf8')); }
  catch (e) {
    if (e.code === 'ENOENT') return {};
    throw new Error(`Análises salvas ilegíveis em ${fileOf(serial)}. Mova o arquivo e verifique de novo.`);
  }
}

export function save(serial, pkg, entry) {
  const all = { ...load(serial), [pkg]: entry };
  fs.mkdirSync(path.dirname(fileOf(serial)), { recursive: true });
  fs.writeFileSync(fileOf(serial), JSON.stringify(all));
}

/** Aplica ao app a análise salva, se for da mesma versão instalada */
export function apply(saved, app) {
  const s = saved[app.pkg];
  if (!s || s.updated !== (app.lastUpdate ?? null)) return { ...app, analyzed: false };
  return { ...app, analyzed: s.complete, incomplete: !s.complete, findings: [...app.findings, ...s.findings] };
}
