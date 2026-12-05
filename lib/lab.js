import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { dataFile } from './paths.js';

const root = () => dataFile('lab');
const ID_RE = /^[a-f0-9]{64}$/;
const KEEP = 15;

function python() {
  if (process.env.PYTHON) return process.env.PYTHON;
  const venv = path.join(process.cwd(), '.venv', ...(process.platform === 'win32' ? ['Scripts', 'python.exe'] : ['bin', 'python']));
  return fs.existsSync(venv) ? venv : process.platform === 'win32' ? 'python' : 'python3';
}

export function engine(args) {
  const script = path.join(process.cwd(), 'python', 'engine.py');
  return new Promise((resolve, reject) => {
    execFile(python(), ['-I', '-X', 'utf8', script, ...args], { timeout: 420000, maxBuffer: 64 * 1024 * 1024, windowsHide: true }, (err, out, stderr) => {
      if (!err) {
        try { return resolve(JSON.parse(out)); } catch { return reject(new Error('Resposta inválida do motor de análise')); }
      }
      if (err.code === 'ENOENT') return reject(new Error('Python não encontrado. Instale o Python 3.11+ e rode iniciar.bat de novo.'));
      if (err.killed) return reject(new Error('O motor de análise passou do tempo limite'));
      reject(new Error(stderr.trim().split('\n').pop() || err.message));
    });
  });
}

/** Caminhos dos APKs guardados para um id */
export function files(id) {
  if (!ID_RE.test(id || '')) throw new Error('Análise inválida');
  const dir = path.join(root(), id);
  if (!fs.existsSync(dir)) throw new Error('Os APKs desta análise já saíram do cache. Analise de novo.');
  return fs.readdirSync(dir).filter((f) => f.endsWith('.apk')).sort((a, b) => (b === 'base.apk') - (a === 'base.apk') || a.localeCompare(b)).map((f) => path.join(dir, f));
}

/** Guarda os APKs (identificados pelo hash do principal) para permitir o disassembler depois */
export function keep(id, sources) {
  const dir = path.join(root(), id);
  fs.mkdirSync(dir, { recursive: true });
  sources.forEach((s) => fs.copyFileSync(s, path.join(dir, path.basename(s).endsWith('.apk') ? path.basename(s) : `${path.basename(s)}.apk`)));
  const now = new Date();
  fs.utimesSync(dir, now, now);
  const old = fs.readdirSync(root()).filter((d) => ID_RE.test(d))
    .map((d) => ({ d, t: fs.statSync(path.join(root(), d)).mtimeMs })).sort((a, b) => b.t - a.t).slice(KEEP);
  old.forEach(({ d }) => fs.rmSync(path.join(root(), d), { recursive: true, force: true }));
}

/** O que mudou desde a última versão analisada deste pacote */
export function versionDiff(id, report) {
  const pkg = report.manifest?.package;
  if (!pkg || !/^[\w.]+$/.test(pkg)) return null;
  const file = path.join(root(), 'historico', `${pkg}.json`);
  const now = {
    id, version: report.manifest.version, permissions: report.manifest.permissions,
    behaviors: report.apis.map((a) => a.label), chains: report.chains.map((c) => c.title), hidden: report.concealment,
    complete: !report.stats.truncated, at: new Date().toISOString(),
  };
  let saved = null;
  try { saved = JSON.parse(fs.readFileSync(file, 'utf8')); } catch { /* primeira análise */ }
  // reanalisar o mesmo APK não pode apagar a comparação com a versão anterior
  const previous = saved?.current.id === id ? saved.previous : saved?.current ?? null;
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, JSON.stringify({ current: now, previous }));
  if (!previous || !previous.complete || !now.complete) return null;
  const added = (k) => now[k].filter((x) => !previous[k].includes(x));
  return { from: previous.version, to: now.version, at: previous.at, permissions: added('permissions'), behaviors: added('behaviors'), chains: added('chains'), hidden: added('hidden') };
}

export function labFindings(report) {
  const out = report.chains.slice(0, 2).map((c) => ({ kind: 'Comportamento', detail: c.title, points: 25, confirmed: false }));
  for (const c of report.concealment) {
    if (c.startsWith('Código executável escondido')) out.push({ kind: 'Ocultação', detail: c, points: 15, confirmed: false });
  }
  const p = report.protection;
  if (p) {
    if (p.verdict === 'empacotado') out.push({ kind: 'Empacotador', detail: p.vendors.length ? `Código protegido por ${p.vendors.join(', ')}` : p.reasons.at(-1), points: 25, confirmed: false });
    if (p.verdict === 'cifrado') out.push({ kind: 'Crypter', detail: 'Código real ausente do DEX e carga cifrada ou escondida no APK', points: 40, confirmed: false });
    for (const x of p.payloads.slice(0, 3)) out.push({ kind: 'Carga oculta', detail: x, points: x.includes('XOR') ? 35 : 10, confirmed: false });
    for (const x of p.anomalies.slice(0, 2)) out.push({ kind: 'Antianálise', detail: x, points: 25, confirmed: false });
  }
  for (const y of report.yara) out.push({ kind: 'YARA', detail: `${y.rule}: ${y.description || 'regra própria'}`, points: Math.min(40, y.points), confirmed: false });
  return out;
}
