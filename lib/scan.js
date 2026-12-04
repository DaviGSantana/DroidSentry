import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { adb, shell, PKG_RE, SERIAL_RE } from './adb.js';
import * as P from './parse.js';
import { SIGNALS, STORES, score } from './score.js';
import { loadIocs, iocCount, matchDomain, matchReputation, matchAd, ipThreat, feedOk, feedStatus } from './ioc.js';
import { adwareFindings, trust } from './adware.js';
import { loadEvidence } from './hunt.js';
import * as lab from './lab.js';
import * as analyses from './analyses.js';
import * as history from './history.js';
import * as quarantine from './quarantine.js';
import { hash, md5, signingCerts, extractContent, networkStrings } from './apk.js';
import { monitor } from './monitor.js';

const STABLE_MS = 5000; // espera 5s de estado "device" estável
const MAX_RETRIES = 3;

/** Aguarda conexão estável (device por >= 5s) e executa fn com retry só para leitura */
export async function withStableConnection(serial, fn, { maxRetries = MAX_RETRIES, stableMs = STABLE_MS } = {}) {
  const mon = monitor();
  let lastError;
  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    // Espera estado estável
    let stableSince = 0;
    while (stableSince < stableMs) {
      const snap = mon.snapshot();
      const dev = snap.devices.find(d => d.serial === serial);
      if (dev && dev.state === 'device') {
        if (stableSince === 0) stableSince = Date.now();
        else if (Date.now() - stableSince >= stableMs) break;
      } else {
        stableSince = 0;
      }
      await new Promise(r => setTimeout(r, 500));
    }
    try {
      return await fn();
    } catch (e) {
      lastError = e;
      if (attempt < maxRetries) {
        await new Promise(r => setTimeout(r, 1000 * (attempt + 1))); // backoff
      }
    }
  }
  throw lastError;
}

export async function listDevices() {
  return P.parseDevices(await adb(['devices', '-l']));
}

async function deviceInfo(serial) {
  const out = await shell(serial, ['getprop']);
  const prop = (k) => new RegExp(`\\[${k.replace(/\./g, '\\.')}\\]: \\[(.*?)\\]`).exec(out)?.[1] || '?';
  const su = await shell(serial, ['which', 'su']).catch(() => '');
  return {
    serial,
    brand: prop('ro.product.manufacturer'),
    model: prop('ro.product.model'),
    android: prop('ro.build.version.release'),
    patch: prop('ro.build.version.security_patch'),
    bootloader: prop('ro.boot.verifiedbootstate'),
    root: Boolean(su.trim()),
  };
}

async function pool(items, size, fn) {
  const out = new Array(items.length);
  let next = 0;
  await Promise.all(Array.from({ length: size }, async () => {
    while (next < items.length) { const i = next++; out[i] = await fn(items[i]); }
  }));
  return out;
}

export async function connections(serial, apps) {
  const out = await shell(serial, ['cat', '/proc/net/tcp', '/proc/net/tcp6', '/proc/net/udp', '/proc/net/udp6']);
  const byUid = new Map();
  for (const a of apps) byUid.set(a.uid, [...(byUid.get(a.uid) ?? []), a.pkg]);
  const db = loadIocs();
  return P.parseProcNet(out).map((c) => {
    const t = ipThreat(db, c.ip);
    return { ...c, pkg: P.owner(c, byUid), threat: t?.name ?? null, strong: t?.strong ?? false };
  });
}

export async function allPackages(serial) {
  return P.parsePackages(await shell(serial, ['pm', 'list', 'packages', '-U', '--user', '0']));
}

export async function scanDevice(serial) {
  const warnings = [];
  const unchecked = new Set();
  // Uma verificação que falha precisa aparecer; senão "sem indícios" vira mentira.
  const check = async (id, name, args, parse) => {
    try { return parse(await withStableConnection(serial, () => shell(serial, args))); }
    catch (e) { unchecked.add(id); warnings.push(`Não foi possível verificar ${name}: ${e.message.split('\n')[0]}`); return new Set(); }
  };

  const device = await withStableConnection(serial, () => deviceInfo(serial));
  const third = P.parsePackages(await withStableConnection(serial, () => shell(serial, ['pm', 'list', 'packages', '-3', '-i', '-U', '--user', '0'])));
  const [accessibility, notifications, admin, overlay, installer, launcher] = await Promise.all([
    check('accessibility', 'acessibilidade', ['settings', 'get', 'secure', 'enabled_accessibility_services'], P.parseComponents),
    check('notifications', 'leitura de notificações', ['settings', 'get', 'secure', 'enabled_notification_listeners'], P.parseComponents),
    check('admin', 'administradores', ['dumpsys', 'device_policy'], P.parseAdmins),
    check('overlay', 'sobreposição', ['cmd', 'appops', 'query-op', 'SYSTEM_ALERT_WINDOW', 'allow'], P.parsePkgLines),
    check('installer', 'instalação de apps', ['cmd', 'appops', 'query-op', 'REQUEST_INSTALL_PACKAGES', 'allow'], P.parsePkgLines),
    check('hidden', 'ícones de apps', ['cmd', 'package', 'query-activities', '--brief', '-a', 'android.intent.action.MAIN', '-c', 'android.intent.category.LAUNCHER'], P.parseComponents),
  ]);

  if (!launcher.size && !unchecked.has('hidden')) {
    unchecked.add('hidden');
    warnings.push('Não foi possível verificar ícones de apps: o Android não devolveu nenhum.');
  }

  const disabled = await check('disabled', 'apps desativados', ['pm', 'list', 'packages', '-d', '--user', '0'],
    (out) => new Set(P.parsePackages(out).map((a) => a.pkg)));
  const saved = analyses.load(serial);
  const db = loadIocs();
  const apps = await pool(third.filter((a) => PKG_RE.test(a.pkg)), 4, async (a) => {
    const info = await withStableConnection(serial, () => shell(serial, ['dumpsys', 'package', a.pkg])).then(P.parseDumpsys).catch(() => {
      unchecked.add('sms');
      warnings.push(`Permissões não lidas: ${a.pkg}`);
      return { granted: [] };
    });
    const signals = {
      accessibility: accessibility.has(a.pkg),
      admin: admin.has(a.pkg),
      overlay: overlay.has(a.pkg),
      notifications: notifications.has(a.pkg),
      sms: info.granted.some((p) => /^(READ|RECEIVE|SEND)_SMS$/.test(p)),
      installer: installer.has(a.pkg),
      hidden: launcher.size > 0 && !launcher.has(a.pkg) && !disabled.has(a.pkg),
      sideload: !STORES.has(a.installer),
    };
    const findings = [];
    const name = db.packages.get(a.pkg.toLowerCase());
    // Nome de pacote pode ser imitado: pesa muito, mas não confirma sozinho.
    if (name) findings.push({ kind: 'Pacote', detail: `Nome de pacote listado como ${name}`, points: 70, confirmed: false });
    const fake = history.disguise({ pkg: a.pkg, signals });
    if (fake) findings.push(fake);
    const trusted = trust({ ...a, signals });
    return analyses.apply(saved, { ...a, ...info, signals, findings, trusted, disabled: disabled.has(a.pkg) });
  });

  // publicidade depende do conjunto instalado; evidências vêm das caçadas anteriores
  const adware = adwareFindings(apps);
  const evidence = loadEvidence(serial);
  for (const app of apps) {
    app.findings.push(...(adware.get(app.pkg) ?? []), ...(evidence[app.pkg] ?? []));
    Object.assign(app, score(app.signals, app.findings, app.trusted));
  }

  const conns = await withStableConnection(serial, async () => connections(serial, await allPackages(serial))).catch((e) => {
    warnings.push(`Conexões não lidas: ${e.message.split('\n')[0]}`);
    return [];
  });
  for (const c of conns.filter((c) => c.threat)) {
    for (const app of apps.filter((a) => c.pkg.split(', ').includes(a.pkg))) {
      if (app.findings.some((f) => f.detail.includes(c.ip))) continue;
      app.findings.push({ kind: 'Conexão', detail: `Conectado a ${c.ip} (${c.threat})`, points: c.strong ? 60 : 30, confirmed: false });
      Object.assign(app, score(app.signals, app.findings, app.trusted));
    }
  }

  const now = new Date().toISOString();
  const past = history.diff(history.load(serial), apps, unchecked, now);
  for (const app of apps) {
    const gains = history.recentGains(past, app, now);
    if (gains.length) { app.findings.push(...gains); Object.assign(app, score(app.signals, app.findings, app.trusted)); }
  }
  history.save(serial, past);

  const failed = apps.filter((a) => a.incomplete).map((a) => a.pkg);
  if (failed.length) warnings.push(`Análise de APK incompleta: ${failed.join(', ')}`);

  const tools = await lab.engine(['selftest']).catch(() => ({ engine: false, yara: false }));
  if (!tools.engine) warnings.push('O motor de engenharia reversa não carrega neste PC. A análise de APK ficará incompleta.');

  const iocs = iocCount(db);
  if (!feedOk()) warnings.push('Base de stalkerware ausente ou ilegível. Rode "npm run iocs" para baixá-la.');
  if (!feedStatus().updated) warnings.push('Listas de infraestrutura ainda não baixadas. Use "Atualizar bases" em Inteligência.');
  const campaign = (await withStableConnection(serial, () => allPackages(serial)).catch(() => { warnings.push('Não foi possível conferir pacotes de sistema contra as campanhas.'); return []; }))
    .filter((a) => db.campaign.has(a.pkg)).map((a) => ({ pkg: a.pkg, name: db.campaign.get(a.pkg) }));
  if (campaign.length) warnings.push(`Pacote com nome de campanha conhecida: ${campaign.map((c) => `${c.pkg} (${c.name})`).join(', ')}. Analise o APK no Laboratório.`);

  return { campaign, device, apps: apps.sort((a, b) => b.score - a.score), connections: conns, warnings, iocs, signals: SIGNALS, changes: past.events, yara: tools.yara, at: now };
}

const safe = (s) => s.replace(/[^A-Za-z0-9._-]/g, '_');

export async function pullApks(serial, pkg, dest) {
  const paths = (await shell(serial, ['pm', 'path', pkg])).split('\n').filter((l) => l.startsWith('package:')).map((l) => l.slice(8).trim());
  if (!paths.length) throw new Error('APK não encontrado no aparelho');
  fs.mkdirSync(dest, { recursive: true });
  const files = [];
  for (const p of paths) {
    const file = path.join(dest, safe(path.posix.basename(p)));
    await adb(['-s', serial, 'pull', p, file], { timeout: 600000 });
    files.push(file);
  }
  return files;
}

/** Hash, certificado, indicadores e engenharia reversa de um conjunto de APKs (o principal primeiro) */
export async function analyzeFiles(paths, label) {
  const db = loadIocs();
  const findings = new Map();
  const add = (kind, detail, points, confirmed) => findings.set(`${kind}:${detail}`, { kind, detail, points, confirmed });
  const urls = new Set(), hashes = [], certs = new Set(), notes = [];
  let complete = true;
  const reputation = new Map(), adDomains = new Set();

  for (const file of paths) {
    const buf = fs.readFileSync(file);
    const sha256 = hash(buf);
    hashes.push({ file: path.basename(file), sha256, size: buf.length });
    if (db.hashes.has(sha256)) add('Hash', `APK idêntico a amostra de ${db.hashes.get(sha256)}`, 100, true);
    const short = md5(buf);
    if (db.md5.has(short)) add('Hash', `APK idêntico a amostra de ${db.md5.get(short)}`, 100, true);
    for (const c of signingCerts(buf)) {
      certs.add(c);
      if (db.certs.has(c)) add('Certificado', `Assinado com certificado de ${db.certs.get(c)}`, 100, true);
    }
    let content = {};
    try { content = extractContent(buf); } catch { complete = false; notes.push(`Conteúdo ilegível em ${path.basename(file)}`); }
    for (const data of Object.values(content)) {
      const s = networkStrings(data);
      s.urls.forEach((u) => urls.add(u));
      for (const t of s.tokens) {
        const m = matchDomain(db, t);
        if (m) { add('Domínio', `${m.domain} no código (${m.name})`, 50, false); continue; }
        const bad = matchReputation(db, t);
        if (bad && reputation.size < 6) reputation.set(bad.domain, bad.name);
        else { const ad = matchAd(db, t); if (ad) adDomains.add(ad); }
      }
    }
  }

  for (const [domain, name] of reputation) add('Domínio', `${domain} no código (${name})`, 25, false);
  if (adDomains.size) add('Publicidade', `${adDomains.size} domínio(s) de pop-up no código: ${[...adDomains].slice(0, 5).join(', ')}`, Math.min(20, 5 * adDomains.size), false);

  const id = hashes[0].sha256;
  lab.keep(id, paths);
  let reverse = null, changes = null;
  try {
    reverse = await lab.engine(['report', ...lab.files(id)]);
    for (const f of lab.labFindings(reverse)) add(f.kind, f.detail, f.points, f.confirmed);
    changes = lab.versionDiff(id, reverse);
    notes.push(...reverse.notes);
    if (!reverse.complete) complete = false;
    for (const c of reverse.certs) {
      certs.add(c);
      if (db.certs.has(c)) add('Certificado', `Assinado com certificado de ${db.certs.get(c)}`, 100, true);
    }
  } catch (e) {
    complete = false;
    notes.push(`Engenharia reversa não executada: ${e.message}`);
  }
  if (!certs.size) notes.push('Certificado não lido neste APK');
  return { complete, id, pkg: label ?? reverse?.manifest?.package ?? id.slice(0, 12), hashes, certs: [...certs], urls: [...urls].sort().slice(0, 300), findings: [...findings.values()].slice(0, 40), notes, reverse, changes };
}

const baseFirst = (files) => [...files].sort((a, b) => (path.basename(b) === 'base.apk') - (path.basename(a) === 'base.apk'));

export async function analyzeApp(serial, pkg) {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-'));
  try {
    const updated = P.parseDumpsys(await shell(serial, ['dumpsys', 'package', pkg])).lastUpdate;
    try {
      const report = await analyzeFiles(baseFirst(await pullApks(serial, pkg, path.join(tmp, 'apk'))), pkg);
      analyses.save(serial, pkg, { updated, complete: report.complete, findings: report.findings });
      return report;
    } catch (e) {
      analyses.save(serial, pkg, { updated, complete: false, findings: [] });
      throw e;
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

export async function analyzeUpload(name, bytes) {
  if (!bytes.length || bytes.subarray(0, 2).toString() !== 'PK') throw new Error('O arquivo não é um APK');
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-'));
  try {
    const file = path.join(tmp, 'base.apk');
    fs.writeFileSync(file, bytes);
    return { ...(await analyzeFiles([file])), source: String(name).slice(0, 200) };
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

export async function systemApps(serial) {
  return P.parsePackages(await shell(serial, ['pm', 'list', 'packages', '-s', '-U', '--user', '0'])).map((a) => a.pkg).filter((p) => PKG_RE.test(p)).sort();
}

const ACTIONS = {
  stop: (p) => ['am', 'force-stop', p],
  disable: (p) => ['pm', 'disable-user', '--user', '0', p],
  enable: (p) => ['pm', 'enable', p],
  'block-overlay': (p) => ['appops', 'set', p, 'SYSTEM_ALERT_WINDOW', 'deny'],
  'block-notifications': (p) => ['cmd', 'appops', 'set', p, 'POST_NOTIFICATION', 'ignore'],
  'block-fullscreen': (p) => ['cmd', 'appops', 'set', p, 'USE_FULL_SCREEN_INTENT', 'deny'],
  'block-background': (p) => ['cmd', 'appops', 'set', p, 'RUN_ANY_IN_BACKGROUND', 'ignore'],
  uninstall: (p) => ['pm', 'uninstall', '--user', '0', p],
};

export async function act(serial, pkg, action, reason = '') {
  if (!PKG_RE.test(pkg) || !Object.hasOwn(ACTIONS, action)) throw new Error('Pedido inválido');
  const third = P.parsePackages(await shell(serial, ['pm', 'list', 'packages', '-3', '--user', '0']));
  if (!third.some((a) => a.pkg === pkg)) throw new Error('Só é permitido agir sobre apps instalados pelo usuário.');
  let id = null;
  if (action === 'uninstall') {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-'));
    try {
      // se a cópia falhar, nada é removido
      id = quarantine.store(await pullApks(serial, pkg, tmp), { pkg, serial, reason: String(reason).slice(0, 500) });
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  }
  try {
    const out = (await shell(serial, ACTIONS[action](pkg))).trim();
    // o nome do pacote pode conter "error": olhe só o começo das linhas
    if (/^(failure|error)\b|Exception:/im.test(out)) throw new Error(`O Android recusou: ${out.split('\n')[0]}. Se o app for administrador do dispositivo, desative isso no celular primeiro.`);
  } catch (e) {
    if (!id) throw e;
    const still = await shell(serial, ['pm', 'list', 'packages', '-3', '--user', '0'])
      .then((out) => P.parsePackages(out).some((a) => a.pkg === pkg)).catch(() => null);
    if (still === true) { quarantine.remove(id); throw e; }
    if (still === null) throw new Error(`${e.message}. Não foi possível confirmar se o app saiu; a cópia ficou na quarentena.`);
  }
  log(serial, pkg, action);
  return { ok: true, quarantined: id };
}

function log(serial, pkg, action) {
  fs.mkdirSync(path.join(process.cwd(), 'data'), { recursive: true });
  fs.appendFileSync(path.join(process.cwd(), 'data', 'acoes.log'), `${new Date().toISOString()}\t${serial}\t${pkg}\t${action}\n`);
}

export async function restore(serial, id) {
  if (!SERIAL_RE.test(serial || '')) throw new Error('Selecione um aparelho para restaurar');
  const { pkg } = quarantine.get(id);
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ds-'));
  try {
    const files = quarantine.extract(id, tmp);
    const install = (flags) => adb(['-s', serial, files.length > 1 ? 'install-multiple' : 'install', ...flags, ...files], { timeout: 600000 });
    // Android 14+ recusa apps antigos sem esta opção
    const out = await install([]).catch((e) => {
      if (!/DEPRECATED_SDK_VERSION/.test(e.message)) throw e;
      return install(['--bypass-low-target-sdk-block']);
    });
    if (/failure/i.test(out)) throw new Error(`O Android recusou a reinstalação: ${out.trim()}`);
    log(serial, pkg, 'restore');
    return { ok: true };
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
}