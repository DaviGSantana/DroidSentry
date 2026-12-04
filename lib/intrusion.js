import { unzipSync, strFromU8 } from 'fflate';
import { matchDomain } from './ioc.js';

const LIMIT = 80 * 1024 * 1024;

function texts(name, bytes, depth, out, budget) {
  if (/\.txt$/i.test(name)) {
    budget.left -= bytes.length;
    if (budget.left < 0) throw new Error('Registros grandes demais. Importe menos arquivos por vez.');
    out.push(strFromU8(bytes));
  } else if (/\.zip$/i.test(name) && depth < 3) {
    const entries = unzipSync(bytes, { filter: (f) => /\.(txt|zip)$/i.test(f.name) && f.originalSize < LIMIT });
    for (const [n, b] of Object.entries(entries)) texts(n, b, depth + 1, out, budget);
  }
}

/** files: [{ name, bytes }] no formato exportado pelo Intrusion Logging (um JSON por linha) */
export function parseIntrusionLogs(files, db) {
  const docs = [];
  const budget = { left: LIMIT };
  for (const f of files) texts(f.name, f.bytes, 0, docs, budget);

  const events = [], seen = new Set(), count = { linhas: 0, ignoradas: 0, adb: 0, dns: 0, conexoes: 0 };
  for (const line of docs.join('\n').split('\n')) {
    if (!line.trim() || seen.has(line)) continue;
    seen.add(line);
    count.linhas++;
    let type, e;
    try { [[type, e]] = Object.entries(JSON.parse(line)); } catch { count.ignoradas++; continue; }
    // segurança usa nanossegundos; rede usa milissegundos
    const ms = e?.event_time > 1e15 ? e.event_time / 1e6 : e?.event_time;
    if (!Number.isFinite(ms) || Number.isNaN(new Date(ms).getTime())) { count.ignoradas++; continue; }
    const at = new Date(ms).toISOString();
    const add = (kind, pkg, text) => events.push({ type: kind, pkg: pkg ?? null, text, at });

    if (type === 'security_event') {
      if (e.package_installed) add('instalado', e.package_installed.package_name, 'Instalação registrada pelo Android');
      if (e.package_uninstalled) add('removido', e.package_uninstalled.package_name, 'Remoção registrada pelo Android');
      if (e.adb_shell_cmd) count.adb++;
    } else if (type === 'dns_event') {
      count.dns++;
      const m = matchDomain(db, String(e.hostname ?? ''));
      if (m) add('ameaca', e.package_name, `Consultou o domínio ${m.domain} (${m.name})`);
    } else if (type === 'connect_event') {
      count.conexoes++;
      const ip = String(e.ip_address ?? '').replace(/^\//, '');
      if (db.ips.has(ip)) add('ameaca', e.package_name, `Conectou a ${ip}:${e.port} (${db.ips.get(ip)})`);
    }
  }
  return { events: events.slice(-2000), count };
}
