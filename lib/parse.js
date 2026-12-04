export function parseDevices(out) {
  return out.split('\n').slice(1).map((l) => l.trim()).filter((l) => l && !l.startsWith('*')).map((l) => {
    const [serial, state] = l.split(/\s+/);
    const model = /model:(\S+)/.exec(l)?.[1]?.replace(/_/g, ' ') || null;
    return { serial, state, model };
  });
}

export function parsePackages(out) {
  return out.split('\n').filter((l) => l.startsWith('package:')).map((l) => ({
    pkg: /^package:(\S+)/.exec(l)[1],
    installer: /installer=(\S+)/.exec(l)?.[1] ?? null,
    uid: Number(/uid:(\d+)/.exec(l)?.[1] ?? NaN),
  }));
}

// "pkg/.Classe:pkg2/Classe" ou linhas soltas -> conjunto de pacotes
export function parseComponents(out) {
  return new Set([...out.matchAll(/([A-Za-z][\w]*(?:\.\w+)+)\/[\w.$]+/g)].map((m) => m[1]));
}

export function parseAdmins(out) {
  const start = out.indexOf('Enabled Device Admins');
  if (start < 0) throw new Error('formato não reconhecido');
  const lines = out.slice(start).split('\n');
  const found = new Set();
  for (const l of lines.slice(1)) {
    const m = /^\s+([A-Za-z]\w*(?:\.\w+)+)\/[\w.$]+:\s*$/.exec(l);
    if (m) found.add(m[1]);
    else if (/^ {0,2}\S/.test(l)) break;
  }
  return found;
}

export function parsePkgLines(out) {
  return new Set(out.split('\n').map((l) => l.trim()).filter((l) => /^[A-Za-z]\w*(\.\w+)+$/.test(l)));
}

export function parseDumpsys(out) {
  return {
    version: /versionName=(\S+)/.exec(out)?.[1] ?? null,
    firstInstall: /firstInstallTime=([\d-]+ [\d:]+)/.exec(out)?.[1] ?? null,
    lastUpdate: /lastUpdateTime=([\d-]+ [\d:]+)/.exec(out)?.[1] ?? null,
    granted: [...new Set([...out.matchAll(/(android\.permission\.[A-Z_0-9]+): granted=true/g)].map((m) => m[1].replace('android.permission.', '')))],
  };
}

const STATES = { '01': 'ESTABLISHED', '02': 'SYN_SENT', '03': 'SYN_RECV', '04': 'FIN_WAIT1', '05': 'FIN_WAIT2', '06': 'TIME_WAIT', '07': 'CLOSE', '08': 'CLOSE_WAIT', '09': 'LAST_ACK', '0A': 'LISTEN', '0B': 'CLOSING' };
// depois de encerrado, o kernel pode já não saber qual app abriu o socket
export const CLOSING = new Set(['FIN_WAIT1', 'FIN_WAIT2', 'TIME_WAIT', 'CLOSE', 'LAST_ACK', 'CLOSING']);

function hexIp(hex) {
  // /proc/net guarda cada palavra de 32 bits em little-endian
  const bytes = hex.match(/.{8}/g).flatMap((w) => w.match(/../g).reverse()).map((b) => parseInt(b, 16));
  if (bytes.length === 4) return bytes.join('.');
  if (bytes.slice(0, 10).every((b) => b === 0) && bytes[10] === 255 && bytes[11] === 255) return bytes.slice(12).join('.');
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
  return groups.join(':');
}

export function parseProcNet(out) {
  const rows = [];
  for (const line of out.split('\n')) {
    const p = line.trim().split(/\s+/);
    if (!/^\d+:$/.test(p[0] || '') || p.length < 8) continue;
    const [ip, port] = p[2].split(':');
    const local = parseInt(p[1].split(':')[1], 16);
    if (/^0+$/.test(ip)) continue; // sem destino remoto
    const remote = hexIp(ip);
    if (remote.startsWith('127.') || remote === '0:0:0:0:0:0:0:1') continue;
    rows.push({ ip: remote, port: parseInt(port, 16), local, state: STATES[p[3]] ?? p[3], uid: Number(p[7]) });
  }
  return rows;
}

export function parseListening(out) {
  return out.split('\n').map((l) => l.trim().split(/\s+/)).filter((p) => /^\d+:$/.test(p[0] || '') && p[3] === '0A')
    .map((p) => ({ port: parseInt(p[1].split(':')[1], 16), uid: Number(p[7]), anywhere: /^0+$/.test(p[1].split(':')[0]) }));
}

/** Nome do app para um socket; nunca inventa dono para socket já encerrado */
export function owner(conn, byUid) {
  if (conn.uid === 0 && CLOSING.has(conn.state)) return 'dono não informado (conexão encerrando)';
  const list = byUid.get(conn.uid);
  if (conn.uid < 10000) return list?.length > 1 ? `Android (uid ${conn.uid}, ${list.length} componentes)` : list?.[0] ?? `Android (uid ${conn.uid})`;
  return list?.join(', ') ?? `uid ${conn.uid}`;
}

/** "topResumedActivity=ActivityRecord{x u0 pkg/.Classe t1}" -> { pkg, activity } */
export function parseForeground(out) {
  const m = /(?:topResumedActivity|mResumedActivity)[=:].*?\s([A-Za-z]\w*(?:\.\w+)+)\/([\w.$]+)/.exec(out);
  return m ? { pkg: m[1], activity: m[2].startsWith('.') ? m[1] + m[2] : m[2] } : null;
}
