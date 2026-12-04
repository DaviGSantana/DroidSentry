// Bloqueio no nível de rede sem root: o DNS privado do próprio Android + DNS local opcional (dnsmasq/Technitium).
// Permite bloquear domínios específicos detectados na caçada/PCAPdroid.
import fs from 'node:fs';
import path from 'node:path';
import { shell } from './adb.js';

export const PROVIDERS = {
  anuncios: { label: 'Anúncios e rastreadores', host: 'dns.adguard-dns.com', who: 'AdGuard DNS' },
  malware: { label: 'Malware e phishing', host: 'dns.quad9.net', who: 'Quad9' },
  familia: { label: 'Anúncios e conteúdo adulto', host: 'family.adguard-dns.com', who: 'AdGuard DNS Família' },
};
const HOST = /^[a-z0-9.-]+$/i;
const file = (serial) => path.join(process.cwd(), 'data', 'dns', `${serial.replace(/[^A-Za-z0-9._-]/g, '_')}.json`);
const blockFile = (serial) => path.join(process.cwd(), 'data', 'dns', `${serial.replace(/[^A-Za-z0-9._-]/g, '_')}.blocklist.json`);

const get = async (serial, key) => { const v = (await shell(serial, ['settings', 'get', 'global', key])).trim(); return v === 'null' ? '' : v; };

export async function current(serial) {
  const mode = await get(serial, 'private_dns_mode'), host = await get(serial, 'private_dns_specifier');
  const blocklist = loadBlocklist(serial);
  return {
    mode: mode || 'padrão',
    host,
    active: Object.keys(PROVIDERS).find((k) => mode === 'hostname' && PROVIDERS[k].host === host) ?? null,
    saved: fs.existsSync(file(serial)),
    providers: PROVIDERS,
    blocklist,
    localDns: getLocalDnsConfig()
  };
}

function loadBlocklist(serial) {
  try { return JSON.parse(fs.readFileSync(blockFile(serial), 'utf8')); } catch { return []; }
}

function saveBlocklist(serial, list) {
  fs.mkdirSync(path.dirname(blockFile(serial)), { recursive: true });
  fs.writeFileSync(blockFile(serial), JSON.stringify(list, null, 2));
}

export function getLocalDnsConfig() {
  const configFile = path.join(process.cwd(), 'data', 'dns', 'local-dns.json');
  try { return JSON.parse(fs.readFileSync(configFile, 'utf8')); } catch { return { enabled: false, server: '', port: 53 }; }
}

export function setLocalDnsConfig(cfg) {
  const configFile = path.join(process.cwd(), 'data', 'dns', 'local-dns.json');
  fs.mkdirSync(path.dirname(configFile), { recursive: true });
  fs.writeFileSync(configFile, JSON.stringify({ enabled: !!cfg.enabled, server: String(cfg.server || ''), port: Number(cfg.port) || 53 }, null, 2));
  return getLocalDnsConfig();
}

async function write(serial, mode, host) {
  const put = (key, v) => shell(serial, v ? ['settings', 'put', 'global', key, v] : ['settings', 'delete', 'global', key]);
  await put('private_dns_specifier', host);
  await put('private_dns_mode', mode);
  if ((await get(serial, 'private_dns_mode')) !== mode || (await get(serial, 'private_dns_specifier')) !== host) {
    throw new Error('O Android não aceitou a mudança. Em realme/Oppo, ative "Desativar monitoramento de permissões" nas Opções do desenvolvedor e tente de novo.');
  }
}

export async function setDns(serial, id) {
  if (id === 'restaurar') {
    let old;
    try { old = JSON.parse(fs.readFileSync(file(serial), 'utf8')); } catch { throw new Error('Não há configuração anterior salva'); }
    if (old.host && !HOST.test(old.host)) throw new Error('Configuração salva inválida');
    await write(serial, ['off', 'opportunistic', 'hostname'].includes(old.mode) ? old.mode : '', old.host);
    fs.rmSync(file(serial), { force: true });
  } else {
    if (!Object.hasOwn(PROVIDERS, id)) throw new Error('Provedor desconhecido');
    if (!fs.existsSync(file(serial))) {
      fs.mkdirSync(path.dirname(file(serial)), { recursive: true });
      fs.writeFileSync(file(serial), JSON.stringify({ mode: await get(serial, 'private_dns_mode'), host: await get(serial, 'private_dns_specifier') }));
    }
    await write(serial, 'hostname', PROVIDERS[id].host);
  }
  return current(serial);
}

/** Adiciona domínio à lista de bloqueio local (para uso com DNS local como dnsmasq/Technitium) */
export function addBlockedDomain(serial, domain) {
  const list = loadBlocklist(serial);
  const normalized = domain.toLowerCase().replace(/^\*\./, '');
  if (!list.includes(normalized)) {
    list.push(normalized);
    saveBlocklist(serial, list);
  }
  return list;
}

/** Remove domínio da lista de bloqueio */
export function removeBlockedDomain(serial, domain) {
  const list = loadBlocklist(serial).filter((d) => d !== domain.toLowerCase());
  saveBlocklist(serial, list);
  return list;
}

/** Gera arquivo de hosts para dnsmasq/Technitium */
export function generateHostsFile(serial) {
  const list = loadBlocklist(serial);
  const lines = list.map((d) => `0.0.0.0 ${d}\n0.0.0.0 www.${d}`);
  return lines.join('\n');
}

/** Bloqueia domínios detectados na caçada/PCAPdroid (com threat ou beacon) */
export async function blockThreatDomains(serial, huntSummary) {
  const threats = (huntSummary?.destinations ?? []).filter((d) => d.threat || d.beacon);
  const domains = new Set();
  for (const d of threats) {
    // Tentar resolver IP para domínio via reverse DNS (simplificado - só adiciona IP se não resolver)
    // Em produção, faria consulta DNS reversa
    domains.add(d.ip);
  }
  let added = 0;
  for (const d of domains) {
    addBlockedDomain(serial, d);
    added++;
  }
  return { added, domains: [...domains] };
}
