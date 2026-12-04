// Enriquecimento de infraestrutura só por DNS (rDNS e ASN via Team Cymru).
// Nunca conecta no endereço investigado: isso avisaria o operador e exporia o seu IP.
import { Resolver } from 'node:dns/promises';
import net from 'node:net';
import { loadIocs, ipThreat } from './ioc.js';

const PRIVATE = /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.|f[cd]|fe80)/i;
const cache = new Map();

export function expandV6(ip) {
  const [head, tail] = ip.split('::');
  const a = head ? head.split(':') : [], b = tail ? tail.split(':') : [];
  const groups = tail === undefined ? a : [...a, ...Array(8 - a.length - b.length).fill('0'), ...b];
  return groups.map((g) => g.padStart(4, '0')).join('');
}

export const cymruName = (ip) => (net.isIPv4(ip)
  ? `${ip.split('.').reverse().join('.')}.origin.asn.cymru.com`
  : `${[...expandV6(ip)].reverse().join('.')}.origin6.asn.cymru.com`);

async function lookup(ip, dns) {
  const out = { ip, host: null, asn: null, owner: null, country: null, prefix: null };
  const txt = async (name) => (await dns.resolveTxt(name))[0].join('').split('|').map((s) => s.trim());
  try { out.host = (await dns.reverse(ip))[0] ?? null; } catch { /* sem rDNS */ }
  try {
    const [asn, prefix, country] = await txt(cymruName(ip));
    Object.assign(out, { asn: asn.split(' ')[0], prefix, country });
    out.owner = (await txt(`AS${out.asn}.asn.cymru.com`)).at(-1);
  } catch { /* sem ASN */ }
  return out;
}

export async function enrich(ips, dns = new Resolver({ timeout: 3000, tries: 2 })) {
  const db = loadIocs();
  const list = [...new Set(ips)].filter((ip) => net.isIP(ip)).slice(0, 150);
  const results = [];
  let next = 0;
  await Promise.all(Array.from({ length: 8 }, async () => {
    while (next < list.length) {
      const ip = list[next++];
      if (PRIVATE.test(ip)) { results.push({ ip, owner: 'rede local', private: true }); continue; }
      let info = cache.get(ip);
      if (!info) {
        info = await lookup(ip, dns);
        if (info.asn || info.host) cache.set(ip, info); // falha de rede não fica memorizada
      }
      results.push({ ...info, threat: ipThreat(db, ip) });
    }
  }));
  return { results, failed: results.filter((r) => !r.private && !r.asn).length };
}
