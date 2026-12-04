'use client';
// Peças comuns às telas de conexões: dono da infraestrutura e pivôs externos
import { useState } from 'react';
import { api } from '../client';
import { HBars } from '../charts';

export function useIntel(setError) {
  const [intel, setIntel] = useState({});
  const [busy, setBusy] = useState(false);
  const run = async (ips) => {
    setBusy(true);
    try {
      const r = await api('/api/intel', { ips });
      setIntel((old) => ({ ...old, ...Object.fromEntries(r.results.map((x) => [x.ip, x])) }));
      setError(r.failed ? `${r.failed} endereço(s) sem resposta de DNS. Tente de novo.` : '');
    } catch (e) { setError(e.message); }
    setBusy(false);
  };
  return { intel, run, busy };
}

export function Owner({ info }) {
  if (!info) return <span className="muted">não consultado</span>;
  if (info.private) return 'rede local';
  return <>{info.owner ?? 'desconhecido'}{info.asn ? ` (AS${info.asn}, ${info.country})` : ''}{info.host && <small>{info.host}</small>}</>;
}

const SITES = [['VirusTotal', (ip) => `https://www.virustotal.com/gui/ip-address/${ip}`], ['AbuseIPDB', (ip) => `https://www.abuseipdb.com/check/${ip}`], ['Shodan', (ip) => `https://www.shodan.io/host/${ip}`]];
export const Pivot = ({ ip }) => <span className="pivot">{SITES.map(([name, url]) => <a key={name} href={url(encodeURIComponent(ip))} target="_blank" rel="noreferrer">{name}</a>)}</span>;

export function ByOwner({ rows, intel }) {
  const totals = new Map();
  for (const ip of new Set(rows.map((r) => r.ip))) {
    const info = intel[ip];
    if (info?.owner) totals.set(info.owner, (totals.get(info.owner) ?? 0) + 1);
  }
  const data = [...totals].map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value).slice(0, 10);
  return data.length ? <HBars labelWidth={300} title="Endereços por dono da rede" empty="" data={data} /> : null;
}
