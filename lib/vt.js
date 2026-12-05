import fs from 'node:fs';
import path from 'node:path';
import { dataFile } from './paths.js';

function apiKey() {
  if (process.env.VT_API_KEY) return process.env.VT_API_KEY.trim();
  try { return fs.readFileSync(dataFile('vt.key'), 'utf8').trim(); } catch { return ''; }
}

async function vt(route, init = {}) {
  const key = apiKey();
  if (!key) throw new Error('Sem chave do VirusTotal. Salve a sua chave em data/vt.key ou na variável VT_API_KEY.');
  const url = route.startsWith('https://') ? route : `https://www.virustotal.com/api/v3${route}`;
  const r = await fetch(url, { ...init, headers: { 'x-apikey': key }, signal: AbortSignal.timeout(init.method ? 300000 : 20000) });
  if (r.status === 404) return null;
  if (r.status === 401) throw new Error('O VirusTotal recusou a chave.');
  if (r.status === 429) throw new Error('Limite de consultas do VirusTotal atingido. Tente mais tarde.');
  if (!r.ok) throw new Error(`VirusTotal respondeu HTTP ${r.status}`);
  return r.json();
}

const checkHash = (sha256) => { if (!/^[a-f0-9]{64}$/.test(sha256 || '')) throw new Error('Hash inválido'); };

// Só o hash sai do PC; o APK não é enviado.
export async function lookup(sha256) {
  checkHash(sha256);
  const body = await vt(`/files/${sha256}`);
  const s = body?.data.attributes.last_analysis_stats;
  if (!s) return { known: false };
  return { known: true, malicious: s.malicious, suspicious: s.suspicious, total: s.malicious + s.suspicious + s.harmless + s.undetected };
}

const text = (v) => (typeof v === 'string' ? v : v?.destination_ip ? `${v.destination_ip}:${v.destination_port}` : v?.hostname ?? v?.url ?? v?.description ?? v?.path ?? JSON.stringify(v));

const SECTIONS = {
  ip_traffic: 'Conexões', dns_lookups: 'Consultas DNS', http_conversations: 'Requisições HTTP', files_written: 'Arquivos gravados',
  files_dropped: 'Arquivos criados', command_executions: 'Comandos executados', permissions_requested: 'Permissões pedidas',
  activities_started: 'Telas abertas', services_started: 'Serviços iniciados', calls_highlighted: 'Chamadas em destaque',
  crypto_algorithms_observed: 'Criptografia', text_decoded: 'Textos decodificados', mitre_attack_techniques: 'Técnicas MITRE ATT&CK', verdicts: 'Vereditos',
};

/** Resumo do que as sandboxes do VirusTotal observaram ao executar este arquivo */
export async function behaviour(sha256) {
  checkHash(sha256);
  const body = await vt(`/files/${sha256}/behaviour_summary`);
  const sections = Object.entries(SECTIONS)
    .map(([key, title]) => ({ title, items: [...new Set((body?.data?.[key] ?? []).map((v) => (v.signature_description ? `${v.id}: ${v.signature_description}` : text(v))))].slice(0, 60) }))
    .filter((s) => s.items.length);
  return { sections };
}

/** Envio explícito: o arquivo passa a ficar disponível para o VirusTotal e seus parceiros. */
export async function upload(file) {
  const bytes = fs.readFileSync(file);
  if (bytes.length > 650 * 1024 * 1024) throw new Error('Arquivo grande demais para o VirusTotal');
  const url = bytes.length > 32 * 1024 * 1024 ? (await vt('/files/upload_url')).data : '/files';
  const form = new FormData();
  form.append('file', new Blob([bytes]), 'sample.apk');
  await vt(url, { method: 'POST', body: form });
  return { sent: true };
}
