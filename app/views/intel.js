'use client';
import { useEffect, useState } from 'react';
import { api } from '../client';

const KIND = { ip: 'IPs', domain: 'domínios', ads: 'domínios de pop-up' };

export default function Intel({ reports, onChanged }) {
  const [info, setInfo] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  useEffect(() => { api('/api/feeds').then(setInfo).catch((e) => setError(e.message)); }, []);
  const update = async () => {
    setBusy(true); setError('');
    try { setInfo(await api('/api/feeds', {})); onChanged(); } catch (e) { setError(e.message); }
    setBusy(false);
  };
  return <>
    <section className="panel scroll">
      <h3>Bases de ameaças</h3>
      <p>{info ? `${info.total.toLocaleString('pt-BR')} indicadores carregados. ` : ''}{info?.updated ? `Atualizadas em ${new Date(info.updated).toLocaleString('pt-BR')}.` : 'Listas de infraestrutura ainda não baixadas.'}
        {' '}Além destas: stalkerware da Echap, campanhas incluídas no programa (Midnight Mimosa) e seus arquivos em /iocs. Presença numa lista de reputação é indício, não prova.</p>
      <button className="primary" disabled={busy} onClick={update}>{busy ? 'Baixando…' : 'Atualizar bases'}</button>
      {error && <p className="alert" role="alert">{error}</p>}
      {info?.feeds.length > 0 && <table>
        <thead><tr><th>Fonte</th><th>Tipo</th><th className="num">Indicadores</th><th>Situação</th></tr></thead>
        <tbody>{info.feeds.map((f) => <tr key={f.name}><td>{f.name}</td><td>{KIND[f.kind]}</td><td className="num">{f.count.toLocaleString('pt-BR')}</td>
          <td>{f.error ? `falhou na última tentativa (${f.error})${f.count ? '; usando a cópia anterior' : ''}` : 'atualizada'}</td></tr>)}</tbody>
      </table>}
    </section>
    <section className="panel">
      <h3>Indicadores extraídos dos APKs analisados</h3>
      {Object.keys(reports).length === 0 && <p className="muted">Analise os APKs para extrair URLs, hashes e certificados.</p>}
      {Object.values(reports).map((r) => (
        <details key={r.pkg}>
          <summary>{r.pkg}: {r.urls.length} URLs, {r.findings.length} achados</summary>
          {r.findings.map((f) => <p key={f.detail}><strong>{f.kind}:</strong> {f.detail}</p>)}
          {r.hashes.map((h) => <p key={h.file} className="mono">sha256 {h.sha256}</p>)}
          <p className="mono">{r.urls.map((u) => <span key={u}>{u.replace(/^http/, 'hxxp')}<br /></span>)}</p>
        </details>
      ))}
    </section>
  </>;
}
