'use client';
import { useState } from 'react';
import { HBars } from '../charts';
import { ByOwner, Owner, Pivot, useIntel } from './infra';

export default function Network({ connections }) {
  const [error, setError] = useState('');
  const { intel, run, busy } = useIntel(setError);
  const byApp = Object.entries(connections.reduce((m, c) => ({ ...m, [c.pkg]: (m[c.pkg] || 0) + 1 }), {}))
    .map(([name, value]) => ({ name, value })).sort((a, b) => b.value - a.value).slice(0, 8);
  return <>
    <section className="panel">
      <p>Retrato do momento da última verificação. Para atribuir conexões curtas a um app, use a Caçada ao vivo.</p>
      <button disabled={busy || !connections.length} onClick={() => run(connections.map((c) => c.ip))}>{busy ? 'Consultando…' : 'Identificar donos da infraestrutura'}</button>
      {error && <p className="warn">{error}</p>}
    </section>
    <div className="grid"><HBars labelWidth={280} title="Sockets por app" empty="Nenhuma conexão remota." data={byApp} /><ByOwner rows={connections} intel={intel} /></div>
    <section className="panel scroll"><table>
      <thead><tr><th>App</th><th>Destino</th><th>Porta</th><th>Estado</th><th>Indicador</th><th>Dono da rede</th><th>Pesquisar</th></tr></thead>
      <tbody>{[...connections].sort((a, b) => !!b.threat - !!a.threat).map((c, i) => (
        <tr key={i} className={c.threat ? (c.strong ? 'confirmado' : 'alto') : ''}><td>{c.pkg}</td><td className="mono">{c.ip}</td><td>{c.port}</td><td>{c.state}</td>
          <td>{c.threat ?? 'sem correspondência'}</td><td><Owner info={intel[c.ip]} /></td><td><Pivot ip={c.ip} /></td></tr>
      ))}</tbody>
    </table></section>
  </>;
}
