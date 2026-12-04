'use client';
import { useState } from 'react';
import { LEVEL } from '../charts';
import { api } from '../client';

const STATUS = {
  ok: ['✓', LEVEL.baixo.color, 'ok'],
  atencao: ['!', LEVEL.atencao.color, 'atenção'],
  risco: ['✕', LEVEL.confirmado.color, 'risco'],
  erro: ['?', '#9aa6b2', 'não verificado'],
  manual: ['☐', '#f0ad4e', 'revisão manual']
};

export default function Audit({ serial, connected, result, onResult }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const run = async () => {
    setBusy(true); setError('');
    try { onResult(await api('/api/audit', { serial })); } catch (e) { setError(e.message); }
    setBusy(false);
  };
  const order = { risco: 0, atencao: 1, manual: 1.5, erro: 2, ok: 3 };
  return <section className="panel">
    <div className="split">
      <div>
        <h3>Configuração do aparelho</h3>
        <p>Baseado em CIS Android Benchmark e OWASP MASVS. Itens "revisão manual" precisam de verificação humana (não automatizável sem root). Só leitura.</p>
      </div>
      {result?.index !== null && result && <div className="index"><strong>{result.index}</strong>índice de configuração{result.failed ? `, ${result.failed} item(ns) sem verificação` : ''}</div>}
    </div>
    <button className="primary" disabled={!connected || busy} onClick={run}>{busy ? 'Auditando…' : result ? 'Auditar de novo' : 'Auditar aparelho'}</button>
    {error && <p className="alert" role="alert">{error}</p>}
    {result && <div className="scroll"><table>
      <thead><tr><th>Resultado</th><th>Item</th><th>O que foi visto</th><th>O que fazer</th></tr></thead>
      <tbody>{[...result.checks].sort((a, b) => order[a.status] - order[b.status]).map((c) => <tr key={c.id}>
        <td><i className="dot" style={{ background: STATUS[c.status][1] }}>{STATUS[c.status][0]}</i>{STATUS[c.status][2]}</td>
        <td>{c.title}</td><td className="wrap">{c.detail}</td><td>{c.fix ?? ''}</td></tr>)}</tbody>
    </table></div>}
  </section>;
}
