'use client';
import { useEffect, useRef, useState } from 'react';
import { LEVEL } from '../charts';

const Print = ({ app, signals }) => (
  <span className="print" role="img" aria-label={signals.filter((s) => app.signals[s.id]).map((s) => s.label).join(', ') || 'Nenhum sinal'}>
    {signals.map((s) => <b key={s.id} className={app.signals[s.id] ? 'on' : ''} title={`${s.label}: ${app.signals[s.id] ? 'sim' : 'não'}`}>{s.short}</b>)}
  </span>
);

export default function Apps({ data, onOpen }) {
  const [filter, setFilter] = useState('');
  const [only, setOnly] = useState('todos');
  const search = useRef(null);
  // Ctrl+K leva o foco para a busca
  useEffect(() => {
    const focus = () => search.current?.focus();
    window.addEventListener('ds:focus-search', focus);
    return () => window.removeEventListener('ds:focus-search', focus);
  }, []);
  const shown = data.apps.filter((a) => a.pkg.toLowerCase().includes(filter.toLowerCase())
    && (only === 'todos' || (only === 'suspeitos' ? a.level !== 'baixo' : a.findings.some((f) => /Publicidade|Anúncio/.test(f.kind)))));
  return <section className="panel">
    <div className="actions">
      <input ref={search} className="grow" placeholder="Filtrar por pacote" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filtrar por pacote" />
      {[['todos', 'Todos'], ['suspeitos', 'Suspeitos'], ['anuncios', 'Com publicidade']].map(([id, label]) => <button key={id} aria-pressed={only === id} onClick={() => setOnly(id)}>{label}</button>)}
    </div>
    <p className="legend">{data.signals.map((s) => <span key={s.id}><b>{s.short}</b> {s.label}</span>)}</p>
    <div className="scroll"><table className="apps">
      <thead><tr><th>Risco</th><th>Pacote</th><th>Motivo</th><th>Sinais</th><th>Instalado em</th><th>APK</th><th className="num">Pontos</th></tr></thead>
      <tbody>{shown.map((a) => <tr key={a.pkg} className={a.level}>
        <td><i className="dot" style={{ background: LEVEL[a.level].color }}>{LEVEL[a.level].icon}</i>{a.level === 'baixo' ? 'baixo' : LEVEL[a.level].label}</td>
        <td><button className="link" onClick={() => onOpen(a.pkg)}>{a.pkg}</button>{a.trusted && <small>{a.trusted}</small>}</td>
        <td>{[...a.findings].sort((x, y) => y.points - x.points)[0]?.detail ?? data.signals.filter((x) => a.signals[x.id] && a.level !== 'baixo').map((x) => x.label).join(', ')}</td>
        <td><Print app={a} signals={data.signals} /></td>
        <td>{a.firstInstall?.slice(0, 10).split('-').reverse().join('/') ?? '?'}</td>
        <td>{a.analyzed ? 'analisado' : a.incomplete ? 'incompleto' : 'não'}</td>
        <td className="num">{a.score}</td>
      </tr>)}</tbody>
    </table></div>
    {shown.length === 0 && <p className="muted">Nenhum app neste filtro.</p>}
  </section>;
}
