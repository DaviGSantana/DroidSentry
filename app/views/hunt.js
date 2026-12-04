'use client';
import { useCallback, useEffect, useState } from 'react';
import { api, download, isPackage, time } from '../client';
import { ByOwner, Owner, Pivot, useIntel } from './infra';

export default function Hunt({ serial, connected, onOpen, onFinished }) {
  const [state, setState] = useState(null);
  const [minutes, setMinutes] = useState(5);
  const [error, setError] = useState('');
  const { intel, run, busy } = useIntel(setError);

  const poll = useCallback(async () => {
    try { setState(await api('/api/hunt')); } catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { poll(); const t = setInterval(poll, 2000); return () => clearInterval(t); }, [poll]);

  const command = async (action) => {
    setError('');
    try {
      setState(await api('/api/hunt', { action, serial, minutes }));
      if (action === 'stop') setTimeout(onFinished, 2500);
    } catch (e) { setError(e.message); }
  };

  const running = state?.running;
  const dest = state?.destinations ?? [];
  const apps = (list) => list.length === 0 ? <span className="muted">sem dono visível</span>
    : list.map((a) => <span key={a} className="tag">{isPackage(a) ? <button className="link" onClick={() => onOpen(a)}>{a}</button> : a}</span>);

  return <>
    <section className="panel">
      <h3>Caçada ao vivo</h3>
      <p>Observa por alguns minutos para quem cada app se conecta e quais telas aparecem. Deixe rodando e use o celular normalmente, de preferência até o anúncio incômodo aparecer.</p>
      <div className="actions">
        <label>Duração <select value={minutes} disabled={running} onChange={(e) => setMinutes(Number(e.target.value))}>{[2, 5, 15, 30, 60].map((m) => <option key={m} value={m}>{m} min</option>)}</select></label>
        {running ? <button className="danger" onClick={() => command('stop')}>Parar caçada</button>
          : <button className="primary" disabled={!connected} onClick={() => command('start')}>Iniciar caçada</button>}
        {dest.length > 0 && <button disabled={busy} onClick={() => run(dest.map((d) => d.ip))}>{busy ? 'Consultando…' : 'Identificar donos da infraestrutura'}</button>}
        {state?.samples > 0 && <button onClick={() => download(`cacada-${state.serial}.json`, JSON.stringify({ ...state, intel }, null, 2))}>Exportar</button>}
      </div>
      {state?.samples !== undefined && <p className="muted" role="status">{running ? `Observando até ${time(state.until)}. ` : 'Caçada encerrada. '}{state.samples} amostras{state.gaps ? `, ${state.gaps} falhas` : ''}, {dest.length} destinos, {state.ads.length} anúncios.{running && state.serial !== serial ? ` Aparelho: ${state.serial}.` : ''}</p>}
      <p className="muted">A consulta de dono usa só DNS (Team Cymru). O programa nunca se conecta aos endereços investigados.</p>
      {state?.error && <p className="warn">{state.error}</p>}
      {error && <p className="alert" role="alert">{error}</p>}
    </section>

    {state?.ads?.length > 0 && <section className="panel scroll">
      <h3>Anúncios capturados</h3>
      <table><thead><tr><th>Hora</th><th>App que abriu</th><th>Rede de anúncios</th><th>Quando apareceu</th></tr></thead>
        <tbody>{state.ads.map((a, i) => <tr key={i} className={a.where === 'sobre outro app' ? 'alto' : ''}>
          <td>{time(a.at)}</td><td><button className="link" onClick={() => onOpen(a.pkg)}>{a.pkg}</button></td><td>{a.network}</td>
          <td>{a.where}{a.where === 'sobre outro app' && <small>antes estava em {a.previous}</small>}</td></tr>)}</tbody></table>
    </section>}

    <ByOwner rows={dest} intel={intel} />

    {dest.length > 0 && <section className="panel scroll">
      <h3>Infraestrutura contatada</h3>
      <table><thead><tr><th>Destino</th><th>Porta</th><th>Apps</th><th className="num">Conexões</th><th>Alertas</th><th>Dono da rede</th><th>Pesquisar</th></tr></thead>
        <tbody>{dest.map((d) => <tr key={`${d.ip}|${d.port}`} className={d.threat ? (d.threat.strong ? 'confirmado' : 'alto') : ''}>
          <td className="mono">{d.ip}</td><td>{d.port}</td><td>{apps(d.apps)}</td><td className="num">{d.connections}</td>
          <td>{d.flags.map((f) => <span key={f} className="tag">{f}</span>)}</td><td><Owner info={intel[d.ip]} /></td><td><Pivot ip={d.ip} /></td></tr>)}</tbody></table>
    </section>}

    {state?.screens?.length > 0 && <details className="panel">
      <summary>Sequência de telas ({state.screens.length})</summary>
      <ul className="log">{state.screens.map((s, i) => <li key={i}><time>{time(s.at)}</time><span><strong>{s.pkg}</strong> <span className="mono">{s.activity}</span></span></li>)}</ul>
    </details>}
  </>;
}
