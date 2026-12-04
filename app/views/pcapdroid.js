'use client';
import { useCallback, useEffect, useState } from 'react';
import { api, download, time } from '../client';

export default function PCAPdroid({ serial, connected }) {
  const [state, setState] = useState(null);
  const [error, setError] = useState('');
  const [port, setPort] = useState(50000);
  const [forwardToHunt, setForwardToHunt] = useState(false);

  const poll = useCallback(async () => {
    try { setState(await api('/api/pcapdroid')); } catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { poll(); const t = setInterval(poll, 1000); return () => clearInterval(t); }, [poll]);

  const command = async (action) => {
    setError('');
    try {
      const res = await api('/api/pcapdroid', { action, serial, port, forwardToHunt });
      if (action === 'start') setState(res);
      else if (action === 'stop') setState(res);
    } catch (e) { setError(e.message); }
  };

  const running = state?.running?.some?.((r) => r.serial === serial) ?? false;
  const cap = state?.running?.find?.((r) => r.serial === serial);
  const conns = cap?.top ?? [];

  return (
    <>
      <section className="panel">
        <h3>PCAPdroid – Captura de rede ao vivo</h3>
        <p>Conecta ao PCAPdroid no celular (porta {port}) para ver todo o tráfego de rede em tempo real. O app PCAPdroid deve estar instalado e com a captura iniciada.</p>
        <div className="actions">
          <label>Porta <input type="number" value={port} onChange={(e) => setPort(Number(e.target.value))} disabled={running} /></label>
          {!running && <label><input type="checkbox" checked={forwardToHunt} onChange={(e) => setForwardToHunt(e.target.checked)} /> Encaminhar pacotes para a Caçada ao vivo</label>}
          {running ? (
            <button className="danger" onClick={() => command('stop')}>Parar captura</button>
          ) : (
            <button className="primary" disabled={!connected} onClick={() => command('start')}>Iniciar captura</button>
          )}
          {cap?.connections?.length > 0 && <button onClick={() => download(`pcap-${serial}.json`, JSON.stringify({ serial, connections: cap.connections }, null, 2))}>Exportar</button>}
        </div>
        {cap?.error && <p className="warn">{cap.error}</p>}
        {cap?.forwardToHunt && <p className="muted">Encaminhando pacotes para a Caçada ao vivo.</p>}
        {error && <p className="alert" role="alert">{error}</p>}
      </section>

      {conns.length > 0 && <section className="panel scroll">
        <h3>Conexões ativas ({conns.length})</h3>
        <table>
          <thead><tr><th>IP</th><th>Portas</th><th className="num">Pacotes</th><th>Primeiro</th><th>Último</th></tr></thead>
          <tbody>
            {conns.map((c, i) => <tr key={`${i}-${c.ip}`}>
              <td className="mono">{c.ip}</td>
              <td>{[...c.ports].join(', ')}</td>
              <td className="num">{c.packets}</td>
              <td>{time(c.first)}</td>
              <td>{time(c.last)}</td>
            </tr>)}
          </tbody>
        </table>
      </section>}

      {state?.devices?.length > 0 && <details className="panel">
        <summary>Dispositivos disponíveis</summary>
        <ul>{state.devices.map((d) => <li key={d.serial}>{d.serial} ({d.state})</li>)}</ul>
      </details>}
    </>
  );
}