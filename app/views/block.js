'use client';
import { useEffect, useState } from 'react';
import { LEVEL } from '../charts';
import { api, download } from '../client';

const QUICK = [['block-overlay', 'Sobreposição'], ['block-notifications', 'Notificações'], ['block-fullscreen', 'Tela cheia'], ['block-background', 'Segundo plano'], ['disable', 'Desativar app']];

export default function Block({ serial, connected, apps, busy, onAction, onOpen }) {
  const [dns, setDns] = useState(null);
  const [localDns, setLocalDns] = useState(null);
  const [blocklist, setBlocklist] = useState([]);
  const [error, setError] = useState('');
  const [working, setWorking] = useState(false);
  const [ldServer, setLdServer] = useState('');
  const [ldPort, setLdPort] = useState(53);
  const [ldEnabled, setLdEnabled] = useState(false);
  const [newDomain, setNewDomain] = useState('');

  const call = async (params) => {
    setWorking(true); setError('');
    try {
      const res = await api('/api/dns', { serial, ...params });
      if (params.action === 'local-dns' || params.action === 'local-dns-get') setLocalDns(res);
      else if (params.action === 'block-add' || params.action === 'block-remove') setBlocklist(res.blocklist);
      else setDns(res);
    } catch (e) { setError(e.message); }
    setWorking(false);
  };

  useEffect(() => {
    setDns(null); setBlocklist([]);
    if (connected) {
      call({});
      call({ action: 'local-dns-get' });
    }
  }, [serial, connected]);

  const choose = (id, p) => {
    if (window.confirm(`Mudar o DNS privado do celular para ${p.host} (${p.who})?\n\nTodas as consultas de nomes do aparelho passam a ir para esse serviço. Dá para desfazer aqui.`)) call({ set: id });
  };

  const targets = apps.filter((a) => a.level !== 'baixo');

  return <>
    <section className="panel">
      <h3>Bloqueio na rede, sem root</h3>
      <p>Usa o DNS privado do próprio Android para barrar domínios em todos os apps. Não pega conexões feitas direto por endereço IP, e alguns apps param de mostrar conteúdo quando a publicidade é bloqueada.</p>
      {dns && <p className="muted">DNS privado do Android: modo {dns.mode}{dns.host ? `, ${dns.host}` : ''}.</p>}
      {dns && <div className="choices">{Object.entries(dns.providers).map(([id, p]) => <button key={id} aria-pressed={dns.active === id} disabled={working} onClick={() => choose(id, p)}>
        <strong>{p.label}</strong><span>{p.who}</span><span className="mono">{p.host}</span>{dns.active === id && <em>Ativo</em>}</button>)}</div>}
      <div className="actions">
        {dns?.saved && <button disabled={working} onClick={() => call({ set: 'restaurar' })}>Voltar ao DNS anterior</button>}
        {!dns && <button disabled={!connected || working} onClick={() => call({})}>Ler configuração atual</button>}
        {dns && <button disabled={working} onClick={() => call({ action: 'block-threats', huntSerial: serial })}>Bloquear domínios de ameaças da caçada</button>}
      </div>
      {error && <p className="alert" role="alert">{error}</p>}
    </section>

    <section className="panel">
      <h3>DNS local (dnsmasq / Technitium / Pi-hole)</h3>
      <p>Configure um servidor DNS local na sua rede para bloquear domínios personalizados. O DroidSentry gerencia a lista de bloqueio e gera o arquivo hosts.</p>
      <div className="actions">
        <label>Servidor <input type="text" value={ldServer} onChange={(e) => setLdServer(e.target.value)} placeholder="192.168.1.50" disabled={working} /></label>
        <label>Porta <input type="number" value={ldPort} onChange={(e) => setLdPort(Number(e.target.value))} disabled={working} /></label>
        <label><input type="checkbox" checked={ldEnabled} onChange={(e) => setLdEnabled(e.target.checked)} disabled={working} /> Ativar DNS local</label>
        <button className="primary" disabled={working || !connected} onClick={() => call({ action: 'local-dns', config: { enabled: ldEnabled, server: ldServer, port: ldPort } })}>Salvar configuração</button>
      </div>
      {localDns && <p className="muted">Salvo: {localDns.enabled ? `Ativo em ${localDns.server}:${localDns.port}` : 'Desativado'}.</p>}
      {localDns?.enabled && <div className="actions">
        <button onClick={() => call({ action: 'hosts-file' }).then(r => download(`hosts-${serial}.txt`, r.content))}>Baixar arquivo hosts (dnsmasq)</button>
        <button onClick={() => { call({ action: 'hosts-file' }).then(r => navigator.clipboard.writeText(r.content)); alert('Copiado!'); }}>Copiar hosts</button>
      </div>}
    </section>

    <section className="panel">
      <h3>Lista de bloqueio personalizada</h3>
      <p>Domínios para bloquear via DNS local. Use junto com um servidor DNS local (dnsmasq, Technitium, Pi-hole) configurado acima.</p>
      <div className="actions">
        <input type="text" value={newDomain} onChange={(e) => setNewDomain(e.target.value)} placeholder="ex: malware.example.com" disabled={working} />
        <button disabled={working || !newDomain.trim() || !connected} onClick={() => { call({ action: 'block-add', domain: newDomain.trim() }); setNewDomain(''); }}>Adicionar</button>
      </div>
      {blocklist.length > 0 && <div className="scroll">
        <table><thead><tr><th>Domínio</th><th>Ação</th></tr></thead>
        <tbody>{blocklist.map((d) => <tr key={d}><td className="mono">{d}</td><td><button className="danger" disabled={working} onClick={() => call({ action: 'block-remove', domain: d })}>Remover</button></td></tr>)}</tbody></table>
      </div>}
      {blocklist.length === 0 && <p className="muted">Nenhum domínio na lista. Adicione acima ou use "Bloquear domínios de ameaças" após uma caçada.</p>}
    </section>

    <section className="panel scroll">
      <h3>Conter apps suspeitos</h3>
      <p>Cada botão pede confirmação. Para remover um app, abra o detalhe dele: a desinstalação guarda o APK na quarentena.</p>
      {targets.length === 0 ? <p className="muted">Nenhum app suspeito na última verificação.</p> : <table>
        <thead><tr><th>App</th><th>Conter</th></tr></thead>
        <tbody>{targets.map((a) => <tr key={a.pkg}>
          <td><i className="dot" style={{ background: LEVEL[a.level].color }}>{LEVEL[a.level].icon}</i><button className="link" onClick={() => onOpen(a.pkg)}>{a.pkg}</button></td>
          <td><div className="actions">{QUICK.map(([id, label]) => <button key={id} disabled={!connected || !!busy} onClick={() => onAction(a, id, id === 'disable' ? label : `Bloquear: ${label.toLowerCase()}`)}>{label}</button>)}</div></td>
        </tr>)}</tbody>
      </table>}
    </section>
  </>;
}
