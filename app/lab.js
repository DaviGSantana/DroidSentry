'use client';
import { useEffect, useState } from 'react';

function Chain({ chain, onClass }) {
  return (
    <div className="chain">
      <h4>{chain.title}</h4>
      <ol>{chain.steps.map((s, i) => (
        <li key={i}>
          <strong>{s.text}</strong>
          <span>{s.source}: {s.cls ? <button className="link mono" onClick={() => onClass(s.cls)}>{s.where}</button> : <code className="mono">{s.where}</code>}</span>
        </li>
      ))}</ol>
    </div>
  );
}

function Disassembler({ report, target, api }) {
  const [query, setQuery] = useState('');
  const [list, setList] = useState(null);
  const [code, setCode] = useState(null);
  const [view, setView] = useState('java');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');

  const call = async (label, body, done) => {
    setBusy(label); setError('');
    try { done(await api('/api/code', { id: report.id, ...body })); } catch (e) { setError(e.message); }
    setBusy('');
  };
  const open = (cls) => call('Desmontando a classe…', { cls }, setCode);
  const search = (e) => { e.preventDefault(); call('Procurando classes…', { query }, setList); };
  useEffect(() => { if (target) open(target.cls); }, [target]); // eslint-disable-line react-hooks/exhaustive-deps

  const draft = () => {
    const url = URL.createObjectURL(new Blob([code.yara]));
    Object.assign(document.createElement('a'), { href: url, download: 'rascunho.yar' }).click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="panel" id="disassembler">
      <h3>Disassembler</h3>
      <form className="actions" onSubmit={search}>
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Parte do nome da classe ou do pacote" aria-label="Buscar classe" />
        <button disabled={!!busy}>Buscar classes</button>
      </form>
      <div role="status">{busy && <p className="busy">{busy}</p>}</div>
      {error && <p className="alert" role="alert">{error}</p>}
      {list && <>
        <p className="muted">{list.total} classes encontradas{list.total > list.classes.length ? `, mostrando ${list.classes.length}` : ''}.</p>
        <ul className="classes">{list.classes.map((c) => <li key={c}><button className="link mono" onClick={() => open(c)}>{c.slice(1, -1).replace(/\//g, '.')}</button></li>)}</ul>
      </>}
      {code && <>
        <h4 className="mono">{code.name}</h4>
        <p className="muted mono">estende {code.superclass}</p>
        <div className="actions">
          <button className={view === 'java' ? 'primary' : ''} onClick={() => setView('java')}>Java descompilado</button>
          <button className={view === 'smali' ? 'primary' : ''} onClick={() => setView('smali')}>Bytecode Dalvik</button>
          <button className={view === 'strings' ? 'primary' : ''} onClick={() => setView('strings')}>Strings ({code.strings.length})</button>
          <button disabled={!code.yara} onClick={draft}>Baixar rascunho YARA</button>
        </div>
        <pre className="code" tabIndex={0}>{view === 'strings' ? code.strings.join('\n') : code[view]}</pre>
        {view === 'java' && <p className="muted">A descompilação é aproximada. Em caso de dúvida, confira o bytecode.</p>}
      </>}
    </div>
  );
}

function Sandbox({ report, api }) {
  const [result, setResult] = useState(null);
  const [message, setMessage] = useState('');
  const [busy, setBusy] = useState(false);
  const sha256 = report.hashes[0].sha256;

  const call = async (body, done) => {
    setBusy(true); setMessage('');
    try { done(await api('/api/sandbox', body)); } catch (e) { setMessage(e.message); }
    setBusy(false);
  };
  const send = () => {
    if (!window.confirm('Enviar o APK principal ao VirusTotal?\n\nO arquivo fica disponível para o VirusTotal e seus parceiros, e o envio não pode ser desfeito. Não envie apps privados ou com dados pessoais.')) return;
    call({ upload: true, id: report.id, confirmed: true }, () => setMessage('Enviado. A execução na sandbox leva alguns minutos; consulte de novo depois. Nem todo arquivo gera relatório de comportamento.'));
  };

  return (
    <div className="panel">
      <h3>Análise dinâmica em sandbox</h3>
      <p>O que as sandboxes do VirusTotal observaram ao executar o APK principal. A consulta envia só o hash.</p>
      <div className="actions">
        <button className="primary" disabled={busy} onClick={() => call({ sha256 }, setResult)}>Consultar comportamento</button>
        <button disabled={busy} onClick={send}>Enviar APK para análise</button>
      </div>
      {busy && <p className="busy" role="status">Aguardando o VirusTotal…</p>}
      {message && <p className="warn" role="status">{message}</p>}
      {result && (result.sections.length === 0
        ? <p className="muted">Não há relatório de comportamento para este hash. Isso não indica que o app é seguro.</p>
        : result.sections.map((s) => <details key={s.title}><summary>{s.title} ({s.items.length})</summary><p className="mono">{s.items.map((i) => <span key={i}>{i.replace(/^http/, 'hxxp')}<br /></span>)}</p></details>))}
    </div>
  );
}

export function LabReport({ report, api }) {
  const [target, setTarget] = useState(null);
  const r = report.reverse;
  const onClass = (cls) => { setTarget({ cls }); document.getElementById('disassembler')?.scrollIntoView(); };
  const m = r?.manifest;
  const changed = report.changes && ['chains', 'behaviors', 'permissions', 'hidden'].flatMap((k) => report.changes[k]);

  return <>
    <div className="panel">
      <h3>{report.pkg}</h3>
      {m && <p className="muted">Versão {m.version}, SDK alvo {m.targetSdk}.{m.debuggable ? ' Compilado como depurável.' : ''}</p>}
      {report.hashes.map((h) => <p key={h.file} className="mono">{h.file}: {h.sha256}</p>)}
      {report.notes.map((n) => <p key={n} className="warn">{n}</p>)}
      {report.findings.length > 0 && <ul className="evidence">{report.findings.map((f) => <li key={f.detail}>{f.kind}: {f.detail}<span>+{f.points}</span></li>)}</ul>}
    </div>

    {r && <>
      <div className="panel">
        <h3>Cadeias de comportamento</h3>
        <p className="muted">Mostram o que o código é capaz de fazer. Não provam que os passos se ligam entre si nem que a intenção é maliciosa: abra cada classe para confirmar.</p>
        {r.chains.length === 0 ? <p>Nenhuma cadeia completa encontrada.</p> : r.chains.map((c) => <Chain key={c.id} chain={c} onClass={onClass} />)}
      </div>

      {changed?.length > 0 && <div className="panel">
        <h3>Novidades da versão {report.changes.from} para a {report.changes.to}</h3>
        <ul>{changed.map((c) => <li key={c}>{c}</li>)}</ul>
      </div>}

      {r.protection && <div className="panel">
        <h3>Empacotador e crypter: {r.protection.verdict}</h3>
        {r.protection.vendors.length > 0 && <p><strong>{r.protection.vendors.join(', ')}</strong></p>}
        {r.protection.reasons.length + r.protection.payloads.length + r.protection.anomalies.length === 0
          ? <p className="muted">Nenhum sinal conhecido. Um protetor novo ou feito sob medida pode não ser reconhecido.</p>
          : <ul>{[...r.protection.reasons, ...r.protection.payloads, ...r.protection.anomalies].map((x) => <li key={x}>{x}</li>)}</ul>}
      </div>}

      <div className="panel">
        <h3>Ocultação e regras YARA</h3>
        {r.concealment.length + r.yara.length === 0 && <p>Nada encontrado.</p>}
        <ul>
          {r.concealment.map((c) => <li key={c}>{c}</li>)}
          {r.yara.map((y) => <li key={y.rule}><strong>{y.rule}</strong>: {y.description} <span className="mono">{y.files.join(', ')}</span></li>)}
        </ul>
      </div>

      <div className="panel">
        <h3>APIs sensíveis no código</h3>
        <p className="muted">{r.stats.classes} classes analisadas, sem contar bibliotecas comuns.</p>
        {r.apis.map((a) => <details key={a.id}>
          <summary>{a.label} ({a.refs.length})</summary>
          <ul className="classes">{a.refs.map((ref) => <li key={ref.where + ref.api}><button className="link mono" onClick={() => onClass(ref.cls)}>{ref.where}</button> <span className="mono">chama {ref.api}</span></li>)}</ul>
        </details>)}
      </div>

      {m && <div className="panel">
        <h3>Manifest</h3>
        <details><summary>Permissões declaradas ({m.permissions.length})</summary><p className="mono">{m.permissions.join(', ')}</p></details>
        <details><summary>Componentes ({m.components.length}, {m.components.filter((c) => c.exported).length} exportados)</summary>
          <div className="scroll"><table>
            <thead><tr><th>Tipo</th><th>Nome</th><th>Exportado</th><th>Ações</th></tr></thead>
            <tbody>{m.components.map((c, i) => <tr key={i}><td>{c.type}</td><td className="mono">{c.name}</td><td>{c.exported ? 'sim' : 'não'}</td><td className="mono">{c.actions.join(', ')}</td></tr>)}</tbody>
          </table></div>
        </details>
      </div>}

      <Disassembler report={report} target={target} api={api} />
    </>}
    <Sandbox report={report} api={api} />
  </>;
}

export default function Lab({ reports, current, onSelect, onFile, onSystem, onAnalyzeSystem, systemList, busy, serial, api }) {
  const [filter, setFilter] = useState('');
  const keys = Object.keys(reports);
  const report = reports[current] ?? null;
  return <>
    <div className="panel">
      <h3>Laboratório de engenharia reversa</h3>
      <p>Analise um app pelo painel de detalhes, ou abra aqui um arquivo APK do PC. Nada é executado.</p>
      <input type="file" accept=".apk" disabled={!!busy} aria-label="Abrir um APK do PC" onChange={(e) => { if (e.target.files[0]) onFile(e.target.files[0]); e.target.value = ''; }} />
      {keys.length > 0 && <div className="actions picker">{keys.map((k) => <button key={k} className={k === current ? 'primary' : ''} onClick={() => onSelect(k)}>{k}</button>)}</div>}
      <details>
        <summary>Apps de sistema (somente análise)</summary>
        {!serial ? <p className="muted">Selecione um aparelho.</p> : <>
          <p className="muted">Útil para procurar malware pré-instalado. Não há botões de limpeza aqui, porque remover um app de sistema pode quebrar o aparelho.</p>
          {!systemList ? <button disabled={!!busy} onClick={onSystem}>Listar apps de sistema</button> : <>
            <input placeholder="Filtrar" aria-label="Filtrar apps de sistema" value={filter} onChange={(e) => setFilter(e.target.value)} />
            <ul className="classes">{systemList.filter((p) => p.includes(filter)).map((p) => <li key={p}><button className="link mono" disabled={!!busy} onClick={() => onAnalyzeSystem(p)}>{p}</button></li>)}</ul>
          </>}
        </>}
      </details>
    </div>
    {report && <LabReport key={report.id} report={report} api={api} />}
  </>;
}
