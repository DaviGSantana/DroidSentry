'use client';
import { useEffect, useRef, useState } from 'react';
import { Badge, Gauge, LEVEL } from './charts';

const BEHAVIOR = ['accessibility', 'admin', 'hidden', 'sideload'];

// Veredito descreve o que há de evidência, sem prometer mais do que ela sustenta
export function verdict(app) {
  const family = app.findings.filter((f) => ['Pacote', 'Hash', 'Certificado', 'Domínio', 'Conexão'].includes(f.kind) && f.points >= 50).map((f) => /(?:listado como|amostra de|certificado de) (.+)$/.exec(f.detail)?.[1] ?? /\((.+)\)$/.exec(f.detail)?.[1]).find(Boolean);
  if (family) return `${LEVEL[app.level].label}: indicadores de ${family}`;
  return app.level === 'baixo' ? 'Nenhum indício forte encontrado' : `${LEVEL[app.level].label}: precisa de análise`;
}

const GUIDE = [
  ['Forçar parada', 'Encerra o app agora. Ele pode voltar a rodar sozinho.'],
  ['Bloquear sobreposição', 'Impede o app de desenhar sobre outros. Útil contra janelas de anúncio.'],
  ['Desativar', 'O app continua no aparelho, mas não roda. Dá para reativar.'],
  ['Desinstalar', 'Remove o app e seus dados. O APK fica na quarentena.'],
];

export default function Drawer({ app, report, signals, history, busy, error, onClose, onAnalyze, onAction, onVirusTotal, onEvidence, onLab, vt }) {
  const ref = useRef(null);
  const [confirm, setConfirm] = useState(null); // texto digitado, ou null
  const [safe, setSafe] = useState(false);
  // Apps de vigilância: quem instalou pode perceber a remoção
  const watching = app.findings.some((f) => !['Disfarce', 'Mudança recente', 'Publicidade', 'Anúncio capturado'].includes(f.kind)) || app.signals.accessibility || app.signals.admin;
  useEffect(() => { if (!ref.current.open) ref.current.showModal(); }, []);
  useEffect(() => { setConfirm(null); setSafe(false); }, [app.pkg]);

  const active = signals.filter((s) => app.signals[s.id]);
  const group = (title, items) => items.length > 0 && <>
    <h4>{title}</h4>
    <ul className="evidence">{items.map((s) => <li key={s.id}>{s.label}<span>+{s.points}</span></li>)}</ul>
  </>;

  return (
    <dialog ref={ref} className="drawer" onClose={onClose} aria-labelledby="drawer-title">
      <div className="drawer-body">
        <button className="close" onClick={() => ref.current.close()}>Fechar</button>
        <h3 id="drawer-title">{app.pkg}</h3>
        {app.trusted && <p className="muted">{app.trusted}.</p>}
        <p className="muted">Versão {app.version ?? '?'}. Instalador: {app.installer && app.installer !== 'null' ? app.installer : 'desconhecido'}.</p>
        <div className="verdict" style={{ borderColor: LEVEL[app.level].color }}>
          <Gauge value={app.score} level={app.level} />
          <div><strong>{verdict(app)}</strong><Badge level={app.level} /></div>
        </div>
        {busy && <p className="busy" role="status">{busy}</p>}
        {error && <p className="alert" role="alert">{error}</p>}

        {app.findings.length > 0 && <>
          <h4>Indicadores encontrados</h4>
          <ul className="evidence">{app.findings.map((f) => <li key={f.detail}>{f.kind}: {f.detail}<span>+{f.points}</span></li>)}</ul>
        </>}
        {group('Comportamento suspeito', active.filter((s) => BEHAVIOR.includes(s.id)))}
        {group('Permissões críticas', active.filter((s) => !BEHAVIOR.includes(s.id)))}

        <h4>Histórico deste app</h4>
        {history.length === 0 ? <p className="muted">Sem eventos registrados.</p> : <ul className="evidence">{history.map((e, i) => <li key={i}>{e.text}<span>{new Date(e.at).toLocaleDateString('pt-BR')}</span></li>)}</ul>}

        <h4>APK</h4>
        {report ? <>
          {report.hashes.map((h) => (
            <div key={h.file} className="hash">
              <p className="mono">{h.file}<br />{h.sha256}</p>
              <button disabled={!!busy} onClick={() => onVirusTotal(h.sha256)}>Consultar no VirusTotal</button>
              {vt[h.sha256] && <p><strong>{!vt[h.sha256].known ? 'Hash desconhecido pelo VirusTotal (isso não prova que é seguro).'
                : `${vt[h.sha256].malicious} de ${vt[h.sha256].total} motores marcam como malicioso, ${vt[h.sha256].suspicious} como suspeito.`}</strong></p>}
            </div>
          ))}
          <button className="primary" onClick={onLab}>Abrir no laboratório</button>
          {report.certs.map((c) => <p key={c} className="mono">Certificado SHA-1<br />{c}</p>)}
          {report.notes.map((n) => <p key={n} className="warn">{n}</p>)}
        </> : <button disabled={!!busy} onClick={onAnalyze}>Analisar APK</button>}

        <details><summary>O que cada ação faz</summary><dl>{GUIDE.map(([t, d]) => <div key={t}><dt>{t}</dt><dd>{d}</dd></div>)}</dl></details>
        <details><summary>Permissões concedidas ({app.granted.length})</summary><p className="mono">{app.granted.join(', ') || 'Nenhuma lida'}</p></details>
      </div>

      <footer>
        {confirm === null ? <div className="actions">
          <button disabled={!!busy} onClick={onEvidence}>Salvar evidências</button>
          {[['stop', 'Forçar parada'], ['block-overlay', 'Bloquear sobreposição'], ['block-notifications', 'Bloquear notificações'], ['disable', 'Desativar'], ['enable', 'Reativar']].map(([id, label]) => (
            <button key={id} disabled={!!busy} onClick={() => onAction(id, label)}>{label}</button>
          ))}
          <button className="danger" disabled={!!busy} onClick={() => setConfirm('')}>Desinstalar</button>
        </div> : <div className="confirm">
          {watching && <div className="safety">
            <strong>Antes de remover, pense na sua segurança</strong>
            <p>Se alguém pode ter instalado isto para vigiar você, essa pessoa pode perceber a remoção, e desinstalar apaga provas. Se há risco, procure ajuda primeiro, usando outro aparelho. No Brasil: Ligue 180 (atendimento à mulher) ou 190 em emergência.</p>
            <button onClick={onEvidence}>Salvar evidências antes</button>
            <label><input type="checkbox" checked={safe} onChange={(e) => setSafe(e.target.checked)} /> É seguro remover agora</label>
          </div>}
          <label htmlFor="confirm">O APK vai para a quarentena, mas os dados do app serão perdidos. Digite DESINSTALAR para confirmar.</label>
          <input id="confirm" autoFocus autoComplete="off" value={confirm} onChange={(e) => setConfirm(e.target.value)} />
          <div className="actions">
            <button onClick={() => setConfirm(null)}>Cancelar</button>
            <button className="danger" disabled={!!busy || confirm !== 'DESINSTALAR' || (watching && !safe)} onClick={() => { setConfirm(null); onAction('uninstall', 'Desinstalar'); }}>Desinstalar</button>
          </div>
        </div>}
      </footer>
    </dialog>
  );
}
