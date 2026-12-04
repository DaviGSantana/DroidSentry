'use client';
import { Donut, HBars, LEVEL } from '../charts';

export default function Dashboard({ data, status, count, onOpen, onAnalyzeSuspects, busy }) {
  const apps = data.apps;
  const suspicious = apps.filter((a) => a.level !== 'baixo');
  const ads = apps.filter((a) => a.findings.some((f) => f.kind === 'Publicidade' || f.kind === 'Anúncio capturado'));
  const packed = apps.filter((a) => a.findings.some((f) => ['Empacotador', 'Crypter', 'Carga oculta', 'Antianálise'].includes(f.kind)));
  return <>
    <section className="status" style={{ borderColor: LEVEL[status.level].color }}>
      <i style={{ background: LEVEL[status.level].color }} aria-hidden="true">{LEVEL[status.level].icon}</i>
      <div>
        <h3>{status.title}</h3>
        <p>{data.device.brand} {data.device.model}, Android {data.device.android}, patch {data.device.patch}. Boot {data.device.bootloader}. {data.device.root ? 'Binário su encontrado.' : 'Sem su visível.'}
          {' '}Não garante que o aparelho está limpo.{data.yara ? '' : ' Regras YARA não estão sendo aplicadas neste PC.'}</p>
      </div>
      {suspicious.length > 0 && <button className="primary" disabled={!!busy} onClick={() => onAnalyzeSuspects(suspicious)}>Analisar os {suspicious.length} suspeitos</button>}
    </section>
    <section className="tally">
      <div><strong>{apps.length}</strong>apps do usuário</div>
      <div className={count('confirmado') + count('alto') ? 'hot' : ''}><strong>{count('confirmado') + count('alto')}</strong>confirmados ou risco alto</div>
      <div><strong>{ads.length}</strong>com indícios de publicidade invasiva</div>
      <div className={packed.length ? 'hot' : ''}><strong>{packed.length}</strong>empacotados ou com carga oculta</div>
      <div><strong>{apps.filter((a) => a.analyzed).length}</strong>APKs analisados a fundo</div>
    </section>
    <div className="grid">
      <Donut count={count} total={apps.length} />
      <figure className="panel">
        <figcaption>Investigar primeiro</figcaption>
        {suspicious.length === 0 ? <p className="muted">Nenhum app com sinais relevantes.</p> : <table>
          <thead><tr><th>App</th><th>Principal motivo</th><th className="num">Pontos</th></tr></thead>
          <tbody>{suspicious.slice(0, 8).map((a) => <tr key={a.pkg}>
            <td><i className="dot" style={{ background: LEVEL[a.level].color }} title={LEVEL[a.level].label}>{LEVEL[a.level].icon}</i><button className="link" onClick={() => onOpen(a.pkg)}>{a.pkg}</button></td>
            <td>{[...a.findings].sort((x, y) => y.points - x.points)[0]?.detail ?? data.signals.filter((s) => a.signals[s.id]).map((s) => s.label).join(', ')}</td>
            <td className="num">{a.score}</td>
          </tr>)}</tbody>
        </table>}
      </figure>
    </div>
    <HBars labelWidth={260} title="Apps por sinal detectado" empty="Nenhum sinal detectado."
      data={data.signals.map((s) => ({ name: s.label, value: apps.filter((a) => a.signals[s.id]).length })).filter((d) => d.value)} />
  </>;
}
