'use client';

const TYPES = {
  ameaca: ['✕', '#d03b3b'], ganhou: ['▲', '#ec835a'], novo: ['+', '#fab219'], instalado: ['+', '#fab219'],
  atualizado: ['↻', '#9db4c6'], removido: ['−', '#9db4c6'], perdeu: ['✓', '#0ca30c'],
};

// Junta datas do próprio Android, mudanças entre verificações e registros importados
export function buildTimeline(data, imported) {
  const events = [];
  for (const a of data?.apps ?? []) {
    const add = (type, text, when) => when && events.push({ type, pkg: a.pkg, text, at: new Date(when.replace(' ', 'T')).toISOString() });
    add('instalado', 'Instalado (data informada pelo Android)', a.firstInstall);
    if (a.lastUpdate !== a.firstInstall) add('atualizado', 'Última atualização (data informada pelo Android)', a.lastUpdate);
  }
  return [...events, ...(data?.changes ?? []), ...(imported?.events ?? [])].sort((a, b) => b.at.localeCompare(a.at));
}

export default function Timeline({ events, imported, flagged, busy, onImport, onOpen }) {
  const [only, rest] = [events.filter((e) => e.type === 'ameaca' || flagged.has(e.pkg)), events];
  const list = (items) => <ol className="timeline">
    {items.slice(0, 300).map((e, i) => {
      const [icon, color] = TYPES[e.type] ?? TYPES.atualizado;
      return <li key={i}>
        <i style={{ background: color }} aria-hidden="true">{icon}</i>
        <time>{new Date(e.at).toLocaleString('pt-BR')}</time>
        <div>{flagged.has(e.pkg) ? <button className="link" onClick={() => onOpen(e.pkg)}>{e.pkg}</button> : <strong>{e.pkg ?? 'aparelho'}</strong>}
          <span>{e.text}{e.since ? ` (entre ${new Date(e.since).toLocaleString('pt-BR')} e a data ao lado)` : ''}</span></div>
      </li>;
    })}
  </ol>;

  return <>
    <div className="panel">
      <h3>Registros de intrusão do Android</h3>
      <p>Opcional. Só existem no Android 16 ou superior, em aparelhos compatíveis, com Proteção Avançada e Registro de intrusões ativados antes. Exporte pelo celular, copie para o PC e importe aqui.</p>
      <input type="file" multiple accept=".txt,.zip" disabled={!!busy} aria-label="Importar registros de intrusão" onChange={(e) => { onImport([...e.target.files]); e.target.value = ''; }} />
      {imported && <p className="muted">{imported.count.linhas} linhas lidas, {imported.count.ignoradas} ignoradas, {imported.count.dns} consultas DNS, {imported.count.conexoes} conexões, {imported.count.adb} comandos ADB, {imported.events.filter((e) => e.type === 'ameaca').length} correspondências com indicadores.</p>}
    </div>
    <div className="panel">
      <h3>Apps que pedem atenção</h3>
      {only.length ? list(only) : <p className="muted">Nenhum evento de apps suspeitos.</p>}
    </div>
    <details className="panel">
      <summary>Todos os eventos ({rest.length})</summary>
      {list(rest)}
    </details>
    <p className="muted">As mudanças de permissão aparecem a partir da segunda verificação: o programa compara com a anterior e não sabe o momento exato.</p>
  </>;
}
