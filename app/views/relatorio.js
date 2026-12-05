'use client';
import { LEVEL } from '../charts';
import { download } from '../client';

const ENT = { '&': '&#38;', '<': '&#60;', '>': '&#62;', '"': '&#34;' };
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ENT[c] ?? ('&#' + '39;'));
const when = (iso) => new Date(iso).toLocaleString('pt-BR');

function buildHtml({ data, audits, reports, timeline }) {
  const apps = data.apps;
  const count = (l) => apps.filter((a) => a.level === l).length;
  const suspect = apps.filter((a) => a.level !== 'baixo');
  const rows = suspect.map((a) => `<tr>
    <td>${esc(a.pkg)}</td>
    <td>${esc(LEVEL[a.level].label)}</td>
    <td class="n">${a.score}</td>
    <td>${esc(a.findings.map((f) => `${f.kind}: ${f.detail}`).join('; ') || '—')}</td>
  </tr>`).join('');
  const audit = audits?.checks?.length ? `<h2>Auditoria de configuração (índice ${esc(audits.index ?? '—')})</h2><table>
    <tr><th>Verificação</th><th>Estado</th><th>O que foi visto</th><th>O que fazer</th></tr>
    ${audits.checks.map((c) => `<tr><td>${esc(c.title ?? c.id ?? '')}</td><td>${esc(c.status ?? '')}</td><td>${esc(c.detail ?? '')}</td><td>${esc(c.fix ?? '')}</td></tr>`).join('')}
  </table>` : '';
  const linhas = timeline.slice(0, 300).map((e) => `<tr><td>${esc(when(e.at))}</td><td>${esc(e.type)}</td><td>${esc(e.pkg ?? '')}</td><td>${esc(e.text)}</td></tr>`).join('');
  const apks = Object.entries(reports ?? {}).map(([pkg, r]) => `<tr><td>${esc(pkg)}</td><td>${esc(r.hashes?.[0]?.sha256 ?? '')}</td><td>${r.complete ? 'completa' : 'incompleta'}</td><td>${esc((r.findings ?? []).map((f) => f.detail).join('; '))}</td></tr>`).join('');

  return `<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Relatório DroidSentry — ${esc(data.device.model)}</title>
<style>
 body{font:14px/1.5 'Segoe UI',system-ui,sans-serif;color:#1b232c;margin:32px;max-width:1000px}
 h1{font-size:22px;margin:0 0 2px} h2{font-size:16px;margin:26px 0 8px}
 .lead{color:#5b6673;margin:0 0 18px}
 table{width:100%;border-collapse:collapse;margin:8px 0 16px;font-size:13px}
 th,td{border-bottom:1px solid #d7dce2;padding:6px 8px;text-align:left;vertical-align:top}
 th{background:#f5f6f8}
 td.n{text-align:right;font-variant-numeric:tabular-nums}
 .cards{display:flex;flex-wrap:wrap;gap:10px;margin:10px 0 18px}
 .card{border:1px solid #d7dce2;border-radius:6px;padding:10px 14px;min-width:130px}
 .card b{display:block;font-size:22px}
 .card span{color:#5b6673;font-size:12px}
 .alerta{border-left:4px solid #e2a008;background:#fdf7e8;padding:8px 12px;margin:8px 0}
 footer{margin-top:30px;border-top:1px solid #d7dce2;padding-top:10px;color:#5b6673;font-size:12px}
 @media print{ body{margin:12px} }
</style></head><body>
<h1>DroidSentry — relatório de verificação</h1>
<p class="lead">${esc(data.device.brand)} ${esc(data.device.model)} · Android ${esc(data.device.android)} · patch ${esc(data.device.patch)} ·
aparelho ${esc(data.device.serial)} · verificado em ${esc(when(data.at))}</p>

<div class="cards">
 <div class="card"><b>${apps.length}</b><span>apps do usuário</span></div>
 <div class="card"><b>${count('confirmado')}</b><span>ameaças confirmadas</span></div>
 <div class="card"><b>${count('alto')}</b><span>risco alto</span></div>
 <div class="card"><b>${count('atencao')}</b><span>pedem atenção</span></div>
 <div class="card"><b>${apps.filter((a) => a.analyzed).length}</b><span>APKs analisados</span></div>
 <div class="card"><b>${Number(data.iocs).toLocaleString('pt-BR')}</b><span>indicadores carregados</span></div>
</div>

${data.warnings.length ? `<h2>Avisos da verificação</h2>${data.warnings.map((w) => `<p class="alerta">${esc(w)}</p>`).join('')}` : ''}

<h2>Aplicativos com sinais relevantes (${suspect.length})</h2>
${suspect.length ? `<table><tr><th>Pacote</th><th>Nível</th><th>Pontos</th><th>Motivos</th></tr>${rows}</table>` : '<p>Nenhum app com indícios fortes.</p>'}

${audit}

${apks ? `<h2>Análises de APK</h2><table><tr><th>Pacote</th><th>SHA-256</th><th>Estado</th><th>Achados</th></tr>${apks}</table>` : ''}

<h2>Linha do tempo</h2>
${linhas ? `<table><tr><th>Quando</th><th>Tipo</th><th>Pacote</th><th>Detalhe</th></tr>${linhas}</table>` : '<p>Sem eventos registrados.</p>'}

<footer>
 Relatório gerado pelo DroidSentry em ${esc(new Date().toISOString())}.<br>
 Uso restrito a aparelhos próprios ou com autorização explícita e documentada do dono. Este relatório é uma triagem
 técnica e não substitui uma perícia formal.
</footer>
</body></html>`;
}

function csvCell(v) {
  const s = String(v ?? '');
  return /[";\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

export default function Relatorio({ data, audits, reports, timeline }) {
  const apps = data.apps;
  const count = (l) => apps.filter((a) => a.level === l).length;
  const suspect = apps.filter((a) => a.level !== 'baixo');
  const stamp = data.at.slice(0, 10);

  const exportJson = () => download(`droidsentry-${data.device.model}-${stamp}.json`,
    JSON.stringify({ ...data, auditoria: audits, apkReports: reports }, null, 2));

  const exportHtml = () => download(`droidsentry-${data.device.model}-${stamp}.html`,
    buildHtml({ data, audits, reports, timeline }));

  const exportCsv = () => download(`droidsentry-linha-do-tempo-${stamp}.csv`,
    ['quando;tipo;pacote;detalhe', ...timeline.map((e) => [when(e.at), e.type, e.pkg ?? '', e.text].map(csvCell).join(';'))].join('\n'));

  const exportFindings = () => download(`droidsentry-achados-${stamp}.csv`,
    ['pacote;nivel;pontos;achado', ...suspect.flatMap((a) => a.findings.map((f) => [a.pkg, a.level, a.score, `${f.kind}: ${f.detail}`].map(csvCell).join(';')))].join('\n'));

  return <>
    <section className="panel">
      <h3>Exportar</h3>
      <div className="actions">
        <button className="primary" onClick={exportHtml}>Relatório HTML (para imprimir ou anexar)</button>
        <button onClick={exportJson}>Dados brutos (JSON)</button>
        <button onClick={exportFindings}>Achados (CSV)</button>
        <button onClick={exportCsv}>Linha do tempo (CSV)</button>
      </div>
      <p className="muted" style={{ marginTop: 10 }}>O relatório HTML é um documento independente, pronto para virar PDF pelo navegador (Ctrl+P).</p>
    </section>

    <section className="panel">
      <h3>Resumo da verificação</h3>
      <dl className="kv">
        <div><dt>Aparelho</dt><dd>{data.device.brand} {data.device.model}</dd></div>
        <div><dt>Android</dt><dd>{data.device.android} (patch {data.device.patch})</dd></div>
        <div><dt>Boot verificado</dt><dd>{data.device.bootloader}</dd></div>
        <div><dt>Root</dt><dd>{data.device.root ? 'Binário su presente' : 'Sem su visível'}</dd></div>
        <div><dt>Verificado em</dt><dd>{when(data.at)}</dd></div>
        <div><dt>Indicadores</dt><dd>{Number(data.iocs).toLocaleString('pt-BR')}</dd></div>
        <div><dt>Regras YARA</dt><dd>{data.yara ? 'Aplicadas' : 'Indisponíveis neste PC'}</dd></div>
        <div><dt>Apps analisados a fundo</dt><dd>{apps.filter((a) => a.analyzed).length} de {apps.length}</dd></div>
      </dl>
    </section>

    <section className="panel">
      <h3>Distribuição de risco</h3>
      <ul className="chips">
        {Object.entries(LEVEL).map(([id, l]) => <li key={id}>{l.label}: <strong>{count(id)}</strong></li>)}
      </ul>
      {data.warnings.length > 0 && <>
        <h4>Avisos</h4>
        <ul>{data.warnings.map((w) => <li key={w}>{w}</li>)}</ul>
      </>}
      {suspect.length === 0 && <p className="muted">Nenhum app com indícios fortes nesta verificação.</p>}
    </section>
  </>;
}
