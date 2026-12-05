'use client';
import { useCallback, useEffect, useRef, useState } from 'react';
import { LEVEL } from './charts';
import Drawer, { verdict } from './drawer';
import Connection from './connection';
import Lab from './lab';
import Timeline, { buildTimeline } from './timeline';
import Dashboard from './views/dashboard';
import Apps from './views/apps';
import Hunt from './views/hunt';
import Network from './views/network';
import Audit from './views/audit';
import Block from './views/block';
import Intel from './views/intel';
import PCAPdroid from './views/pcapdroid';
import Relatorio from './views/relatorio';
import { api, download } from './client';
import { score } from '../lib/score';

const STATE_HELP = {
  unauthorized: 'aceite "Permitir depuração USB" no celular',
  offline: 'reconecte o cabo',
  reconectando: 'reconectando…',
  flapping: 'conexão instável',
  device: 'conectado',
};

const STABLE_MS = 5000;
const MAX_SCAN_RETRY = 3;
const NAV = [
  ['Monitorar', ['Painel', 'Aplicativos', 'Conexão USB', 'Relatórios']],
  ['Investigar', ['Caçada ao vivo', 'PCAPdroid', 'Infraestrutura', 'Linha do tempo', 'Laboratório', 'Inteligência']],
  ['Proteger', ['Auditoria', 'Bloqueio', 'Quarentena']],
];
const TABS = NAV.flatMap(([, items]) => items);
// telas que fazem sentido sem verificação
const FREE = new Set(['Conexão USB', 'Laboratório', 'Inteligência', 'Quarentena', 'Caçada ao vivo', 'PCAPdroid', 'Auditoria', 'Bloqueio']);

// Ícones das seções (traço de 16px, acompanham a cor do texto)
const ICONS = {
  'Painel': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3"><rect x="2" y="2" width="5.5" height="5.5" rx="1" /><rect x="9" y="2" width="5" height="5.5" rx="1" /><rect x="2" y="9" width="5.5" height="5" rx="1" /><rect x="9" y="9" width="5" height="5" rx="1" /></svg>,
  'Aplicativos': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round"><path d="M8 1.6 14 5v6L8 14.4 2 11V5z" /><path d="M2 5l6 3.4L14 5M8 8.4v6" /></svg>,
  'Conexão USB': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"><path d="M6 1.6v4M10 1.6v4M4 5.6h8v1.9a4 4 0 0 1-4 4 4 4 0 0 1-4-4z" /><path d="M8 11.5v3" /></svg>,
  'Relatórios': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round"><path d="M4 1.6h5l3 3v9.8H4z" /><path d="M9 1.6v3h3M6 8h4M6 11h4" /></svg>,
  'Caçada ao vivo': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"><circle cx="8" cy="8" r="6" /><circle cx="8" cy="8" r="2.4" /><path d="M8 8l4.2-4.2" /></svg>,
  'PCAPdroid': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round"><path d="M1.4 8h2l1.5-4.2 2 8.4 2-6 1.5 3.6 1.5-1.8h2.6" /></svg>,
  'Infraestrutura': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3"><circle cx="8" cy="3" r="1.8" /><circle cx="3" cy="13" r="1.8" /><circle cx="13" cy="13" r="1.8" /><path d="M8 4.8v3M8 7.8 4 11.3M8 7.8l4 3.5" /></svg>,
  'Linha do tempo': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"><circle cx="8" cy="8" r="6" /><path d="M8 4.4V8l2.6 1.8" /></svg>,
  'Laboratório': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round"><path d="M6.4 1.6v4L2.4 12a1.6 1.6 0 0 0 1.4 2.4h8.4A1.6 1.6 0 0 0 13.6 12L9.6 5.6v-4M5.4 1.6h5.2M4 10.2h8" /></svg>,
  'Inteligência': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"><path d="M8 2a3 3 0 0 0-3 3v.4A2.6 2.6 0 0 0 3.5 8 2.6 2.6 0 0 0 5 10.6V11a3 3 0 0 0 6 0v-.4A2.6 2.6 0 0 0 12.5 8 2.6 2.6 0 0 0 11 5.4V5a3 3 0 0 0-3-3z" /><path d="M8 2v9.4" /></svg>,
  'Auditoria': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round"><path d="M6 2.6H4.6a1 1 0 0 0-1 1v9.8a1 1 0 0 0 1 1h6.8a1 1 0 0 0 1-1V3.6a1 1 0 0 0-1-1H10" /><rect x="6" y="1.2" width="4" height="2.8" rx=".8" /><path d="M5.6 8.2 7.3 10l3.2-3.4" /></svg>,
  'Bloqueio': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round"><path d="M8 1.5 13.4 3.5v4c0 3.2-2.2 5.4-5.4 6.5-3.2-1.1-5.4-3.3-5.4-6.5v-4z" /><path d="M5.8 5.8l4.4 4.4M10.2 5.8l-4.4 4.4" /></svg>,
  'Quarentena': <svg viewBox="0 0 16 16" width="15" height="15" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round" strokeLinejoin="round"><rect x="1.8" y="2.8" width="12.4" height="3.4" rx=".9" /><path d="M3 6.2v6.2a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1V6.2M6.4 9.2h3.2" /></svg>,
};

// Reaplica a pontuação quando a análise do APK traz novos achados
function rescore(app, extra) {
  const findings = [...app.findings.filter((f) => !extra.some((e) => e.detail === f.detail)), ...extra];
  return { ...app, findings, ...score(app.signals, findings, app.trusted) };
}

export default function Page() {
  const [link, setLink] = useState({ devices: [], events: [], drops: 0, linked: false });
  const devices = link.devices;
  const [audits, setAudits] = useState(null);
  const [serial, setSerial] = useState('');
  const [data, setData] = useState(null);
  const [reports, setReports] = useState({});
  const [tab, setTabState] = useState('Painel');
  const setTab = useCallback((t) => { setTabState(t); try { localStorage.setItem('ds-tab', t); } catch { /* modo privado */ } }, []);
  const [theme, setTheme] = useState('auto');
  const [about, setAbout] = useState(null);
  const aboutRef = useRef(null);
  const [selected, setSelected] = useState(null);
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const [vault, setVault] = useState([]);
  const [vt, setVt] = useState({});
  const [imported, setImported] = useState(null);
  const [labKey, setLabKey] = useState(null);
  const [uploads, setUploads] = useState({});
  const [systemList, setSystemList] = useState(null);

  const loadVault = useCallback(async () => {
    try { setVault((await api('/api/quarantine')).items); } catch (e) { setError(e.message); }
  }, []);
  useEffect(() => { loadVault(); }, [loadVault]);

  // Restaura a última tela usada e o tema escolhido
  useEffect(() => {
    try {
      const saved = localStorage.getItem('ds-tab');
      if (saved && TABS.includes(saved)) setTabState(saved);
      setTheme(localStorage.getItem('ds-theme') || 'auto');
    } catch { /* modo privado: segue o padrão */ }
  }, []);

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const apply = () => { document.documentElement.dataset.theme = theme === 'auto' ? (mq.matches ? 'dark' : 'light') : theme; };
    apply();
    if (theme !== 'auto') return;
    mq.addEventListener('change', apply);
    return () => mq.removeEventListener('change', apply);
  }, [theme]);

  const cycleTheme = () => {
    const order = ['light', 'dark', 'auto'];
    const next = order[(order.indexOf(theme) + 1) % order.length];
    setTheme(next);
    try { localStorage.setItem('ds-theme', next); } catch { /* modo privado */ }
  };

  useEffect(() => {
    api('/api/about').then(setAbout).catch(() => { /* a tela funciona sem a versão */ });
  }, []);

  // Atalhos: Alt+1..9 troca de seção, Ctrl+K foca a busca de apps
  useEffect(() => {
    const onKey = (e) => {
      if (e.altKey && !e.ctrlKey && !e.metaKey) {
        const n = Number(e.key);
        if (n >= 1 && n <= 9 && TABS[n - 1]) { e.preventDefault(); setTab(TABS[n - 1]); }
        return;
      }
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setTab('Aplicativos');
        setTimeout(() => window.dispatchEvent(new Event('ds:focus-search')), 60);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [setTab]);

  const run = async (label, fn) => {
    setBusy(label); setError('');
    try { await fn(); } catch (e) { setError(e.message); }
    setBusy('');
  };

  // O servidor já escuta o USB; aqui só se lê o estado em memória
  const polling = useRef(false);
  const [linkError, setLinkError] = useState('');
  const refresh = useCallback(async () => {
    if (polling.current) return;
    polling.current = true;
    try { const next = await api('/api/devices'); setLink(next); setLinkError(next.error); }
    catch (e) { setLinkError(e.message); }
    polling.current = false;
  }, []);
  useEffect(() => { refresh(); const t = setInterval(refresh, 1000); return () => clearInterval(t); }, [refresh]);

  const pick = (s) => { setSerial(s); setData(null); setReports({}); setSelected(null); setAudits(null); setImported(null); setSystemList(null); setLabKey(null); };
  const scan = () => run('Lendo o aparelho…', async () => { setData(await api('/api/scan', { serial })); setSelected(null); });

  const online = devices.filter((d) => d.state === 'device');
  // Estado estável: device por 5s sem flapping
  const [stableSerial, setStableSerial] = useState('');
  const stableSince = useRef(0);
  const prevStableSerial = useRef('');

  useEffect(() => {
    const dev = devices.find(d => d.serial === serial);
    const now = Date.now();
    if (dev && dev.state === 'device') {
      if (stableSince.current === 0) stableSince.current = now;
      else if (now - stableSince.current >= STABLE_MS && stableSerial !== serial) {
        setStableSerial(serial);
        setError(''); // limpa erro ao estabilizar
      }
    } else {
      stableSince.current = 0;
      if (stableSerial === serial) setStableSerial('');
    }
    // Limpa erro quando reconecta (serial mudou para um que está estável)
    if (stableSerial && stableSerial !== prevStableSerial.current) {
      setError('');
      prevStableSerial.current = stableSerial;
    }
  }, [devices, serial, stableSerial]);

  const connected = stableSerial === serial;

  // Um só aparelho pronto: seleciona sozinho (também quando o anterior saiu)
  useEffect(() => {
    if (!busy && !connected && online.length === 1 && online[0].serial !== serial) pick(online[0].serial);
  });

  // Verifica ao estabilizar; auto-retry se falhar
  const [scanRetry, setScanRetry] = useState(0);
  const scanned = useRef('');
  useEffect(() => {
    if (connected && !busy && !data && scanned.current !== serial) {
      scanned.current = serial;
      setScanRetry(0);
      scan();
    }
    // Reset scanned quando serial muda
    if (serial && scanned.current !== serial) {
      scanned.current = '';
    }
  }, [connected, serial, scanRetry]);

  // Retry automático do scan se falhar (apenas leitura, max 3)
  useEffect(() => {
    if (error && scanRetry < MAX_SCAN_RETRY && connected && !busy) {
      const timer = setTimeout(() => {
        setScanRetry(r => r + 1);
        scan();
      }, 3000 * (scanRetry + 1));
      return () => clearTimeout(timer);
    }
    // Reset retry quando conecta ou erro limpa
    if (!error || !connected) setScanRetry(0);
  }, [error, scanRetry, connected, busy]);

  const analyze = async (pkg) => {
    const r = await api('/api/analyze', { serial, pkg });
    setReports((old) => ({ ...old, [pkg]: r }));
    setData((d) => ({ ...d, apps: d.apps.map((a) => (a.pkg === pkg ? { ...rescore(a, r.findings), analyzed: r.complete, incomplete: !r.complete } : a)).sort((a, b) => b.score - a.score) }));
  };

  const analyzeMany = (list) => run('Analisando APKs…', async () => {
    const failed = [];
    for (const [i, a] of list.entries()) {
      setBusy(`Analisando APK ${i + 1} de ${list.length}: ${a.pkg}`);
      try { await analyze(a.pkg); } catch (e) {
        failed.push(`${a.pkg} (${e.message})`);
        setData((d) => ({ ...d, apps: d.apps.map((x) => (x.pkg === a.pkg ? { ...x, analyzed: false, incomplete: true } : x)) }));
      }
    }
    if (failed.length) throw new Error(`Não analisados: ${failed.join('; ')}`);
  });

  const act = (target, action, label) => {
    if (action !== 'uninstall' && !window.confirm(`${label}: ${target.pkg}?`)) return;
    run(`${label}…`, async () => {
      const reason = [verdict(target), ...target.findings.map((f) => f.detail)].join('. ');
      await api('/api/action', { serial, pkg: target.pkg, action, reason });
      if (action === 'uninstall') { setSelected(null); await loadVault(); }
      setData(await api('/api/scan', { serial }));
    });
  };

  const virusTotal = (sha256) => run('Consultando o VirusTotal…', async () => {
    const r = await api('/api/vt', { sha256 });
    setVt((old) => ({ ...old, [sha256]: r }));
  });

  const importLogs = (list) => run('Lendo os registros…', async () => {
    if (list.reduce((n, f) => n + f.size, 0) > 40e6) throw new Error('Importe no máximo 40 MB por vez.');
    const files = await Promise.all(list.map((f) => new Promise((ok, fail) => {
      const reader = new FileReader();
      reader.onload = () => ok({ name: f.name, data: reader.result.split(',')[1] ?? '' });
      reader.onerror = () => fail(new Error(`Não foi possível ler ${f.name}`));
      reader.readAsDataURL(f);
    })));
    setImported(await api('/api/timeline', { files }));
  });

  const openFile = (file) => run('Fazendo engenharia reversa do APK…', async () => {
    if (file.size > 100e6) throw new Error('Envie um APK de até 100 MB');
    const content = await new Promise((ok, fail) => {
      const reader = new FileReader();
      reader.onload = () => ok(reader.result.split(',')[1] ?? '');
      reader.onerror = () => fail(new Error('Não foi possível ler o arquivo'));
      reader.readAsDataURL(file);
    });
    const r = await api('/api/lab', { name: file.name, data: content });
    const key = `${file.name} (${r.pkg})`;
    setUploads((old) => ({ ...old, [key]: r }));
    setLabKey(key);
  });

  const listSystem = () => run('Listando apps de sistema…', async () => setSystemList((await api('/api/system', { serial })).apps));

  const analyzeSystem = (pkg) => run(`Analisando ${pkg}…`, async () => {
    const r = await api('/api/analyze', { serial, pkg });
    setReports((old) => ({ ...old, [pkg]: r }));
    setLabKey(pkg);
  });

  // Registro do que foi visto antes de qualquer remoção, com o hash do próprio arquivo
  const evidence = (target) => run('Salvando evidências…', async () => {
    const apk = reports[target.pkg] ?? await api('/api/analyze', { serial, pkg: target.pkg });
    const text = JSON.stringify({
      gerado: new Date().toISOString(), verificacao: data.at, aparelho: data.device, app: target, apk,
      conexoes: data.connections.filter((c) => c.pkg.split(', ').includes(target.pkg)),
      linhaDoTempo: timeline.filter((e) => e.pkg === target.pkg), avisos: data.warnings,
    }, null, 2);
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text));
    const hex = [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('');
    const name = `evidencias-${target.pkg}-${Date.now()}.json`;
    download(name, text);
    download(`${name}.sha256`, `${hex}  ${name}\n`);
  });

  const restore = (item) => {
    if (!window.confirm(`Reinstalar ${item.pkg} no aparelho selecionado?\n\nMotivo da remoção: ${item.reason || 'não registrado'}`)) return;
    run('Restaurando…', async () => {
      await api('/api/quarantine', { action: 'restore', id: item.id, serial });
      setData(null); setReports({}); window.alert('App reinstalado. Verifique o aparelho de novo. Os dados antigos não voltam.');
    });
  };

  const discard = (item) => {
    if (!window.confirm(`Apagar definitivamente a cópia de ${item.pkg}?`)) return;
    run('Apagando…', async () => { await api('/api/quarantine', { action: 'delete', id: item.id }); await loadVault(); });
  };

  const exportReport = () => download(`droidsentry-${data.device.model}-${data.at.slice(0, 10)}.json`, JSON.stringify({ ...data, auditoria: audits, apkReports: reports }, null, 2));
  void exportReport; // o relatório completo é exportado pela aba Relatórios

  const apps = data?.apps ?? [];
  const timeline = buildTimeline(data, imported);
  const count = (l) => apps.filter((a) => a.level === l).length;
  const app = apps.find((a) => a.pkg === selected);
  const report = reports[selected];
  const suspicious = apps.filter((a) => a.level !== 'baixo');

  // O estado só fica verde quando a verificação foi completa
  const status = !data ? null
    : count('confirmado') ? { level: 'confirmado', title: `${count('confirmado')} ameaça(s) confirmada(s)` }
    : count('alto') ? { level: 'alto', title: `${count('alto')} app(s) com risco alto` }
    : data.warnings.length || apps.some((a) => a.incomplete) ? { level: 'atencao', title: 'Verificação incompleta' }
    : count('atencao') ? { level: 'atencao', title: `${count('atencao')} app(s) pedem atenção` }
    : apps.some((a) => !a.analyzed) ? { level: 'atencao', title: 'Triagem sem alertas fortes. Analise os APKs' }
    : { level: 'baixo', title: 'Nenhuma ameaça encontrada' };

  const open = (pkg) => {
    setError('');
    if (apps.some((a) => a.pkg === pkg)) setSelected(pkg);
    else setError(`${pkg} não está na lista de apps do usuário (pode ser do sistema). Veja no Laboratório.`);
  };
  const rescan = () => { if (connected && !busy) scan(); };
  const current = devices.find((d) => d.serial === serial);

  return (
    <div className="shell">
      <aside>
        <h1><svg viewBox="0 0 64 72" width="18" height="20" aria-hidden="true"><path d="M32 2 60 12v22c0 18-12 30-28 36C16 64 4 52 4 34V12Z" fill="#2fd3c0" /></svg>DroidSentry</h1>
        <nav aria-label="Seções">{NAV.map(([group, items]) => <div key={group}>
          <h2>{group}</h2>
          {items.map((t) => <button key={t} aria-current={tab === t ? 'page' : undefined} title={t} onClick={() => setTab(t)}>
            {ICONS[t]}<span>{t}</span>{t === 'Quarentena' && vault.length > 0 ? <em>{vault.length}</em> : t === 'Aplicativos' && suspicious.length > 0 ? <em>{suspicious.length}</em> : null}
          </button>)}
        </div>)}</nav>
        <div className="side-foot">
          <div className="row">
            <button onClick={cycleTheme} title="Alternar tema (claro, escuro, automático)" aria-label="Alternar tema">
              {theme === 'light' ? <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"><circle cx="8" cy="8" r="3.2" /><path d="M8 1.2v1.6M8 13.2v1.6M1.2 8h1.6M13.2 8h1.6M3.2 3.2l1.1 1.1M11.7 11.7l1.1 1.1M12.8 3.2l-1.1 1.1M4.3 11.7l-1.1 1.1" /></svg>
                : theme === 'dark' ? <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinejoin="round"><path d="M13.4 9.6A5.8 5.8 0 0 1 6.4 2.6a5.9 5.9 0 1 0 7 7z" /></svg>
                  : <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3"><circle cx="8" cy="8" r="6" /><path d="M8 2a6 6 0 0 0 0 12z" fill="currentColor" /></svg>}
              {theme === 'light' ? 'Claro' : theme === 'dark' ? 'Escuro' : 'Automático'}
            </button>
            <button onClick={() => aboutRef.current?.showModal()} title="Sobre o DroidSentry e atalhos">
              <svg viewBox="0 0 16 16" width="14" height="14" aria-hidden="true" fill="none" stroke="currentColor" strokeWidth="1.3" strokeLinecap="round"><circle cx="8" cy="8" r="6.2" /><path d="M8 7.2v4M8 4.8h.01" /></svg>
              Sobre
            </button>
          </div>
          <span className="ver">versão {about?.versao ?? '—'}</span>
        </div>
      </aside>

      <header className="toolbar">
        <div className="devices">
          {devices.length === 0 && <span className="muted">Nenhum aparelho. Conecte o celular pelo USB.</span>}
          {devices.map((d) => <button key={d.serial} className="device" aria-pressed={serial === d.serial} disabled={!['device', 'reconectando', 'flapping'].includes(d.state) || !!busy} onClick={() => pick(d.serial)}>
            <i className={`led ${d.state}`} aria-hidden="true" />
            <strong>{d.model || d.serial}</strong><span>{STATE_HELP[d.state] || d.state}</span>
          </button>)}
        </div>
        <div className="actions">
          {data && <button onClick={() => setTab('Relatórios')}>Exportar relatório</button>}
          {data && <button disabled={!!busy || !connected} onClick={() => analyzeMany(apps)}>Analisar todos os APKs</button>}
          <button className="primary" disabled={!connected || !!busy} onClick={scan}>{data ? 'Verificar de novo' : 'Verificar aparelho'}</button>
          {scanRetry > 0 && <span className="muted">Tentativa {scanRetry}/{MAX_SCAN_RETRY}</span>}
        </div>
      </header>

      <main>
        <h2 className="title">{tab}</h2>
        <div role="status">{busy && <p className="busy">{busy}</p>}</div>
        {error && <p className="alert" role="alert">{error}</p>}
        {linkError && <p className="alert" role="alert">{linkError}</p>}
        {serial && !connected && data && <p className="warn" role="status">Aparelho desconectado. Os dados abaixo são da última verificação.</p>}
        {data && tab === 'Painel' && data.warnings.map((w) => <p key={w} className="warn">{w}</p>)}

        {(tab === 'Conexão USB' || (!connected && !data && tab === 'Painel')) && <Connection devices={devices} events={link.events} />}
        {!data && !FREE.has(tab) && (connected ? <p className="muted">Clique em Verificar aparelho.</p> : tab !== 'Painel' && <p className="muted">Conecte um aparelho para ver esta tela.</p>)}

        {data && tab === 'Painel' && <Dashboard data={data} status={status} count={count} onOpen={open} onAnalyzeSuspects={analyzeMany} busy={busy} />}
        {data && tab === 'Aplicativos' && <Apps data={data} onOpen={open} />}
        {tab === 'Caçada ao vivo' && <Hunt serial={serial} connected={connected} onOpen={open} onFinished={rescan} />}
        {tab === 'PCAPdroid' && <PCAPdroid serial={serial} connected={connected} />}
        {data && tab === 'Infraestrutura' && <Network connections={data.connections} />}
        {data && tab === 'Linha do tempo' && <Timeline events={timeline} imported={imported} busy={busy} onImport={importLogs}
          flagged={new Set(suspicious.map((a) => a.pkg))} onOpen={open} />}
        {tab === 'Laboratório' && <Lab reports={{ ...uploads, ...reports }} current={labKey} onSelect={setLabKey} onFile={openFile} serial={serial}
          systemList={systemList} onSystem={listSystem} onAnalyzeSystem={analyzeSystem} busy={busy} api={api} />}
        {tab === 'Inteligência' && <Intel reports={reports} onChanged={rescan} />}
        {tab === 'Auditoria' && <Audit serial={serial} connected={connected} result={audits} onResult={setAudits} />}
        {tab === 'Bloqueio' && <Block serial={serial} connected={connected} apps={apps} busy={busy} onAction={act} onOpen={open} />}
        {data && tab === 'Relatórios' && <Relatorio data={data} audits={audits} reports={reports} timeline={timeline} />}

        {tab === 'Quarentena' && <section className="panel scroll">
          <h3>Apps removidos</h3>
          {vault.length === 0 ? <p className="muted">A quarentena está vazia. Apps desinstalados por aqui aparecem nesta lista.</p> : <table>
            <thead><tr><th>App</th><th>Removido em</th><th>Aparelho</th><th>Motivo</th><th>Ações</th></tr></thead>
            <tbody>{vault.map((q) => <tr key={q.id}>
              <td>{q.pkg}</td><td>{new Date(q.at).toLocaleString('pt-BR')}</td><td className="mono">{q.serial}</td><td className="wrap">{q.reason}</td>
              <td><div className="actions"><button disabled={!serial || !!busy} onClick={() => restore(q)}>Restaurar</button><button className="danger" disabled={!!busy} onClick={() => discard(q)}>Apagar</button></div></td>
            </tr>)}</tbody>
          </table>}
          {!serial && vault.length > 0 && <p className="muted">Selecione um aparelho para poder restaurar.</p>}
        </section>}
      </main>

      <footer className="statusbar">
        <span><i className={`led ${current?.state ?? (link.linked ? 'idle' : 'offline')}`} aria-hidden="true" />{link.linked ? (current ? `USB: ${STATE_HELP[current.state] || current.state}` : 'Escutando o USB') : 'Servidor ADB indisponível'}</span>
        {link.flaps > 0 && <span className="badge warning">{link.flaps} flapping(s) na última hora</span>}
        <button className="link" onClick={() => setTab('Conexão USB')}>{link.drops} queda(s) na última hora</button>
        {data && <span>{data.iocs.toLocaleString('pt-BR')} indicadores</span>}
        {data && <span>Última verificação {new Date(data.at).toLocaleTimeString('pt-BR')}</span>}
        <span className="grow" />
        <span>{data ? status.title : 'Sem verificação'}</span>
        {data && <i className="dot" style={{ background: LEVEL[status.level].color }}>{LEVEL[status.level].icon}</i>}
      </footer>

      <dialog className="modal" ref={aboutRef} aria-label="Sobre o DroidSentry">
        <div className="modal-body">
          <header>
            <svg viewBox="0 0 64 72" width="30" height="34" aria-hidden="true"><path d="M32 2 60 12v22c0 18-12 30-28 36C16 64 4 52 4 34V12Z" fill="#2fd3c0" /></svg>
            <div className="grow">
              <h3>DroidSentry {about?.versao ?? ''}</h3>
              <p className="lead">{about?.descricao ?? 'Análise de aparelhos Android via USB.'}</p>
            </div>
          </header>

          <h4>Atalhos de teclado</h4>
          <dl className="kbd">
            <dt><kbd>Alt</kbd> + <kbd>1</kbd>…<kbd>9</kbd></dt><dd>Ir direto para uma seção</dd>
            <dt><kbd>Ctrl</kbd> + <kbd>K</kbd></dt><dd>Focar a busca de aplicativos</dd>
            <dt><kbd>Esc</kbd></dt><dd>Fechar o painel de detalhes do app</dd>
          </dl>

          <h4>Dados e privacidade</h4>
          <p className="muted">Nenhum dado do celular sai do seu PC. A telemetria é opcional e só é enviada com
            <code> DROIDSENTRY_TELEMETRY=1</code> no ambiente. A chave de cifragem da quarentena fica somente neste computador.</p>
          <p className="muted">Use apenas em aparelhos seus ou com autorização explícita e documentada do dono. Remover um aplicativo é irreversível no aparelho — a cópia fica na quarentena.</p>
          {about?.dados && <p className="mono" style={{ marginTop: 8 }}>dados: {about.dados}</p>}
        </div>
        <footer>
          <button onClick={() => aboutRef.current?.close()}>Fechar</button>
        </footer>
      </dialog>
      {app && <Drawer app={app} history={timeline.filter((e) => e.pkg === app.pkg)} onEvidence={() => evidence(app)} report={report} signals={data.signals} busy={busy} error={error} vt={vt} onVirusTotal={virusTotal}
        onLab={() => { setLabKey(app.pkg); setTab('Laboratório'); setSelected(null); }}
        onClose={() => setSelected(null)} onAnalyze={() => analyzeMany([app])} onAction={(id, label) => act(app, id, label)} />}
    </div>
  );
}
