'use client';
import { useCallback, useEffect, useRef, useState } from 'react';
import { api, time } from './client';

const STABLE_MS = 5000; // espera 5s estado "device" estável
const MAX_AUTO_RETRY = 3;

/** Diagnóstico sob demanda: roda quando o estado do USB muda, sem ficar repetindo */
export default function Connection({ devices, events }) {
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [autoRetryCount, setAutoRetryCount] = useState(0);
  const running = useRef(false);
  const lastState = useRef('');
  const lastStableState = useRef('');
  const stableSince = useRef(0);
  const checkTimer = useRef(null);

  const state = devices.map((d) => `${d.serial}:${d.state}`).join();

  // Detecta se conexão estabilizou (device por 5s)
  useEffect(() => {
    const hasDevice = devices.some(d => d.state === 'device');
    const now = Date.now();
    if (hasDevice) {
      if (stableSince.current === 0) stableSince.current = now;
      else if (now - stableSince.current >= STABLE_MS && lastStableState.current !== 'stable') {
        lastStableState.current = 'stable';
        // Limpa erro ao estabilizar
        setError('');
        // Dispara diagnóstico automático após estabilizar
        check(false);
      }
    } else {
      stableSince.current = 0;
      lastStableState.current = '';
    }
  }, [devices]);

  const check = useCallback(async (restart, isAutoRetry = false) => {
    if (running.current) return;
    running.current = true;
    setBusy(true);
    try {
      const res = await api('/api/diagnose', { restart });
      setResult(res);
      // Se diagnóstico falhou e não é reinício manual, tenta auto-retry (só leitura)
      if (!restart && res.kind === 'flapping' && !isAutoRetry && autoRetryCount < MAX_AUTO_RETRY) {
        setAutoRetryCount(c => c + 1);
        checkTimer.current = setTimeout(() => check(false, true), 2000 * (autoRetryCount + 1));
      } else if (res.kind !== 'flapping') {
        // Sucesso ou erro definitivo - reseta contador
        setAutoRetryCount(0);
      }
      setError('');
    } catch (e) {
      setError(e.message);
      if (!restart && !isAutoRetry && autoRetryCount < MAX_AUTO_RETRY) {
        setAutoRetryCount(c => c + 1);
        checkTimer.current = setTimeout(() => check(false, true), 2000 * (autoRetryCount + 1));
      }
    } finally {
      running.current = false;
      setBusy(false);
    }
  }, [autoRetryCount]);

  useEffect(() => {
    // Só roda diagnóstico se o estado mudou significativamente
    if (state !== lastState.current && devices.length > 0) {
      clearTimeout(checkTimer.current);
      check(false);
    }
  }, [state, check, devices.length]);

  return (
    <>
      <section className="panel" role="status">
        <h3>{result?.title ?? 'Procurando o celular…'}</h3>
        {result?.kind === 'flapping' && <span className="badge warning">Conexão instável</span>}
        {result?.steps.length > 0 && <ol>{result.steps.map((s) => <li key={s}>{s}</li>)}</ol>}
        {error && <p className="alert">{error}</p>}
        <div className="actions">
          <button disabled={busy} onClick={() => check(false)}>{busy ? 'Diagnosticando…' : 'Diagnosticar de novo'}</button>
          <button disabled={busy} onClick={() => check(true)}>Reiniciar conexão</button>
          {autoRetryCount > 0 && <span className="muted">Tentativa automática {autoRetryCount}/{MAX_AUTO_RETRY}</span>}
        </div>
        {result && <details>
          <summary>Detalhes técnicos</summary>
          <p className="mono">{result.version}<br />ADB: {state || 'nenhum aparelho'}<br />
            {result.processes?.length ? <>Processos adb: {result.processes.join(' | ')}<br /></> : null}
            {result.usb === null ? 'USB do Windows: não consultado' : result.usb.length === 0 ? 'USB do Windows: nenhum celular'
              : result.usb.map((u, i) => <span key={i}>{u.name} (VID {u.vid}, erro {u.code}{u.adb ? ', interface ADB' : ''})<br /></span>)}</p>
        </details>}
      </section>
      <section className="panel">
        <h3>Registro da conexão</h3>
        {events.length === 0 ? <p className="muted">Nada aconteceu no USB desde que o programa abriu.</p> : <ul className="log">
          {events.map((e, i) => <li key={i} className={e.type}><time>{time(e.at)}</time><span>{e.text}{e.serial ? ` (${e.serial})` : ''}</span></li>)}
        </ul>}
        <p className="muted">Se o celular cai sozinho: troque o cabo e a porta, ligue o PC direto (sem hub), desative a "suspensão seletiva USB" no plano de energia do Windows e, no celular, ligue "Permanecer ativo" nas Opções do desenvolvedor.</p>
      </section>
    </>
  );
}