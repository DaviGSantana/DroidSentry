// A ordem define a "impressão digital" de 8 células mostrada na interface.
export const SIGNALS = [
  { id: 'accessibility', short: 'A', label: 'Serviço de acessibilidade ativo', points: 30 },
  { id: 'admin', short: 'D', label: 'Administrador do dispositivo', points: 25 },
  { id: 'overlay', short: 'S', label: 'Pode desenhar sobre outros apps', points: 15 },
  { id: 'notifications', short: 'N', label: 'Lê notificações', points: 15 },
  { id: 'sms', short: 'M', label: 'Acessa SMS', points: 15 },
  { id: 'installer', short: 'I', label: 'Pode instalar outros apps', points: 10 },
  { id: 'hidden', short: 'O', label: 'Sem ícone no menu de apps', points: 15 },
  { id: 'sideload', short: 'F', label: 'Instalado fora de uma loja conhecida', points: 15 },
];

export const STORES = new Set(['com.android.vending', 'com.sec.android.app.samsungapps', 'com.xiaomi.mipicks', 'com.xiaomi.market', 'com.huawei.appmarket', 'com.amazon.venezia', 'com.heytap.market', 'com.oppo.market', 'com.vivo.appstore', 'com.aurora.store', 'org.fdroid.fdroid']);

export const LEVELS = ['confirmado', 'alto', 'atencao', 'baixo'];

/** findings: [{ kind, detail, points, confirmed }] vindos de IOC/YARA */
export function score(signals, findings = [], trusted = null) {
  const ignored = trusted ? ['hidden', 'sideload'] : [];
  let total = SIGNALS.reduce((s, d) => s + (signals[d.id] && !ignored.includes(d.id) ? d.points : 0), 0);
  if (signals.accessibility && signals.overlay) total += 20; // combinação típica de trojan bancário
  if (signals.accessibility && signals.sideload) total += 15;
  total += findings.reduce((s, f) => s + f.points, 0);
  const value = Math.min(100, total);
  // Só indicador forte confirma. Heurística sozinha nunca passa de "alto".
  const level = findings.some((f) => f.confirmed) ? 'confirmado' : value >= 55 ? 'alto' : value >= 25 ? 'atencao' : 'baixo';
  return { score: level === 'confirmado' ? 100 : value, level };
}
