// Heurísticas de publicidade invasiva. Nada aqui confirma malware: aponta quem investigar primeiro.
const BIG = /^(com\.google\.|com\.android\.|com\.facebook\.|com\.instagram\.|com\.whatsapp|org\.mozilla\.|com\.nu\.|com\.spotify\.|com\.netflix\.|com\.microsoft\.|com\.einnovation\.temu$)/;
const CATEGORIES = [
  ['limpeza', /(clean|boost|junk|optimi[sz]|speedup|antivirus)/i],
  ['leitor de PDF', /(pdf|reader|docscan|scanner)/i],
  ['navegador', /browser/i],
  ['vídeos curtos', /(drama|shorts?tv|reel)/i],
  ['papel de parede', /(wallpaper|theme|launcher)/i],
];
const DAY = 86400_000;
export const CAP = 45; // sozinhas, nunca passam de "atenção"

export const category = (pkg) => CATEGORIES.find(([, re]) => re.test(pkg))?.[0] ?? null;

const showsAds = (app) => !BIG.test(app.pkg) && app.granted.some((p) => p === 'ACCESS_ADSERVICES_AD_ID' || p === 'AD_ID');
const when = (app) => (app.firstInstall ? Date.parse(app.firstInstall.replace(' ', 'T')) : NaN);

/** Achados por pacote, olhando o conjunto instalado (levas e apps repetidos só aparecem assim) */
export function adwareFindings(apps) {
  const ads = apps.filter(showsAds);
  const out = new Map();
  for (const app of ads) {
    const has = (p) => app.granted.includes(p);
    const list = [];
    const add = (detail, points) => list.push({ kind: 'Publicidade', detail, points, confirmed: false });
    if (has('RECEIVE_BOOT_COMPLETED') && has('FOREGROUND_SERVICE_SPECIAL_USE')) add('Liga junto com o aparelho e mantém um serviço permanente', 15);
    else if (has('RECEIVE_BOOT_COMPLETED')) add('Liga junto com o aparelho e exibe publicidade', 5);
    if (has('USE_FULL_SCREEN_INTENT')) add('Pode abrir tela cheia por conta própria', 15);
    if (has('REQUEST_IGNORE_BATTERY_OPTIMIZATIONS')) add('Pede para escapar da economia de bateria', 10);
    if (has('REQUEST_DELETE_PACKAGES')) add('Pede para desinstalar outros apps', 5);
    if (has('QUERY_ALL_PACKAGES')) add('Enxerga todos os apps instalados', 5);
    const kind = category(app.pkg);
    if (has('SET_WALLPAPER') && kind !== 'papel de parede') add('Pode trocar o papel de parede sem ser um app para isso', 5);
    if (kind === 'limpeza') add('App de "limpeza" com publicidade: isca comum de adware', 15);

    const t = when(app);
    const batch = ads.filter((o) => Math.abs(when(o) - t) <= 2 * DAY);
    if (batch.length >= 4) add(`Instalado numa leva de ${batch.length} apps com publicidade em poucos dias`, 10);
    const twins = kind ? ads.filter((o) => category(o.pkg) === kind) : [];
    if (twins.length >= 2) add(`Há ${twins.length} apps de ${kind} com publicidade instalados`, 10);

    let room = CAP;
    out.set(app.pkg, list.map((f) => { const points = Math.min(f.points, room); room -= points; return { ...f, points }; }).filter((f) => f.points > 0));
  }
  return out;
}

const PRELOADS = new Set(['com.amazon.appmanager']);
const SENSITIVE = ['accessibility', 'admin', 'notifications', 'sms', 'overlay'];

/** Componentes entregues pelo Google ou pré-carregados conhecidos: não contam "sem ícone"/"fora de loja" */
export function trust(app) {
  if (SENSITIVE.some((s) => app.signals[s])) return null;
  if (app.installer === 'com.android.vending' && app.pkg.startsWith('com.google.')) return 'Componente do Google entregue pela Play Store';
  if (PRELOADS.has(app.pkg) && (!app.installer || app.installer === 'null')) return 'Pré-carregado conhecido; a identidade só se confirma analisando o APK';
  return null;
}
