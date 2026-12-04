// Auditoria do aparelho: só leitura. Cada item diz o que foi visto e o que fazer.
// Baseado em CIS Android Benchmark e OWASP MASVS (Mobile Application Security Verification Standard).
import { shell } from './adb.js';
import * as P from './parse.js';
import { loadIocs } from './ioc.js';

const value = (out) => { const v = out.trim(); return v === 'null' ? '' : v; };

export async function audit(serial, now = new Date()) {
  const checks = [];
  const run = async (id, title, fn) => {
    try { checks.push({ id, title, ...(await fn()) }); }
    catch (e) { checks.push({ id, title, status: 'erro', detail: `Não foi possível verificar: ${e.message.split('\n')[0]}` }); }
  };
  const sh = (...args) => shell(serial, args);
  const get = async (ns, key) => value(await sh('settings', 'get', ns, key));
  const ok = (detail) => ({ status: 'ok', detail });
  const warn = (detail, fix) => ({ status: 'atencao', detail, fix });
  const risk = (detail, fix) => ({ status: 'risco', detail, fix });
  const manual = (detail, fix) => ({ status: 'manual', detail, fix }); // CIS/OWASP items needing manual review

  // ===== CIS Android Benchmark & OWASP MASVS =====

  // CIS 1.1 / MASVS-PLATFORM-1: Patch level
  await run('patch', 'Atualização de segurança (CIS 1.1)', async () => {
    const patch = value(await sh('getprop', 'ro.build.version.security_patch'));
    const t = Date.parse(patch);
    if (!t) throw new Error('data do patch ausente');
    const months = Math.floor((now - t) / (30.44 * 86400_000));
    const detail = `Patch de ${patch.split('-').reverse().join('/')}, há ${months} meses.`;
    const fix = 'Procure em Configurações > Atualização do sistema.';
    return months > 12 ? risk(detail, fix) : months > 4 ? warn(detail, fix) : ok(detail);
  });

  // CIS 1.2 / MASVS-PLATFORM-2: Verified boot
  await run('boot', 'Integridade de inicialização (CIS 1.2)', async () => {
    const state = value(await sh('getprop', 'ro.boot.verifiedbootstate'));
    return state === 'green' ? ok('Boot verificado: green.') : risk(`Boot verificado: ${state || 'não informado'}.`, 'Bootloader desbloqueado ou sistema alterado. Reinstale o firmware oficial se não foi você.');
  });

  // CIS 1.3: Encryption (hard to check without root, mark manual)
  await run('crypto', 'Criptografia de armazenamento (CIS 1.3)', async () => {
    const encrypt = value(await sh('getprop', 'ro.crypto.state'));
    return encrypt === 'encrypted' ? ok('Armazenamento criptografado.') : manual('Não foi possível confirmar criptografia.', 'Verifique em Configurações > Segurança > Criptografia.');
  });

  // CIS 2.1: Lock screen
  await run('lock', 'Bloqueio de tela (CIS 2.1)', async () => {
    const lock = await get('secure', 'lockscreen.disabled');
    return lock === '1' ? risk('Tela de bloqueio desativada.', 'Ative PIN/padrão/biometria em Configurações > Segurança.') : ok('Bloqueio de tela ativo.');
  });

  // CIS 2.2: Smart Lock / Trust agents
  await run('smartlock', 'Smart Lock / Agentes de confiança (CIS 2.2)', async () => {
    const agents = await get('secure', 'trust_agents');
    const list = [...P.parseComponents(agents)];
    return list.length ? warn(`Agentes ativos: ${list.join(', ')}. Podem desbloquear sem autenticação forte.`, 'Revise em Configurações > Segurança > Smart Lock.') : ok('Nenhum agente de confiança.');
  });

  // CIS 3.1: ADB over network
  await run('adbtcp', 'Depuração pela rede (CIS 3.1)', async () => {
    const port = value(await sh('getprop', 'service.adb.tcp.port'));
    const wifi = await get('global', 'adb_wifi_enabled');
    const listening = P.parseListening(await sh('cat', '/proc/net/tcp', '/proc/net/tcp6'));
    const open = listening.some((l) => l.port === 5555 && l.anywhere) || Number(port) > 0;
    if (open) return risk('O ADB está aceitando conexões pela rede. Botnets de Android exploram exatamente isso.', 'Rode "adb usb" ou reinicie o celular.');
    return wifi === '1' ? warn('Depuração por Wi-Fi ligada.', 'Desligue em Opções do desenvolvedor.') : ok('ADB só pelo cabo.');
  });

  // CIS 3.2: USB debugging authorization
  await run('adbauth', 'Autorização ADB (CIS 3.2)', async () => {
    const auth = await get('global', 'adb_enabled');
    return auth === '1' ? ok('Depuração USB ligada (requer autorização por dispositivo).') : warn('Depuração USB desligada.', 'Ligue em Opções do desenvolvedor se precisar.');
  });

  // CIS 4.1: Unknown sources / Install unknown apps
  await run('unknown', 'Instalação de fontes desconhecidas (CIS 4.1)', async () => {
    const allowed = await sh('cmd', 'appops', 'query-op', 'REQUEST_INSTALL_PACKAGES', 'allow');
    const pkgs = [...P.parsePkgLines(allowed)];
    return pkgs.length ? warn(`Apps que podem instalar APKs: ${pkgs.slice(0, 8).join(', ')}.`, 'Revise em Configurações > Apps > Acesso especial > Instalar apps desconhecidos.') : ok('Nenhum app com permissão para instalar APKs.');
  });

  // CIS 4.2: Verify apps (Play Protect)
  await run('verify', 'Verificação de apps / Play Protect (CIS 4.2)', async () => {
    const off = P.parsePackages(await sh('pm', 'list', 'packages', '-d', '--user', '0')).some((a) => a.pkg === 'com.android.vending');
    if (off) return risk('A Play Store está desativada. Há malware que faz isso para fugir do Play Protect.', 'Reative em Configurações > Apps.');
    const consent = await get('global', 'package_verifier_user_consent');
    return consent === '-1' ? risk('A verificação de apps do Play Protect está desligada.', 'Ligue na Play Store > Play Protect.') : ok('Play Store ativa e verificação de apps não desligada.');
  });

  // CIS 5.1: Screen timeout
  await run('timeout', 'Tempo limite da tela (CIS 5.1)', async () => {
    const timeout = await get('system', 'screen_off_timeout');
    const ms = Number(timeout) || 0;
    return ms > 0 && ms <= 60000 ? ok(`Tela desliga após ${Math.round(ms / 1000)}s.`) : warn(`Tempo de tela: ${ms}ms (recomendado ≤ 60s).`, 'Ajuste em Configurações > Tela > Avançado > Tempo limite.');
  });

  // CIS 6.1: Location access
  await run('location', 'Acesso à localização (CIS 6.1)', async () => {
    const loc = await get('secure', 'location_mode');
    return loc === '0' ? ok('Localização desligada.') : warn(`Localização: ${loc === '3' ? 'Alta precisão' : loc === '2' ? 'Economia' : loc === '1' ? 'Somente dispositivo' : 'desconhecido'}.`, 'Revise quais apps têm permissão de localização.');
  });

  // CIS 6.2: Bluetooth
  await run('bt', 'Bluetooth visível (CIS 6.2)', async () => {
    const bt = await get('global', 'bluetooth_discoverable_timeout');
    return bt === '0' || !bt ? ok('Bluetooth não visível.') : warn(`Bluetooth visível por ${bt}s.`, 'Desative visibilidade em Configurações > Bluetooth.');
  });

  // CIS 7.1: Backup
  await run('backup', 'Backup do sistema (CIS 7.1)', async () => {
    const backup = await get('global', 'backup_enabled');
    return backup === '1' ? ok('Backup do sistema ligado.') : warn('Backup do sistema desligado.', 'Considere ativar em Configurações > Sistema > Backup.');
  });

  // ===== Existing checks =====

  await run('root', 'Binário su (root)', async () => {
    const su = value(await sh('which', 'su', '||', 'true'));
    return su ? risk(`su encontrado em ${su}.`, 'Se você não fez root, trate o aparelho como comprometido.') : ok('Nenhum su no caminho padrão. Root escondido não aparece neste teste.');
  });

  await run('tmp', 'Arquivos em /data/local/tmp', async () => {
    const files = (await sh('ls', '-A', '/data/local/tmp')).split('\n').map((s) => s.trim()).filter(Boolean);
    const bad = files.filter((f) => /(frida|magisk|^su$|xmrig|miner|payload|\.dex$|\.so$)/i.test(f));
    if (bad.length) return risk(`Ferramentas ou código em área temporária: ${bad.join(', ')}.`, 'Se você não colocou esses arquivos, investigue.');
    return files.length ? warn(`${files.length} item(ns): ${files.slice(0, 12).join(', ')}.`, 'Confira se foi você que colocou.') : ok('Pasta vazia.');
  });

  await run('procs', 'Processos suspeitos', async () => {
    const lines = (await sh('ps', '-A', '-o', 'USER,PID,NAME')).split('\n');
    const bad = lines.filter((l) => /(frida|magiskd|xmrig|minerd|\/data\/local\/tmp)/i.test(l));
    return bad.length ? risk(bad.slice(0, 5).map((l) => l.trim().split(/\s+/).at(-1)).join(', '), 'Reinicie o aparelho e verifique de novo.') : ok('Nenhum nome conhecido entre os processos visíveis.');
  });

  await run('campanha', 'Pacotes de campanhas conhecidas', async () => {
    const db = loadIocs();
    const hits = P.parsePackages(await sh('pm', 'list', 'packages', '-U', '--user', '0')).filter((a) => db.campaign.has(a.pkg));
    return hits.length
      ? risk(hits.map((h) => `${h.pkg} (${db.campaign.get(h.pkg)})`).join(', '), 'Analise o APK no Laboratório antes de concluir. Se for app de sistema, procure a atualização de firmware do fabricante.')
      : ok(`Nenhum pacote das campanhas carregadas (${db.campaign.size} nomes), incluindo apps de sistema.`);
  });

  await run('proxy', 'Proxy de rede', async () => {
    const proxy = await get('global', 'http_proxy');
    return proxy && proxy !== ':0' ? risk(`Todo o tráfego web pode passar por ${proxy}.`, 'Se não foi você, remova nas configurações da rede.') : ok('Nenhum proxy global.');
  });

  await run('dns', 'DNS privado', async () => {
    const mode = await get('global', 'private_dns_mode');
    const host = await get('global', 'private_dns_specifier');
    return mode === 'hostname' ? ok(`Usando ${host}.`) : warn('Sem DNS filtrante.', 'A aba Bloqueio pode ativar um.');
  });

  for (const [id, title, key] of [['a11y', 'Serviços de acessibilidade (CIS 4.3)', 'enabled_accessibility_services'], ['notif', 'Apps que leem notificações (CIS 4.4)', 'enabled_notification_listeners']]) {
    await run(id, title, async () => {
      const list = [...P.parseComponents(await sh('settings', 'get', 'secure', key))];
      const foreign = list.filter((p) => !/^(com\.google\.|com\.android\.|com\.oplus\.|com\.coloros\.|com\.heytap\.|com\.samsung\.|com\.sec\.|com\.miui\.|com\.motorola\.)/.test(p));
      return foreign.length ? warn(foreign.join(', '), 'Mantenha só o que você reconhece.') : ok(list.length ? `Só componentes do fabricante: ${list.join(', ')}.` : 'Nenhum.');
    });
  }

  await run('teclado', 'Teclado em uso', async () => {
    const ime = (await get('secure', 'default_input_method')).split('/')[0];
    if (!ime) throw new Error('teclado não informado');
    return /^(com\.google\.|com\.android\.|com\.samsung\.|com\.sec\.|com\.oplus\.|com\.touchtype\.|com\.baidu\.input_oppo)/.test(ime) ? ok(ime) : warn(`${ime}: um teclado vê tudo o que você digita.`, 'Confira se você escolheu este teclado.');
  });

  await run('sms', 'App de SMS padrão', async () => {
    const sms = await get('secure', 'sms_default_application');
    return !sms || /^(com\.google\.|com\.android\.|com\.samsung\.|com\.oplus\.|com\.motorola\.)/.test(sms) ? ok(sms || 'Não informado.') : warn(`${sms} recebe seus SMS (inclusive códigos de banco).`, 'Volte para o app de mensagens do aparelho se não foi você.');
  });

  // ===== OWASP MASVS specific =====
  await run('masvs-network', 'Segurança de rede (MASVS-NETWORK)', async () => {
    // Check for cleartext traffic permitted
    const cleartext = value(await sh('getprop', 'ro.config.cleartext_traffic'));
    if (cleartext === 'true') return risk('Tráfego claro (HTTP) permitido no sistema.', 'Apps devem usar networkSecurityConfig para bloquear HTTP.');
    return ok('Tráfego claro não forçado pelo sistema.');
  });

  await run('masvs-crypto', 'Uso de criptografia (MASVS-CRYPTO)', async () => {
    // Check for hardware-backed keystore
    const keystore = value(await sh('getprop', 'ro.hardware.keystore'));
    return keystore ? ok(`Keystore: ${keystore}.`) : manual('Keystore não identificado.', 'Apps devem usar Android Keystore para chaves sensíveis.');
  });

  await run('masvs-code', 'Qualidade de código (MASVS-CODE)', async () => {
    const debuggable = value(await sh('getprop', 'ro.debuggable'));
    return debuggable === '1' ? warn('Sistema em modo debug (ro.debuggable=1).', 'Builds de produção não devem ter debuggable=true.') : ok('Sistema não está em modo debug.');
  });

  // Scoring
  const weight = { ok: 1, atencao: 0.5, risco: 0, manual: 0.5, erro: 0 };
  const scored = checks.filter((c) => c.status !== 'erro');
  const index = scored.length ? Math.round((100 * scored.reduce((s, c) => s + weight[c.status], 0)) / scored.length) : null;
  return { at: now.toISOString(), index, failed: checks.length - scored.length, checks };
}
