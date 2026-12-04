import { execFile } from 'node:child_process';
import { adb } from './adb.js';
import { listDevices } from './scan.js';

// Fabricantes de celulares Android (identificador USB)
const VENDORS = { '04E8': 'Samsung', '18D1': 'Google', '22B8': 'Motorola', '2717': 'Xiaomi', '2A70': 'OnePlus', '12D1': 'Huawei', '22D9': 'Oppo/Realme', '2D95': 'Vivo', '1004': 'LG', '0FCE': 'Sony', '0B05': 'Asus', '0E8D': 'MediaTek', '1BBB': 'TCL/Alcatel', '2207': 'Rockchip', '1782': 'Unisoc' };

// Só leitura: lista dispositivos USB presentes que são de celular ou têm a interface ADB
const QUERY = `Get-CimInstance Win32_PnPEntity | Where-Object { $_.PNPDeviceID -like 'USB\\*' } | ForEach-Object {
  [pscustomobject]@{ name = $_.Name; code = $_.ConfigManagerErrorCode; vid = if ($_.PNPDeviceID -match 'VID_([0-9A-Fa-f]{4})') { $Matches[1].ToUpper() } else { '' };
    adb = [bool](($_.CompatibleID -join ' ') -match 'Class_ff&SubClass_42&Prot_0[13]') } } | ConvertTo-Json -Compress`;

export function usbDevices() {
  if (process.platform !== 'win32') return Promise.resolve(null);
  return new Promise((resolve) => {
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', QUERY], { timeout: 30000, windowsHide: true }, (err, out) => {
      if (err) return resolve(null);
      try { resolve([].concat(JSON.parse(out.trim() || '[]'))); } catch { resolve(null); }
    });
  });
}

/** Traduz o que o ADB e o Windows veem em uma causa provável */
export function conclude(devices, usb) {
  // Estado "flapping" vem do monitor - instabilidade de autorização
  if (devices.some((d) => d.state === 'flapping')) {
    return {
      title: 'Conexão instável (flapping de autorização)',
      kind: 'flapping',
      steps: [
        'O celular alterna entre offline/authorizing/device rapidamente.',
        'No celular: desbloqueie a tela, aceite o aviso "Permitir depuração USB".',
        'Se o aviso não aparecer: Opções do desenvolvedor > "Revogar autorizações de depuração USB", reconecte o cabo.',
        'Use cabo de dados (não só carga), porta USB direta no PC.',
        'Desative economia de energia USB no Windows (Gerenciador de Dispositivos > Controladores USB > Propriedades > Gerenciamento de energia).'
      ]
    };
  }
  if (devices.some((d) => d.state === 'device')) return { title: 'Aparelho conectado', steps: [] };
  if (devices.some((d) => d.state === 'unauthorized')) {
    return { title: 'O celular está esperando a sua autorização', steps: ['Desbloqueie a tela e toque em "Permitir" no aviso de depuração USB.', 'Se o aviso não aparecer, em Opções do desenvolvedor toque em "Revogar autorizações de depuração USB" e reconecte o cabo.'] };
  }
  if (devices.some((d) => d.state === 'reconectando')) {
    return { title: 'Reconectando... (ADB não vê, mas USB presente)', steps: ['Aguarde alguns segundos.', 'Se persistir: desconecte o cabo, clique em Reiniciar conexão e conecte de novo.'] };
  }
  if (devices.length) return { title: `O ADB vê o aparelho, mas no estado "${devices[0].state}"`, steps: ['Desconecte o cabo, clique em Reiniciar conexão e conecte de novo.'] };
  if (usb === null) return { title: 'Nenhum aparelho encontrado pelo ADB', steps: ['Troque o cabo e a porta USB, deixe o celular desbloqueado e clique em Reiniciar conexão.'] };

  const phones = usb.filter((u) => u.adb || VENDORS[u.vid]);
  const withAdb = phones.filter((u) => u.adb);
  if (!phones.length) {
    return { title: 'O Windows não detectou nenhum celular no USB', steps: ['Use um cabo que transfira dados (muitos só carregam).', 'Conecte direto no PC, sem hub, e tente outra porta.', 'No celular, na notificação de USB, escolha "Transferência de arquivos".'] };
  }
  const brand = phones.map((u) => VENDORS[u.vid]).find(Boolean) ?? 'do fabricante';
  const driver = [`Instale o driver USB ${brand} (lista oficial: developer.android.com/studio/run/oem-usb), reinicie o PC e reconecte.`];
  if (withAdb.some((u) => u.code !== 0)) return { title: 'Falta o driver: o Windows vê a depuração USB, mas com erro', steps: driver };
  if (withAdb.length) return { title: 'O Windows vê a depuração USB, mas o ADB não', steps: ['Feche outros programas que usam o celular (Android Studio, programas do fabricante, espelhamento).', 'Clique em Reiniciar conexão.', ...driver] };
  return { title: `Celular ${brand} detectado, mas sem a interface de depuração`, steps: ['Confira se "Depuração USB" continua ligada em Opções do desenvolvedor.', 'Escolha "Transferência de arquivos" na notificação de USB e reconecte o cabo.', 'Em aparelhos Samsung, o "Bloqueador automático" (Segurança e privacidade) impede comandos por USB; desative enquanto usa.', ...driver] };
}

const ADB_PROCS = "Get-Process adb -ErrorAction SilentlyContinue | ForEach-Object { $_.Path } | Sort-Object -Unique";

/** Dois "adb.exe" diferentes derrubam o servidor um do outro: é a causa clássica de desconexão em ciclo */
function otherAdbs() {
  if (process.platform !== 'win32') return Promise.resolve([]);
  return new Promise((resolve) => {
    execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', ADB_PROCS], { timeout: 20000, windowsHide: true },
      (err, out) => resolve(err ? [] : out.split(/\r?\n/).map((l) => l.trim()).filter(Boolean)));
  });
}

export async function diagnose({ restart = false } = {}) {
  if (restart) {
    await adb(['kill-server']).catch(() => {});
    await adb(['start-server']);
  }
  const version = (await adb(['version'])).split('\n').slice(0, 2).join(' ');
  const devices = await listDevices();
  const usb = await usbDevices();
  const processes = await otherAdbs();
  const result = conclude(devices, usb);
  if (processes.length > 1) result.steps = [`Há ${processes.length} programas ADB diferentes rodando. Feche o outro (programa do fabricante, espelhamento, Android Studio): ${processes.join(' | ')}`, ...result.steps];
  return { ...result, version, processes, usb: usb?.filter((u) => u.adb || VENDORS[u.vid]) ?? null };
}
