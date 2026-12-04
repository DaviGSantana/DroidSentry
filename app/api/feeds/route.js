import { execFile } from 'node:child_process';
import path from 'node:path';
import { route } from '../../../lib/http';
import { feedStatus, loadIocs, iocCount } from '../../../lib/ioc';

export const dynamic = 'force-dynamic';
const info = () => ({ ...feedStatus(), total: iocCount(loadIocs()) });
export const GET = route(async () => info(), { serial: false });
// roda o mesmo script do instalador, com o próprio Node em execução
export const POST = route(() => new Promise((resolve, reject) => {
  const env = { ...process.env, ELECTRON_RUN_AS_NODE: '1' };
  execFile(process.execPath, [path.join(process.cwd(), 'scripts', 'atualizar-iocs.mjs')], { cwd: process.cwd(), env, timeout: 600000, windowsHide: true },
    (err, out, stderr) => (err ? reject(new Error((out + stderr).trim().split('\n').slice(-4).join(' | ') || err.message)) : resolve(info())));
}), { serial: false });
