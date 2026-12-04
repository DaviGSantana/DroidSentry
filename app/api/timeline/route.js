import { route } from '../../../lib/http';
import { loadIocs } from '../../../lib/ioc';
import { parseIntrusionLogs } from '../../../lib/intrusion';

export const POST = route(({ files }) => {
  if (!Array.isArray(files) || !files.length) throw new Error('Escolha os arquivos .txt ou .zip exportados do celular');
  const result = parseIntrusionLogs(files.map((f) => ({ name: String(f.name), bytes: new Uint8Array(Buffer.from(String(f.data), 'base64')) })), loadIocs());
  if (!result.count.linhas) throw new Error('Nenhum registro reconhecido nesses arquivos');
  return result;
}, { serial: false });
