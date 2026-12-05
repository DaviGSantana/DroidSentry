// Interface e API rodando num processo separado, só em 127.0.0.1, numa porta livre.
import http from 'node:http';
import path from 'node:path';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import next from 'next';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
process.chdir(dir); // adb, python, bases e dados são procurados a partir daqui

// Os dados graváveis ficam em %APPDATA%\DroidSentry\data quando empacotado.
if (process.env.DROIDSENTRY_DATA) {
  fs.mkdirSync(process.env.DROIDSENTRY_DATA, { recursive: true });
}

try {
  const app = next({ dev: false, dir });
  await app.prepare();
  const handle = app.getRequestHandler();
  const server = http.createServer((req, res) => handle(req, res));
  server.listen(0, '127.0.0.1', () => process.parentPort.postMessage({ port: server.address().port }));
} catch (e) {
  process.parentPort.postMessage({ error: e?.message ?? String(e) });
}
