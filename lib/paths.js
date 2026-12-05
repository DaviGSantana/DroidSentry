import fs from 'node:fs';
import path from 'node:path';

// Onde ficam os dados graváveis (quarentena, histórico, logs, APKs do laboratório).
// Em desenvolvimento (npm run app / npm run dev) é a pasta do projeto.
// Empacotado, é a pasta de dados do usuário no Windows: %APPDATA%\DroidSentry.
export function dataDir() {
  const custom = process.env.DROIDSENTRY_DATA;
  if (custom) return path.resolve(custom);
  return path.join(process.cwd(), 'data');
}

// Cria a pasta de dados se ainda não existir.
export function ensureDataDir() {
  const dir = dataDir();
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

// Arquivo dentro da pasta de dados.
export function dataFile(...parts) {
  return path.join(dataDir(), ...parts);
}
