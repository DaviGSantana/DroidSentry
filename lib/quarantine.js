import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

const root = () => path.join(process.cwd(), 'data', 'quarentena');
const ID_RE = /^\d+-[a-f0-9]{8}$/;

// A chave fica no próprio PC: a cifra serve para o APK não ser executado nem aberto por engano,
// não para proteger contra quem já tem acesso a esta máquina.
function key() {
  const file = path.join(process.cwd(), 'data', 'quarentena.key');
  fs.mkdirSync(path.dirname(file), { recursive: true });
  if (!fs.existsSync(file)) fs.writeFileSync(file, crypto.randomBytes(32), { mode: 0o600 });
  return fs.readFileSync(file);
}

function dirOf(id) {
  if (!ID_RE.test(id || '')) throw new Error('Item de quarentena inválido');
  return path.join(root(), id);
}

export function store(files, meta) {
  const id = `${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;
  const dir = dirOf(id);
  fs.mkdirSync(dir, { recursive: true });
  const saved = files.map((file, i) => {
    const plain = fs.readFileSync(file);
    const iv = crypto.randomBytes(12);
    const c = crypto.createCipheriv('aes-256-gcm', key(), iv);
    const body = Buffer.concat([c.update(plain), c.final()]);
    const name = `${i}.quar`;
    fs.writeFileSync(path.join(dir, name), Buffer.concat([iv, c.getAuthTag(), body]));
    return { name, original: path.basename(file), sha256: crypto.createHash('sha256').update(plain).digest('hex') };
  });
  fs.writeFileSync(path.join(dir, 'meta.json'), JSON.stringify({ ...meta, id, at: new Date().toISOString(), files: saved }));
  return id;
}

export function get(id) {
  return JSON.parse(fs.readFileSync(path.join(dirOf(id), 'meta.json'), 'utf8'));
}

export function list() {
  if (!fs.existsSync(root())) return [];
  return fs.readdirSync(root()).filter((id) => ID_RE.test(id) && fs.existsSync(path.join(root(), id, 'meta.json')))
    .map(get).sort((a, b) => b.at.localeCompare(a.at));
}

/** Decifra para uma pasta temporária e devolve os caminhos dos APKs */
export function extract(id, dest) {
  return get(id).files.map((f, i) => {
    const data = fs.readFileSync(path.join(dirOf(id), f.name));
    const d = crypto.createDecipheriv('aes-256-gcm', key(), data.subarray(0, 12));
    d.setAuthTag(data.subarray(12, 28));
    const out = path.join(dest, `${i}.apk`);
    fs.writeFileSync(out, Buffer.concat([d.update(data.subarray(28)), d.final()]));
    return out;
  });
}

export const remove = (id) => fs.rmSync(dirOf(id), { recursive: true, force: true });
