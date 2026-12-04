import crypto from 'node:crypto';
import { unzipSync } from 'fflate';

export const hash = (buf, alg = 'sha256') => crypto.createHash(alg).update(buf).digest('hex');

export const md5 = (buf) => hash(buf, 'md5');

/** SHA-1 dos certificados no APK Signing Block (esquemas v2/v3). APK só com v1 devolve []. */
export function signingCerts(buf) {
  const certs = new Set();
  try {
    let eocd = buf.length - 22;
    while (eocd >= 0 && buf.readUInt32LE(eocd) !== 0x06054b50) eocd--;
    const cd = buf.readUInt32LE(eocd + 16);
    if (buf.toString('latin1', cd - 16, cd) !== 'APK Sig Block 42') return [];
    const size = Number(buf.readBigUInt64LE(cd - 24));
    let p = cd - size; // primeiro par depois do tamanho inicial
    const field = (b, o) => b.subarray(o + 4, o + 4 + b.readUInt32LE(o)); // prefixo de tamanho u32
    while (p < cd - 24) {
      const len = Number(buf.readBigUInt64LE(p));
      const id = buf.readUInt32LE(p + 8);
      if (id === 0x7109871a || id === 0xf05368c0) {
        const signers = field(buf.subarray(p + 12, p + 8 + len), 0);
        for (let s = 0; s < signers.length; s += 4 + signers.readUInt32LE(s)) {
          const signedData = field(field(signers, s), 0);
          const list = field(signedData, 4 + signedData.readUInt32LE(0));
          for (let c = 0; c < list.length; c += 4 + list.readUInt32LE(c)) certs.add(hash(field(list, c), 'sha1'));
        }
      }
      p += 8 + len;
    }
  } catch { return [...certs]; }
  return [...certs];
}

/** Extrai de classes*.dex, assets e libs. Limite por arquivo evita zip bomb. */
export function extractContent(buf) {
  return unzipSync(new Uint8Array(buf), {
    filter: (f) => /^(classes\d*\.dex|assets\/.+|lib\/.+\.so)$/.test(f.name) && f.originalSize < 40 * 1024 * 1024,
  });
}

export function networkStrings(data) {
  const text = Buffer.from(data).toString('latin1');
  const urls = new Set(), tokens = new Set();
  for (const m of text.matchAll(/https?:\/\/[A-Za-z0-9.-]{4,253}(?::\d{1,5})?[A-Za-z0-9_\-./%?=&]{0,120}/g)) urls.add(m[0]);
  for (const m of text.matchAll(/[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,6}/g)) tokens.add(m[0].toLowerCase());
  return { urls, tokens };
}
