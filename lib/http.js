import { SERIAL_RE, PKG_RE } from './adb.js';

const LOCAL = /^(127\.0\.0\.1|localhost)(:\d+)?$/;

// Barra DNS rebinding e CSRF: outro site aberto no navegador não pode comandar o celular.
export function guard(req) {
  const host = req.headers.get('host') || '';
  const origin = req.headers.get('origin');
  if (!LOCAL.test(host)) return false;
  if (origin && origin !== `http://${host}`) return false;
  if (req.method === 'POST' && !(req.headers.get('content-type') || '').startsWith('application/json')) return false;
  return true;
}

export function route(fn, { serial = true, pkg = false } = {}) {
  return async (req) => {
    if (!guard(req)) return Response.json({ error: 'Acesso permitido apenas pela própria interface local.' }, { status: 403 });
    try {
      const body = req.method === 'POST' ? await req.json() : {};
      if (serial && !SERIAL_RE.test(body.serial || '')) throw new Error('Selecione um aparelho');
      if (pkg && !PKG_RE.test(body.pkg || '')) throw new Error('Pacote inválido');
      return Response.json(await fn(body));
    } catch (e) {
      return Response.json({ error: e.message }, { status: 500 });
    }
  };
}
