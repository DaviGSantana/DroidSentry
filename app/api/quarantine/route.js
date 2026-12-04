import { route } from '../../../lib/http';
import * as q from '../../../lib/quarantine';
import { restore } from '../../../lib/scan';
export const dynamic = 'force-dynamic';
export const GET = route(async () => ({ items: q.list() }), { serial: false });
export const POST = route(async ({ id, action, serial }) => {
  if (action === 'restore') return restore(serial, id);
  if (action === 'delete') { q.remove(id); return { ok: true }; }
  throw new Error('Pedido inválido');
}, { serial: false });
