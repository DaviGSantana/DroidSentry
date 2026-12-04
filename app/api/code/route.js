import { route } from '../../../lib/http';
import { engine, files } from '../../../lib/lab';

export const POST = route(({ id, cls, query }) => {
  const apks = files(id);
  if (cls) {
    if (!/^L[^;\s]{1,400};$/.test(cls)) throw new Error('Nome de classe inválido');
    return engine(['code', cls, ...apks]);
  }
  return engine(['classes', String(query ?? '').slice(0, 200), ...apks]);
}, { serial: false });
