import { route } from '../../../lib/http';
import { behaviour, upload } from '../../../lib/vt';
import { files } from '../../../lib/lab';

export const POST = route(({ sha256, upload: send, id, confirmed }) => {
  if (!send) return behaviour(sha256);
  if (confirmed !== true) throw new Error('O envio precisa de confirmação');
  return upload(files(id)[0]);
}, { serial: false });
