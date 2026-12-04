import { route } from '../../../lib/http';
import { analyzeUpload } from '../../../lib/scan';

export const POST = route(({ name, data }) => {
  if (typeof data !== 'string' || data.length > 140e6) throw new Error('Envie um APK de até 100 MB');
  return analyzeUpload(name, Buffer.from(data, 'base64'));
}, { serial: false });
