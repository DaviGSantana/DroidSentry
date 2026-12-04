import { route } from '../../../lib/http';
import { lookup } from '../../../lib/vt';
export const POST = route(({ sha256 }) => lookup(sha256), { serial: false });
