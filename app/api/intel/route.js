import { route } from '../../../lib/http';
import { enrich } from '../../../lib/intel';
export const POST = route(({ ips }) => enrich(Array.isArray(ips) ? ips.map(String) : []), { serial: false });
