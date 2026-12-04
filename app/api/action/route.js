import { route } from '../../../lib/http';
import { act } from '../../../lib/scan';
export const POST = route(({ serial, pkg, action, reason }) => act(serial, pkg, action, reason), { pkg: true });
