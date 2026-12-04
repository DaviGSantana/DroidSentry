import { route } from '../../../lib/http';
import { audit } from '../../../lib/audit';
export const POST = route(({ serial }) => audit(serial));
