import { route } from '../../../lib/http';
import { diagnose } from '../../../lib/diagnose';

export const POST = route(({ restart }) => diagnose({ restart: restart === true }), { serial: false });
