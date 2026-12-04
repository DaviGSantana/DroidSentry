import { route } from '../../../lib/http';
import { monitor } from '../../../lib/monitor';
export const dynamic = 'force-dynamic';
export const GET = route(async () => monitor().snapshot(), { serial: false });
