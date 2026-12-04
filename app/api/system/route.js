import { route } from '../../../lib/http';
import { systemApps } from '../../../lib/scan';
export const POST = route(async ({ serial }) => ({ apps: await systemApps(serial) }));
