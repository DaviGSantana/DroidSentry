import { route } from '../../../lib/http';
import { analyzeApp } from '../../../lib/scan';
export const POST = route(({ serial, pkg }) => analyzeApp(serial, pkg), { pkg: true });
