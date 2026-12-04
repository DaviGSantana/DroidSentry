import { route } from '../../../lib/http';
import { scanDevice } from '../../../lib/scan';
export const POST = route(({ serial }) => scanDevice(serial));
