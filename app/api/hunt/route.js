import { route } from '../../../lib/http';
import * as hunt from '../../../lib/hunt';
import { allPackages } from '../../../lib/scan';
export const dynamic = 'force-dynamic';
export const GET = route(async () => hunt.status(), { serial: false });
export const POST = route(async ({ action, serial, minutes, packets }) => {
  if (action === 'start') return hunt.start(serial || '', minutes, allPackages);
  if (action === 'stop') return hunt.stop();
  if (action === 'pcap') {
    const run = hunt.state().current;
    if (!run?.running || run.session.serial !== serial) throw new Error('Nenhuma caçada ativa para este serial');
    run.session.addPcapPackets(packets ?? [], Date.now());
    return { ok: true, received: (packets ?? []).length };
  }
  throw new Error('Pedido inválido');
}, { serial: false });
