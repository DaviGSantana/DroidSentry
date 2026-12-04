import { route } from '../../../lib/http';
import { startCapture, connectPcapdroid, PCAPDROID_PORT, parsePcapPacket } from '../../../lib/pcapdroid';
import { listDevices } from '../../../lib/scan';
import * as hunt from '../../../lib/hunt';

const activeCaptures = new Map(); // serial -> { client, connections: Map<ip, {ports, packets, first, last}>, running, forwardToHunt }

export const dynamic = 'force-dynamic';

function serializeConnections(conns) {
  return [...conns.values()].map((c) => ({
    ip: c.ip,
    ports: [...c.ports],
    packets: c.packets,
    first: new Date(c.first).toISOString(),
    last: new Date(c.last).toISOString(),
  })).sort((a, b) => b.packets - a.packets);
}

function processPacket(connMap, packet) {
  const key = `${packet.ipSrc}|${packet.ipDst}`;
  let c = connMap.get(key);
  if (!c) {
    c = { ip: packet.ipSrc, ports: new Set(), packets: 0, first: Date.now(), last: Date.now() };
    connMap.set(key, c);
  }
  c.ports.add(packet.dstPort);
  c.packets += 1;
  c.last = Date.now();
}

export const GET = route(async () => {
  const devices = await listDevices();
  const running = [...activeCaptures.entries()].map(([serial, cap]) => ({
    serial,
    running: cap.running,
    connections: serializeConnections(cap.connections).length,
    top: serializeConnections(cap.connections).slice(0, 10),
  }));
  return { devices, running, pcapdroidPort: PCAPDROID_PORT };
}, { serial: false });

export const POST = route(async ({ action, serial, port, forwardToHunt }) => {
  const p = Number(port) || PCAPDROID_PORT;

  if (action === 'start') {
    if (!serial) throw new Error('Serial obrigatório');
    if (activeCaptures.has(serial)) throw new Error('Já existe captura ativa para este serial');

    const connections = new Map();
    const cap = { running: true, connections, client: null, forwardToHunt: !!forwardToHunt };

    try {
      cap.client = await startCapture(serial, p, (packet) => {
        processPacket(connections, packet);
        // Encaminhar para a caçada se houver uma ativa para este serial
        if (cap.forwardToHunt) {
          const run = hunt.state().current;
          if (run?.running && run.session.serial === serial) {
            run.session.addPcapPackets([packet], Date.now());
          }
        }
      }, (err) => {
        cap.running = false;
        cap.error = err.message;
      });
      activeCaptures.set(serial, cap);
      return { started: true, serial, port: p, forwardToHunt: cap.forwardToHunt };
    } catch (e) {
      throw new Error(`Falha ao iniciar PCAPdroid: ${e.message}. Verifique se o app PCAPdroid está rodando no celular com "Iniciar captura" e a porta ${p} acessível.`);
    }
  }

  if (action === 'stop') {
    if (!serial) throw new Error('Serial obrigatório');
    const cap = activeCaptures.get(serial);
    if (!cap) return { stopped: true, serial, connections: [] };
    cap.running = false;
    cap.client?.close();
    const conns = serializeConnections(cap.connections);
    activeCaptures.delete(serial);
    return { stopped: true, serial, connections: conns };
  }

  if (action === 'status') {
    if (!serial) throw new Error('Serial obrigatório');
    const cap = activeCaptures.get(serial);
    if (!cap) return { running: false, serial, connections: [] };
    return { running: cap.running, serial, error: cap.error, connections: serializeConnections(cap.connections), forwardToHunt: cap.forwardToHunt };
  }

  throw new Error('Ação inválida');
}, { serial: false });