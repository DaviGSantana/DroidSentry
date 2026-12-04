// PCAPdroid client: conecta ao TCP do PCAPdroid no celular (porta padrão 50000)
// e parseia pacotes PCAP em tempo real.
import net from 'node:net';
import { SERIAL_RE } from './adb.js';

export const PCAPDROID_PORT = 50000;
export const DLT_EN10MB = 1; // Ethernet

// Tipos de pacote PCAP
const ETHERTYPE_IPV4 = 0x0800;
const ETHERTYPE_IPV6 = 0x86dd;
const IP_PROTO_TCP = 6;
const IP_PROTO_UDP = 17;

function readUInt16BE(buf, offset) { return (buf[offset] << 8) | buf[offset + 1]; }
function readUInt32BE(buf, offset) { return (buf[offset] << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]; }
function readUInt16LE(buf, offset) { return buf[offset] | (buf[offset + 1] << 8); }
function readUInt32LE(buf, offset) { return buf[offset] | (buf[offset + 1] << 8) | (buf[offset + 2] << 16) | (buf[offset + 3] << 24); }

function parseIPv4(buf, offset) {
  const ihl = (buf[offset] & 0x0f) * 4;
  const proto = buf[offset + 9];
  const src = `${buf[offset + 12]}.${buf[offset + 13]}.${buf[offset + 14]}.${buf[offset + 15]}`;
  const dst = `${buf[offset + 16]}.${buf[offset + 17]}.${buf[offset + 18]}.${buf[offset + 19]}`;
  return { src, dst, proto, hlen: ihl, payloadOffset: offset + ihl, payloadLength: readUInt16BE(buf, offset + 2) - ihl };
}

function parseIPv6(buf, offset) {
  const proto = buf[offset + 6];
  const src = buf.slice(offset + 8, offset + 24).reduce((s, b, i) => s + (i % 2 === 0 ? '' : ':') + b.toString(16).padStart(2, '0'), '').replace(/^:/, '');
  const dst = buf.slice(offset + 24, offset + 40).reduce((s, b, i) => s + (i % 2 === 0 ? '' : ':') + b.toString(16).padStart(2, '0'), '').replace(/^:/, '');
  return { src, dst, proto, hlen: 40, payloadOffset: offset + 40, payloadLength: readUInt16BE(buf, offset + 4) };
}

function parseTransport(buf, offset, proto, ipSrc, ipDst) {
  if (buf.length < offset + 4) return null;
  const srcPort = readUInt16BE(buf, offset);
  const dstPort = readUInt16BE(buf, offset + 2);
  return { srcPort, dstPort, proto: proto === IP_PROTO_TCP ? 'tcp' : proto === IP_PROTO_UDP ? 'udp' : 'other', ipSrc, ipDst };
}

export function parsePcapPacket(buffer, linkType) {
  if (linkType !== DLT_EN10MB) return null;
  if (buffer.length < 14) return null; // Ethernet header mínimo

  const ethType = readUInt16BE(buffer, 12);
  let offset = 14;

  // VLAN tag (0x8100)
  if (ethType === 0x8100) {
    if (buffer.length < offset + 4) return null;
    offset += 4;
  }

  let ipInfo = null;
  if (ethType === ETHERTYPE_IPV4) ipInfo = parseIPv4(buffer, offset);
  else if (ethType === ETHERTYPE_IPV6) ipInfo = parseIPv6(buffer, offset);
  else return null;

  if (!ipInfo || buffer.length < ipInfo.payloadOffset + ipInfo.payloadLength) return null;

  const transport = parseTransport(buffer, ipInfo.payloadOffset, ipInfo.proto, ipInfo.src, ipInfo.dst);
  if (!transport) return null;

  return { ...transport, timestamp: Date.now() };
}

export async function connectPcapdroid(serial, port = PCAPDROID_PORT) {
  if (!SERIAL_RE.test(serial)) throw new Error('Serial inválido');

  // PCAPdroid precisa de adb forward para expor a porta TCP
  const { adb } = await import('./adb.js');
  await adb(['-s', serial, 'forward', `tcp:${port}`, `tcp:${port}`]).catch(() => {});

  return new Promise((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1');
    let buffer = Buffer.alloc(0);
    let headerParsed = false;
    let linkType = DLT_EN10MB;
    let endianness = 'le'; // PCAP little-endian

    socket.on('connect', () => {
      // Conexão estabelecida
    });

    socket.on('data', (chunk) => {
      buffer = Buffer.concat([buffer, chunk]);

      // Parse global header (24 bytes)
      if (!headerParsed && buffer.length >= 24) {
        const magic = readUInt32LE(buffer, 0);
        if (magic === 0xa1b2c3d4) endianness = 'le';
        else if (magic === 0xd4c3b2a1) endianness = 'be';
        else { socket.destroy(); return reject(new Error('Não é um stream PCAP válido')); }

        const versionMajor = endianness === 'le' ? readUInt16LE(buffer, 4) : readUInt16BE(buffer, 4);
        const versionMinor = endianness === 'le' ? readUInt16LE(buffer, 6) : readUInt16BE(buffer, 6);
        linkType = endianness === 'le' ? readUInt32LE(buffer, 20) : readUInt32BE(buffer, 20);

        headerParsed = true;
        buffer = buffer.subarray(24);
      }

      if (!headerParsed) return;

      // Parse packet headers (16 bytes cada)
      while (buffer.length >= 16) {
        const tsSec = endianness === 'le' ? readUInt32LE(buffer, 0) : readUInt32BE(buffer, 0);
        const tsUsec = endianness === 'le' ? readUInt32LE(buffer, 4) : readUInt32BE(buffer, 4);
        const inclLen = endianness === 'le' ? readUInt32LE(buffer, 8) : readUInt32BE(buffer, 8);
        const origLen = endianness === 'le' ? readUInt32LE(buffer, 12) : readUInt32BE(buffer, 12);

        if (buffer.length < 16 + inclLen) return; // Pacote incompleto, espera mais dados

        const packetData = buffer.subarray(16, 16 + inclLen);
        const parsed = parsePcapPacket(packetData, linkType);
        if (parsed && socket.onPacket) socket.onPacket(parsed);

        buffer = buffer.subarray(16 + inclLen);
      }
    });

    socket.on('error', (e) => reject(e));
    socket.on('close', () => { if (socket.onClose) socket.onClose(); });

    resolve({
      socket,
      onPacket: (cb) => { socket.onPacket = cb; },
      close: () => { socket.destroy(); }
    });
  });
}

export async function startCapture(serial, port = PCAPDROID_PORT, onPacket, onError) {
  try {
    const client = await connectPcapdroid(serial, port);
    client.onPacket(onPacket);
    client.socket.onClose = () => { if (onError) onError(new Error('Conexão PCAPdroid fechada')); };
    return client;
  } catch (e) {
    if (onError) onError(e);
    throw e;
  }
}