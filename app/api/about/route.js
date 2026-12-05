import fs from 'node:fs';
import path from 'node:path';
import { route } from '../../../lib/http';

const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8'));

// Informações do programa para a tela "Sobre": versão, runtime e onde os dados ficam.
export const dynamic = 'force-dynamic';
export const GET = route(async () => ({
  nome: pkg.build?.productName ?? pkg.name,
  versao: pkg.version,
  node: process.version,
  plataforma: process.platform,
  descricao: pkg.description ?? '',
  dados: process.env.DROIDSENTRY_DATA ?? path.join(process.cwd(), 'data'),
}), { serial: false });
