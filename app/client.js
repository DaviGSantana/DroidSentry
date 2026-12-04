export async function api(url, body) {
  const r = await fetch(url, body ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) } : { cache: 'no-store' });
  const data = await r.json();
  if (!r.ok) throw new Error(data.error);
  return data;
}

export function download(name, text) {
  const url = URL.createObjectURL(new Blob([text]));
  Object.assign(document.createElement('a'), { href: url, download: name }).click();
  URL.revokeObjectURL(url);
}

export const time = (iso) => new Date(iso).toLocaleTimeString('pt-BR');
export const isPackage = (s) => /^[A-Za-z]\w*(\.\w+)+$/.test(s);
