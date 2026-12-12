import { readFile } from 'node:fs/promises';

const sourceFiles = [
  ['/index.html', 'text/html; charset=utf-8'],
  ['/site.css', 'text/css; charset=utf-8'],
  ['/film.js', 'text/javascript; charset=utf-8'],
  ['/mcp.svg', 'image/svg+xml'],
  ['/mark.svg', 'image/svg+xml'],
];

const assets = Object.fromEntries(await Promise.all(sourceFiles.map(async ([path, type]) => [
  path, {type, body: await readFile(new URL(`./public${path}`, import.meta.url), 'utf8')},
])));

const headers = Object.fromEntries((await readFile(new URL('./public/_headers', import.meta.url), 'utf8'))
  .split('\n')
  .map(line => line.trim().match(/^([A-Za-z-]+): (.+)$/))
  .filter(Boolean)
  .map(([, name, value]) => [name, value]));

process.stdout.write(`const assets = ${JSON.stringify(assets)};
const commonHeaders = ${JSON.stringify(headers)};

export default {
  fetch(request) {
    const path = new URL(request.url).pathname;
    const key = path === '/' ? '/index.html' : path;
    const headers = {...commonHeaders, 'Cache-Control': 'no-cache'};
    if (request.method !== 'GET' && request.method !== 'HEAD') {
      return new Response('Method not allowed', {status: 405, headers: {...headers, Allow: 'GET, HEAD'}});
    }
    const asset = Object.hasOwn(assets, key) ? assets[key] : undefined;
    if (!asset) return new Response(request.method === 'HEAD' ? null : 'Not found', {status: 404, headers});
    headers['Content-Type'] = asset.type;
    return new Response(request.method === 'HEAD' ? null : asset.body, {headers});
  },
};
`);
