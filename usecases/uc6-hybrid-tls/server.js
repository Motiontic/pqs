// uc6-tls-server: placeholder for uc6. Implemented by L08-tls-hybrid.
// Serves /health so the Witness deployment is healthy before the use case exists.
'use strict';
const http = require('node:http');

const SERVICE = 'uc6-tls-server';
const port = Number(process.env.PORT) || 8601;

http
  .createServer((req, res) => {
    const body = req.url === '/health'
      ? { ok: true, service: SERVICE, placeholder: true }
      : { error: 'not implemented', service: SERVICE };
    res.writeHead(req.url === '/health' ? 200 : 501, { 'content-type': 'application/json' });
    res.end(JSON.stringify(body) + '\n');
  })
  .listen(port, '0.0.0.0', () => console.log(`${SERVICE} placeholder listening on :${port}`));
