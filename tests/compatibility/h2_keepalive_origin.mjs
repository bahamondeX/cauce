// An independent nghttp2 origin and client for the TLS keepalive lifecycle probe.
import { createServer, createSecureServer, connect, constants } from 'node:http2';
import { readFileSync } from 'node:fs';
import { get } from 'node:http';
import { once } from 'node:events';
import { setTimeout as delay } from 'node:timers/promises';

const [mode, ...args] = process.argv.slice(2);

if (mode === 'origin') {
  const [key, cert, port, flagsPort] = args;
  const sessions = new WeakMap();
  let next = 0;
  const settings = { maxConcurrentStreams: 8 };
  const origin = key === '-' ? createServer({ settings }) : createSecureServer({
    key: readFileSync(key), cert: readFileSync(cert), settings,
  });
  origin.on('session', session => {
    const state = { id: ++next, acknowledged: false };
    sessions.set(session, state);
    session.on('localSettings', () => { state.acknowledged = true; });
    session.on('error', () => {});
  });
  origin.on('stream', (stream, headers) => {
    stream.on('error', () => {});
    stream.resume();
    stream.on('end', async () => {
      try {
        const session = stream.session;
        if (!session || stream.destroyed) return;
        const state = sessions.get(session);
        // Let control frames settle before testing whether the connection can idle.
        if (!state.acknowledged) {
          await Promise.race([once(session, 'localSettings'), delay(500)]);
        }
        const peer = session.socket.remotePort;
        const keepalive = await new Promise((resolve, reject) => {
          const probe = get(`http://127.0.0.1:${flagsPort}/${peer}`, response => {
            response.setEncoding('utf8');
            response.once('data', resolve);
            response.once('error', reject);
          });
          probe.setTimeout(2000, () => probe.destroy(new Error('socket flag probe timed out')));
          probe.once('error', reject);
        });
        if (stream.destroyed) return;
        const grpc = headers['content-type']?.startsWith('application/grpc');
        const fields = {
          ':status': 200,
          'content-type': grpc ? 'application/grpc' : 'application/octet-stream',
          'x-fixture-session': String(state.id),
          'x-fixture-stream': String(stream.id),
          'x-fixture-keepalive': keepalive,
          'x-fixture-settings-ack': String(state.acknowledged),
        };
        const streamId = stream.id;
        if (grpc) {
          stream.respond(fields, { waitForTrailers: true });
          stream.once('wantTrailers', () => stream.sendTrailers({ 'grpc-status': '0' }));
          stream.end(Buffer.from([0, 0, 0, 0, 1, 42]));
        } else {
          stream.respond({ ...fields, 'content-length': '1' });
          stream.end(Buffer.from([42]));
        }
        if (headers[':path'] === '/retire') {
          await delay(25);
          if (!session.destroyed) session.goaway(constants.NGHTTP2_NO_ERROR, streamId);
        }
      } catch (error) {
        console.error(error);
        stream.close(constants.NGHTTP2_INTERNAL_ERROR);
      }
    });
  });
  origin.listen(Number(port), '127.0.0.1', () => console.log('READY'));
} else {
  const [port, protocol] = args;
  const session = connect(`http://127.0.0.1:${port}`);
  const [authority = 'compat.test', single] = args.slice(2);
  const results = [];
  for (const path of single ? [single] : ['/fresh-on', '/reuse-off', '/retire', '/after', '/fresh-off']) {
  const row = { path, headers: {}, trailers: {}, raw_headers: [], raw_trailers: [], body_hex: '' };
    const request = session.request({
      ':method': protocol === 'grpc' ? 'POST' : 'GET', ':path': path,
      ':authority': authority, ...(protocol === 'grpc'
        ? { 'content-type': 'application/grpc', 'te': 'trailers' } : {}),
    });
    request.on('response', (headers, _flags, raw) => {
      row.headers = headers;
      row.raw_headers = raw;
    });
    request.on('trailers', (trailers, _flags, raw) => {
      row.trailers = trailers;
      row.raw_trailers = raw;
    });
    request.on('data', data => {
      if (row.body_hex.length + data.length * 2 > 2 * 1024 * 1024) {
        return request.destroy(new Error('fixture response exceeds 1 MiB'));
      }
      row.body_hex += data.toString('hex');
    });
    request.end(protocol === 'grpc' ? Buffer.alloc(5) : undefined);
    await once(request, 'end');
    results.push(row);
    if (!single) await delay(150);
  }
  session.close();
  console.log(JSON.stringify(results));
}
