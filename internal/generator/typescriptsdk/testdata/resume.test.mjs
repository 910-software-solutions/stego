import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createBrowserClient, SDKError} from './sdk/index.js';
const origin = 'https://console.example.test', csrf = 'a'.repeat(43), MiB = 1 << 20;
const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), {status, headers: {'Content-Type': 'application/json', ...headers}});
const location = 'scan/uploads/01a2b796-e221-4824-8a7e-8796270eb8d1';
// service keeps what an upload stores, as the generated service does. fault gets each request with its number and gives
// what goes wrong: before the service sees it, or after, when only the answer is lost.
function service(fault = () => undefined) {
  const s = {requests: [], stored: undefined, done: false, size: 0};
  globalThis.location = {origin};
  globalThis.fetch = async (url, options) => {
    if (url.endsWith('/auth/session')) return json({authenticated: true, roles: [], user: {sub: 'u'}, expires_at: Date.now() + 60000, csrf_token: csrf});
    const {method, headers, body} = options, n = s.requests.push([method, url.slice(origin.length), headers, body?.size]);
    const wrong = fault(n, method, s);
    if (wrong === 'cut') { s.stored = new Blob([s.stored, body.slice(0, 3 * MiB)]); throw new TypeError('network'); }
    if (wrong instanceof Response) return wrong;
    if (wrong === 'before') throw new TypeError('network');
    const answer = (status, more = {}) => { if (wrong === 'after') throw new TypeError('network'); return new Response(null, {status, headers: {'Upload-Offset': String(s.stored.size), ...more}}); };
    if (method === 'PUT') {
      assert.equal(headers['Upload-Complete'], '?0'); s.size = Number(headers['Upload-Length']); s.stored = body;
      return answer(201, {Location: location});
    }
    assert.equal(url, origin + '/api/records/r1/' + location);
    if (method === 'HEAD') return answer(204);
    assert.equal(headers['Content-Type'], 'application/partial-upload'); assert.equal(headers['X-CSRF-Token'], csrf);
    if (Number(headers['Upload-Offset']) !== s.stored.size) return json({code: 'file.offset'}, 409, {'Upload-Offset': String(s.stored.size)});
    s.stored = new Blob([s.stored, body]);
    if (headers['Upload-Complete'] === '?0') return answer(204);
    assert.equal(s.stored.size, s.size); s.done = true;
    if (wrong === 'after') throw new TypeError('network');
    return json({state: 'ready'}, 201);
  };
  return s;
}
const bytes = n => { const b = new Uint8Array(n); for (let i = 0; i < n; i += 4099) b[i] = i % 251; return b; };
const same = async (blob, data) => assert.deepEqual(Buffer.compare(Buffer.from(await blob.arrayBuffer()), Buffer.from(data)), 0);
const upload = (data, options) => createBrowserClient().uploadScan({id: 'r1', file: new Blob([data], {type: 'application/pdf'}), prefer: 'wait=5'}, options);

test('ST-SUP-RC24-OC20-T01 A large file goes in parts of 8 MiB and tells its progress, and a small one in one request', async () => {
  const s = service(), data = bytes(20 * MiB + 5), seen = [];
  const got = await upload(data, {onProgress: (stored, size) => seen.push([stored, size])});
  assert.deepEqual([got.status, got.body.state], [201, 'ready']); await same(s.stored, data);
  assert.deepEqual(s.requests.map(r => [r[0], r[3]]), [['PUT', 8 * MiB], ['PATCH', 8 * MiB], ['PATCH', 4 * MiB + 5]]);
  assert.deepEqual(seen, [[8 * MiB, data.length], [16 * MiB, data.length], [data.length, data.length]]);
  assert.deepEqual([s.requests[0][2]['Content-Type'], s.requests[0][2].Prefer, s.requests[0][2]['Upload-Length']], ['application/pdf', 'wait=5', String(data.length)]);
  const small = []; globalThis.fetch = async (url, options) => { if (url.endsWith('/auth/session')) return json({authenticated: true, roles: [], user: {sub: 'u'}, expires_at: Date.now() + 60000, csrf_token: csrf}); small.push(options.headers['Upload-Complete']); return json({state: 'ready'}, 201); };
  await upload(bytes(8 * MiB), {onProgress: stored => small.push(stored)});
  assert.deepEqual(small, [undefined, 8 * MiB]);
});
test('ST-SUP-RC24-OC20-T05 Each request of an upload in parts names the tenant that the caller chose, and none names one that the caller did not', async () => {
  const large = new Blob([bytes(20 * MiB + 5)], {type: 'application/pdf'});
  for (const chosen of [{stegoTenant: 't1'}, {}]) {
    const s = service(n => n === 2 ? 'after' : undefined);
    await createBrowserClient().uploadScan({id: 'r1', file: large, ...chosen});
    assert.deepEqual(s.requests.map(r => [r[0], r[2]['Stego-Tenant']]), ['PUT', 'PATCH', 'HEAD', 'PATCH'].map(method => [method, chosen.stegoTenant]));
  }
});
test('ST-SUP-RC24-OC20-T06 The first and the last request of an upload in parts name the version that the file replaces, also after the last answer is lost, and none names one that the caller did not', async () => {
  const large = new Blob([bytes(20 * MiB + 5)], {type: 'application/pdf'});
  for (const named of [{ifMatch: '"a1"'}, {}]) {
    const s = service(n => n === 3 ? 'after' : undefined);
    await createBrowserClient().uploadScan({id: 'r1', file: large, ...named});
    assert.deepEqual(s.requests.map(r => [r[0], r[2]['If-Match']]), [['PUT', named.ifMatch], ['PATCH', undefined], ['PATCH', named.ifMatch], ['HEAD', undefined], ['PATCH', named.ifMatch]]);
  }
});
test('ST-SUP-RC24-OC20-T02 An upload goes on after each kind of break, from the place that the service tells, with no byte lost or doubled', async () => {
  const data = bytes(20 * MiB + 5);
  // Lost: the answer of the start; a part before it came; the answer of a part; a part in its middle; the last answer.
  const faults = {1: 'after', 3: 'before', 5: 'after', 7: 'cut', 9: 'after'};
  const s = service((n) => faults[n]); const seen = [];
  const got = await upload(data, {onProgress: stored => seen.push(stored)});
  assert.deepEqual([got.status, s.done], [201, true]); await same(s.stored, data);
  const again = service(); let told = 0;
  await upload(data, {onProgress: () => { told++; throw new Error('a fault of the page'); }}); assert.deepEqual([told, again.requests.length], [3, 3]);
  assert.ok(s.requests.some(r => r[0] === 'HEAD')); assert.ok(seen.every((v, i) => i === 0 || v >= seen[i - 1]), String(seen));
});
test('ST-SUP-RC24-OC20-T03 An upload waits when the service is busy, and ends at once on a refusal, on a cancel and with a wrong answer', async () => {
  const busy = service((n) => n === 2 ? json({code: 'file.busy'}, 503, {'Retry-After': '1'}) : undefined);
  await upload(bytes(9 * MiB)); assert.ok(busy.done);
  const refused = service((n) => n === 2 ? json({code: 'file.type'}, 415) : undefined);
  await assert.rejects(upload(bytes(9 * MiB)), e => e instanceof SDKError && e.status === 415 && e.apiCode === 'file.type'); assert.equal(refused.requests.length, 2);
  for (const wrong of [new Response(null, {status: 201, headers: {'Upload-Offset': String(8 * MiB), Location: 'https://other.example/x'}}), new Response(null, {status: 201, headers: {'Upload-Offset': '99999999999', Location: location}})]) {
    const s = service((n) => n === 1 ? wrong : undefined);
    await assert.rejects(upload(bytes(9 * MiB)), e => e.code === 'invalid_response'); assert.equal(s.requests.length, 1);
  }
  const stop = new AbortController(); const s = service((n) => { if (n > 1) { stop.abort(); return 'before'; } });
  await assert.rejects(upload(bytes(9 * MiB), {signal: stop.signal}), e => e.code === 'cancelled'); assert.equal(s.requests.length, 2);
  await assert.rejects(upload(bytes(9), {onProgress: 1}), e => e.code === 'invalid_input');
});
