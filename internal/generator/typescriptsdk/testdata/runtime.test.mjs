import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createBrowserClient, SDKError} from './sdk/index.js';
const origin = 'https://console.example.test';
const csrf = 'a'.repeat(43);
const record = {id: 'r1', name: 'One', count: 0, enabled: false, description: null, server_id: 'server'};
const {server_id, ...requestRecord} = record;
const json = (body, status = 200, headers = {}) => new Response(JSON.stringify(body), {status, headers: {'Content-Type': 'application/json', ...headers}});
const session = () => json({authenticated: true, roles: ['user'], user: {sub: 'owner'}, expires_at: Date.now() + 60000, csrf_token: csrf});
function client(fetcher) { globalThis.location = {origin}; globalThis.fetch = fetcher; return createBrowserClient(); }
const error = (code, status = 0) => e => e instanceof SDKError && e.code === code && e.status === status && !e.message.includes('private');
const proof1 = async () => {
  const requests = [];
  const sdk = client(async (url, options) => {
    requests.push([url, options]);
    assert.equal(options.credentials, 'same-origin'); assert.equal(options.redirect, 'error'); assert.equal(options.mode, 'same-origin');
    assert.equal(options.headers.Authorization, undefined); assert.equal(options.headers.Cookie, undefined);
    if (url.endsWith('/auth/session')) return session();
    if (options.method !== 'GET') assert.equal(options.headers['X-CSRF-Token'], csrf);
    if (url.endsWith('/auth/logout') || options.method === 'DELETE') return new Response(null, {status: 204});
    if (options.method === 'POST') assert.deepEqual(JSON.parse(options.body), requestRecord);
    return json(record, options.method === 'POST' ? 201 : 200, {ETag: '"v1"'});
  });
  assert.equal((await sdk.createRecord({body: requestRecord})).body.enabled, false);
  assert.equal((await sdk.getRecord({id: 'r1', search: 'a & b'})).etag, '"v1"');
  assert.equal(requests[2][0], origin + '/api/records/r1?search=a+%26+b');
  const value = await sdk.session(); assert.equal(value.csrf_token, undefined);
  await sdk.deleteRecord({id: 'r1'}); await sdk.logout();
};
test('ST-SUP-RC24-OC02-T01 Every fetch of the emitted client is same-origin, uncached and unredirected', proof1);
test('ST-SUP-RC24-OC03-T01 The emitted client sends no credential and no caller header', proof1);
test('ST-SUP-RC24-OC04-T01 A mutation of the emitted client carries the session CSRF token', proof1);
test('ST-SUP-RC24-OC06-T01 Invalid input to the emitted client makes no request', async () => {
  let calls = 0; const sdk = client(async () => { calls++; return json(record); });
  for (const input of [{id: '..'}, {id: 'x', token: 'private'}, {id: '\ud800'}, {id: 'x'.repeat(9000)}]) await assert.rejects(sdk.getRecord(input), error('invalid_input'));
  for (const body of [record, {...requestRecord, count: 1.5}, {...requestRecord, count: Number.MAX_SAFE_INTEGER + 1}, {...requestRecord, name: ''}, {...requestRecord, private: 'hidden'}]) await assert.rejects(sdk.createRecord({body}), error('invalid_input'));
  await assert.rejects(sdk.createRecord({body: {...requestRecord, description: 'a'.repeat((1 << 20) + 1)}}), error('invalid_input'));
  assert.equal(calls, 0);
});
test('ST-SUP-RC24-OC07-T01 The emitted client rejects invalid responses and unsafe numbers', async () => {
  for (const body of ['{"server_id":"server","id":"r1","id":"r2","name":"One","count":0,"enabled":false}', '{"server_id":"server","id":"r1","name":"\\ud800","count":0,"enabled":false}', JSON.stringify({...record, secret: 'private'}), JSON.stringify({...record, count: -1}), JSON.stringify({...record, mode: null}), JSON.stringify({...record, endpoint: "https://invalid.example/%zz"}), JSON.stringify({...record, created_at: '2026-02-31T00:00:00Z'}), JSON.stringify({...record, count: Number.MAX_SAFE_INTEGER + 1}), '{"server_id":"server","id":"r1","name":"One","count":1.0000000000000001,"enabled":false}', '{}', JSON.stringify({...record, private: 'value'})]) {
    const sdk = client(async () => new Response(body, {headers: {'Content-Type': 'application/json'}}));
    await assert.rejects(sdk.getRecord({id: 'r1'}), error('invalid_response'));
  }
});
test('ST-SUP-RC24-OC07-T02 The result gives the documented response headers that a client needs, and null for a missing or bad value', async () => {
  // A create answers its revocation; the client sends the location in authzRevocationAfter of the next write
  // (walkthrough 21, P-D).
  const location = '/api/records/stego/revocations/0d7d5b4e-3b9b-4f61-9a43-6a2d3c1b1e10';
  const sdk = client(async (url) => url.endsWith('/auth/session') ? session() : json(record, 201,
    {'Authz-Revocation': 'pending', 'Authz-Revocation-Location': location, 'Preference-Applied': 'wait=5', 'Idempotent-Replayed': 'true', ETag: '"v1"'}));
  const created = await sdk.createRecord({body: requestRecord});
  assert.deepEqual([created.authzRevocation, created.authzRevocationLocation, created.preferenceApplied, created.idempotentReplayed, created.etag],
    ['pending', location, 'wait=5', true, '"v1"']);
  const bare = await client(async () => json(record)).getRecord({id: 'r1'});
  assert.deepEqual([bare.authzRevocation, bare.authzRevocationLocation, bare.preferenceApplied, bare.idempotentReplayed], [null, null, null, false]);
  // A first write answers with no Idempotent-Replayed, so idempotentReplayed is false, not null (walkthrough 22).
  const first = await client(async (url) => url.endsWith('/auth/session') ? session() : json(record, 201, {'Authz-Revocation': 'pending'})).createRecord({body: requestRecord});
  assert.strictEqual(first.idempotentReplayed, false);
  const odd = await client(async () => json(record, 200, {'Idempotent-Replayed': 'yes'})).getRecord({id: 'r1'});
  assert.strictEqual(odd.idempotentReplayed, false);
  const long = await client(async () => json(record, 200, {'Authz-Revocation-Location': '/' + 'a'.repeat(1024)})).getRecord({id: 'r1'});
  assert.equal(long.authzRevocationLocation, null);
  // A refusal that the client may send again after a wait gives the seconds of Retry-After, and nothing else.
  await assert.rejects(client(async () => json({private: 'private'}, 503, {'Retry-After': '2'})).getRecord({id: 'r1'}),
    e => e instanceof SDKError && e.status === 503 && e.retryAfter === 2 && !e.message.includes('private'));
  await assert.rejects(client(async () => json({}, 503, {'Retry-After': 'Wed, 21 Oct 2026 07:28:00 GMT'})).getRecord({id: 'r1'}),
    e => e instanceof SDKError && e.retryAfter === undefined);
});
test('ST-SUP-RC24-OC07-T03 SDKError.retryAfter is at most 3600 seconds', async () => {
  for (const [value, want] of [['3600', 3600], ['3601', 3600], ['999999999', 3600], ['0', 0]]) {
    await assert.rejects(client(async () => json({}, 503, {'Retry-After': value})).getRecord({id: 'r1'}), e => e instanceof SDKError && e.retryAfter === want);
  }
});
test('ST-SUP-RC24-OC09-T01 HTTP errors and exceptions of the emitted client expose no private data', async () => {
  for (const status of [401, 403, 404, 409, 503]) { const sdk = client(async () => json({private: 'private'}, status)); await assert.rejects(sdk.getRecord({id: 'r1'}), error(status === 401 ? 'reauth_required' : 'http_error', status)); }
  const sdk = client(async () => { throw new Error('private'); }); await assert.rejects(sdk.getRecord({id: 'r1'}), error('request_failed'));
});
test('ST-SUP-RC24-OC08-T01 The emitted client holds its response byte, media type and schema limits', async () => {
  const huge = client(async () => new Response(' '.repeat((4 << 20) + 1), {headers: {'Content-Type': 'application/json'}})); await assert.rejects(huge.getRecord({id: 'r1'}), error('response_limit'));
  const wrong = client(async () => new Response(JSON.stringify(record), {headers: {'Content-Type': 'application/jsonp'}})); await assert.rejects(wrong.getRecord({id: 'r1'}), error('invalid_response'));
});
test('ST-SUP-RC24-OC08-T02 Cancellation and the concurrency limit of the emitted client release capacity', async () => {
  const pending = []; const sdk = client((url, options) => new Promise((resolve, reject) => { pending.push(resolve); options.signal.addEventListener('abort', () => reject(new Error('private')), {once: true}); }));
  const controller = new AbortController(); controller.abort(); await assert.rejects(sdk.getRecord({id: 'r1'}, {signal: controller.signal}), error('cancelled')); assert.equal(pending.length, 0);
  const requests = Array.from({length: 16}, () => sdk.getRecord({id: 'r1'})); await assert.rejects(sdk.getRecord({id: 'r1'}), error('busy'));
  for (const resolve of pending) resolve(json(record)); await Promise.all(requests);
  const next = client(async () => json(record)); assert.equal((await next.getRecord({id: 'r1'})).status, 200);
});
test('ST-SUP-RC24-OC05-T01 An unauthenticated session stops a mutation of the emitted client', async () => {
  let calls = 0; const sdk = client(async () => { calls++; return json({authenticated: false, roles: []}); }); await assert.rejects(sdk.createRecord({body: requestRecord}), error('reauth_required', 401)); assert.equal(calls, 1);
  const bad = client(async () => json({authenticated: false, roles: [], access_token: 'private'})); await assert.rejects(bad.session(), error('invalid_response'));
});
test('ST-SUP-RC24-OC01-T01 The emitted client requires an HTTPS origin', () => { globalThis.location = {origin: 'http://localhost'}; assert.throws(createBrowserClient, error('invalid_origin')); });

test('ST-SUP-RC24-OC11-T01 Operation names of the emitted client do not change object prototypes', async () => {
 const sdk=client(async () => json(record));
 assert.equal(Object.getPrototypeOf(sdk),null);
 assert.equal((await sdk['__proto__']()).body.id,'r1');
 assert.equal(Object.prototype.id,undefined);
});


test('ST-SUP-RC24-OC08-T03 In-flight cancellation and the operation deadline of the emitted client release capacity', async () => {
  const sdk = client((url, options) => new Promise((resolve, reject) => {
    options.signal.addEventListener('abort', () => reject(new Error('private')), {once: true});
  }));
  const controller = new AbortController();
  const cancelled = sdk.getRecord({id: 'r1'}, {signal: controller.signal});
  controller.abort();
  await assert.rejects(cancelled, error('cancelled'));

  const originalTimer = globalThis.setTimeout;
  let expire;
  globalThis.setTimeout = (callback, delay, ...args) => {
    if (delay === 20000) { expire = callback; return originalTimer(() => {}, 90000); }
    return originalTimer(callback, delay, ...args);
  };
  try {
    const timedOut = sdk.getRecord({id: 'r1'});
    assert.equal(typeof expire, 'function');
    expire();
    await assert.rejects(timedOut, error('timeout'));
  } finally { globalThis.setTimeout = originalTimer; }
  const next = client(async () => json(record));
  assert.equal((await next.getRecord({id: 'r1'})).status, 200);
});


test('ST-SUP-RC24-OC09-T02 Only declared API error codes leave the emitted client', async () => {
  for (const code of ['record_name_exists', 'private_provider_failure']) {
    const sdk = client(async () => json({code, reason: 'private', operation_id: 'private'}, 409));
    await assert.rejects(sdk.getRecord({id: 'r1'}), e => {
      assert.ok(error('http_error', 409)(e));
      assert.equal(e.apiCode, code === 'record_name_exists' ? code : undefined);
      assert.equal(e.operationId, undefined);
      assert.equal(e.reason, undefined);
      return true;
    });
  }
});
test('ST-SUP-RC24-OC09-T03 A declared refusal code with a dot sets apiCode from an application/problem+json answer', async () => {
  const problem = (body, status, media) => new Response(JSON.stringify(body), {status, headers: {'Content-Type': media}});
  for (const [code, media, want] of [
    ['record.not_draft', 'application/problem+json', 'record.not_draft'],
    ['record.not_draft', 'application/problem+json; charset=utf-8', 'record.not_draft'],
    ['record.not_draft', 'application/json', 'record.not_draft'],
    ['record_name_exists', 'application/problem+json', 'record_name_exists'],
    ['record.private_failure', 'application/problem+json', undefined],
    ['record.not_draft', 'text/plain', undefined],
  ]) {
    const sdk = client(async () => problem({type: 'https://problems.example.test/conflict', title: 'Conflict', status: 409, code, detail: 'private'}, 409, media));
    await assert.rejects(sdk.getRecord({id: 'r1'}), e => {
      assert.ok(error('http_error', 409)(e));
      assert.equal(e.apiCode, want, code + ' ' + media);
      assert.equal(e.detail, undefined);
      return true;
    });
  }
});
test('ST-SUP-RC24-OC10-T01 The emitted client logs in through a fixed same-origin path', () => {
  const sdk = client(async () => json(record));
  let destination;
  globalThis.location = {origin, pathname: '/records/r1', search: '?tab=info', hash: '#heading', assign: value => { destination = value; }};
  sdk.login();
  const target = new URL(destination);
  assert.equal(target.origin, origin); assert.equal(target.pathname, '/auth/login');
  assert.equal(target.searchParams.get('return_to'), '/records/r1?tab=info');
  globalThis.location.pathname = '//other.example/';
  sdk.login(); assert.equal(new URL(destination).searchParams.get('return_to'), '/');
});

test('ST-SUP-RC24-OC07-T04 A 401 for an old sign-in gives the address of a new one, and no other text of an answer does', async () => {
  const loginUrl = '/auth/login?max_age=900';
  const old = (body, status = 401, headers = {}) => client(async () => json(body, status, headers)).getRecord({id: 'r1'});
  const answer = {error: 'sign_in_not_recent', login_url: loginUrl, statusCode: 401};
  let kept;
  await assert.rejects(old(answer), e => { kept = e; return e instanceof SDKError && e.code === 'sign_in_not_recent' && e.status === 401 && e.loginUrl === loginUrl; });
  for (const [body, status, headers] of [
    [{error: 'reauth_required', login_url: loginUrl}], [{login_url: loginUrl}], [{error: 'sign_in_not_recent'}],
    ...['/auth/login', '//evil.example/auth/login?max_age=1', 'https://evil.example/auth/login?max_age=1', 'javascript:alert(1)', loginUrl + '&return_to=//evil.example', loginUrl + '#x', '/auth/login?max_age=-1', ' ' + loginUrl, 900, null]
      .map(login_url => [{error: 'sign_in_not_recent', login_url}]),
    [answer, 401, {'Content-Type': 'text/html'}],
  ]) await assert.rejects(old(body, status, headers), e => e instanceof SDKError && e.code === 'reauth_required' && e.loginUrl === undefined, JSON.stringify(body));
  await assert.rejects(old({...answer, login_url: loginUrl + '&provider=google'}), e => e.code === 'sign_in_not_recent' && e.loginUrl === loginUrl + '&provider=google');
  await assert.rejects(old(answer, 403), e => e.code === 'http_error' && e.loginUrl === undefined);
  let destination;
  const sdk = client(async () => json(record));
  globalThis.location = {origin, pathname: '/people', search: '?tab=roles', assign: value => { destination = value; }};
  sdk.login(kept.loginUrl);
  const target = new URL(destination);
  assert.equal(target.origin + target.pathname, origin + '/auth/login');
  assert.equal(target.searchParams.get('max_age'), '900'); assert.equal(target.searchParams.get('return_to'), '/people?tab=roles');
  // A session of a further provider signs in again there.
  sdk.login(loginUrl + '&provider=google');
  assert.equal(new URL(destination).searchParams.get('provider'), 'google');
  destination = undefined;
  for (const bad of ['https://evil.example/', '/auth/login', '', null, 1, {}, {provider: 'x&a=b'}, {provider: 'google', x: 1}]) assert.throws(() => sdk.login(bad), error('invalid_input'));
  assert.equal(destination, undefined);
});

test('ST-SUP-RC24-OC22-T01 A page signs a person in at a provider of the list, and adds a sign-in with no address of the provider', async () => {
  const calls = [];
  let destination, attach = () => json({continue_url: '/auth/attach/start'}), providers = {providers: ['google', 'apple']};
  const sdk = client(async (url, options) => {
    calls.push([options.method, url, options.headers['X-CSRF-Token'], options.body]);
    if (url === origin + '/auth/providers') return json(providers);
    if (url === origin + '/auth/session') return session();
    return attach();
  });
  globalThis.location = {origin, pathname: '/settings', search: '?tab=me', assign: value => { destination = value; }};
  assert.deepEqual(await sdk.signInProviders(), ['google', 'apple']);
  for (const wrong of [{}, {providers: 'google'}, {providers: ['//evil.example']}, []]) { providers = wrong; await assert.rejects(sdk.signInProviders(), error('invalid_response')); }
  sdk.login({provider: 'google'});
  assert.equal(destination, origin + '/auth/login?provider=google&return_to=%2Fsettings%3Ftab%3Dme');
  calls.length = 0;
  assert.equal(await sdk.addSignIn('google'), undefined);
  assert.equal(destination, origin + '/auth/attach/start');
  assert.deepEqual(calls.map(c => c[0] + ' ' + c[1]), ['GET ' + origin + '/auth/session', 'POST ' + origin + '/auth/attach?provider=google&return_to=%2Fsettings%3Ftab%3Dme']);
  assert.ok(calls[1][2] && calls[1][3] === undefined);
  destination = undefined; calls.length = 0;
  for (const bad of [undefined, '', 'Google', 'x&return_to=//evil.example', {provider: 'google'}]) await assert.rejects(sdk.addSignIn(bad), error('invalid_input'));
  assert.equal(calls.length, 0);
  for (const continue_url of ['https://evil.example/', '//evil.example/auth/attach/start', 'javascript:alert(1)', undefined]) { attach = () => json({continue_url}); await assert.rejects(sdk.addSignIn('google'), error('invalid_response')); }
  attach = () => json({error: 'sign_in_not_recent', login_url: '/auth/login?max_age=900', statusCode: 401}, 401);
  await assert.rejects(sdk.addSignIn('google'), e => e.code === 'sign_in_not_recent' && e.loginUrl === '/auth/login?max_age=900');
  assert.equal(destination, undefined);
});

test('ST-SUP-RC24-OC12-T01 A trace context of the emitted client stays with one operation', async () => {
  const parent = '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01';
  const calls = [];
  client(async (url, options) => { calls.push(options.headers); return new URL(url).pathname === '/auth/session' ? session() : json(record, options.method === 'POST' ? 201 : 200); });
  const config = {traceparent: parent};
  const traced = createBrowserClient();
  const pending = traced.getRecord({id: 'r1'}, config);
  config.traceparent = undefined;
  await pending;
  assert.equal(calls.at(-1).traceparent, parent);
  assert.equal(calls.at(-1).tracestate, undefined);
  assert.equal(calls.at(-1).baggage, undefined);
  await traced.createRecord({body: requestRecord}, {traceparent: parent});
  assert.equal(calls.at(-2).traceparent, parent);
  assert.equal(calls.at(-1).traceparent, parent);
  assert.equal(calls.at(-1)['X-CSRF-Token'], csrf);
  await traced.getRecord({id: 'r1'});
  assert.equal(calls.at(-1).traceparent, undefined);
  const count = calls.length;
  for (const bad of [null, [], {headers: {}}, {traceparent: ''}, {traceparent: parent.toUpperCase()}, {traceparent: parent + '\r\nX-Private: x'}, {traceparent: parent + '\n'}, {traceparent: parent.replace('b7ad6b7169203331','0000000000000000')}, {traceparent: parent.replace('0af7651916cd43dd8448eb211c80319c','0'.repeat(32))}, {traceparent: parent.replace('-01','-ff')}, {tracestate: 'private'}, {baggage: 'private'}]) {
    await assert.rejects(traced.getRecord({id: 'r1'}, bad), error('invalid_input'));
  }
  assert.equal(calls.length, count);
});
test('ST-SUP-RC24-OC15-T01 The emitted client sends a declared forwarded header from its input, checks it, and makes no request for a bad one', async () => {
  const requests = [];
  const sdk = client(async (url, options) => {
    requests.push([url, options]);
    if (url.endsWith('/auth/session')) return session();
    return new Response(null, {status: 204});
  });
  await sdk.archiveRecord({id: 'r1', idempotencyKey: '"k-1"', prefer: 'wait=2'});
  const [url, options] = requests[requests.length - 1];
  assert.equal(url, origin + '/api/records/r1/archive');
  assert.equal(options.headers['Idempotency-Key'], '"k-1"'); assert.equal(options.headers.Prefer, 'wait=2'); assert.equal(options.headers['X-CSRF-Token'], csrf);
  await sdk.archiveRecord({id: 'r2', idempotencyKey: '"k-2"'});
  assert.equal(requests[requests.length - 1][1].headers.Prefer, undefined);
  const before = requests.length;
  for (const input of [{id: 'r1'}, {id: 'r1', idempotencyKey: ''}, {id: 'r1', idempotencyKey: 'a b'}, {id: 'r1', idempotencyKey: 'k\r\nX-Evil: 1'}, {id: 'r1', idempotencyKey: 'k'.repeat(1025)}, {id: 'r1', idempotencyKey: 7}, {id: 'r1', idempotencyKey: '"k"', 'Idempotency-Key': '"k"'}]) await assert.rejects(sdk.archiveRecord(input), error('invalid_input'));
  assert.equal(requests.length, before);
});
test('ST-SUP-RC24-OC21-T01 A change takes the row that was read, sends its version, and tells a row that changed since', async () => {
  const requests = []; let status = 204;
  const sdk = client(async (url, options) => {
    if (url.endsWith('/auth/session')) return session();
    requests.push([url, options]);
    return status === 204 ? new Response(null, {status}) : new Response('{"code":"row.version_changed"}', {status, headers: {'Content-Type': 'application/problem+json'}});
  });
  await sdk.replaceRecord({id: 'r1', read: {id: 'r1', name: 'One', version: 7}});
  assert.equal(requests[0][1].headers['If-Match'], '"7"');
  for (const read of [undefined, null, 7, '"7"', {}, {version: '7'}, {version: 0}, {version: 1.5}, {version: 2 ** 53}]) await assert.rejects(sdk.replaceRecord({id: 'r1', read}), error('invalid_input'));
  await assert.rejects(sdk.replaceRecord({id: 'r1'}), error('invalid_input'));
  assert.equal(requests.length, 1);
  status = 412;
  await assert.rejects(sdk.replaceRecord({id: 'r1', read: {version: 7}}), failure => failure.versionChanged === true && failure.status === 412);
  status = 409;
  await assert.rejects(sdk.replaceRecord({id: 'r1', read: {version: 7}}), failure => failure.versionChanged === false);
});
test('ST-SUP-RC24-OC14-T02 The emitted client checks the uuid, byte and decimal int64 forms of a service document in each direction', async () => {
  const good = {...record, ref: '01A1F36A-1892-7268-b845-86cb7837c2c8', blob: 'aGk=', big: '-9223372036854775808'};
  const ok = client(async () => json(good)); assert.equal((await ok.getRecord({id: 'r1'})).body.big, '-9223372036854775808');
  for (const bad of [{ref: '01a1f36a18927268b84586cb7837c2c8'}, {ref: '01a1f36a-1892-7268-b845-86cb7837c2cz'}, {blob: 'aGk'}, {blob: 'a$k='}, {big: '9223372036854775808'}, {big: '01'}, {big: '1.5'}, {big: 7}]) {
    const sdk = client(async () => json({...record, ...bad})); await assert.rejects(sdk.getRecord({id: 'r1'}), error('invalid_response'));
  }
  let calls = 0; const sdk = client(async () => { calls++; return json(record, 201); });
  await assert.rejects(sdk.createRecord({body: {...requestRecord, big: '-9223372036854775809'}}), error('invalid_input'));
  assert.equal(calls, 0);
});
test('ST-SUP-RC24-OC18-T01 An upload of the emitted client sends the Blob with its declared type and the CSRF token, and a file that does not fit makes no request', async () => {
  const requests = [];
  const sdk = client(async (url, options) => { requests.push([url, options]); return url.endsWith('/auth/session') ? session() : json({state: 'ready'}, 201); });
  const file = new Blob(['%PDF-'], {type: 'application/pdf'});
  const stored = await sdk.uploadScan({id: 'r 1', file, prefer: 'wait=5'});
  assert.deepEqual([stored.status, stored.body.state], [201, 'ready']);
  const [url, options] = requests[1];
  assert.equal(url, origin + '/api/records/r%201/scan'); assert.equal(options.method, 'PUT'); assert.equal(options.body, file);
  assert.deepEqual([options.headers['Content-Type'], options.headers['X-CSRF-Token'], options.headers.Prefer], ['application/pdf', csrf, 'wait=5']);
  await sdk.uploadScan({id: 'r1', file: new Blob(['x']), mediaType: 'image/png'});
  assert.equal(requests[3][1].headers['Content-Type'], 'image/png');
  await sdk.uploadAnything({id: 'r1', file: new Blob(['x'])});
  assert.equal(requests[5][1].headers['Content-Type'], 'application/octet-stream');
  const before = requests.length;
  for (const input of [{id: 'r1'}, {id: 'r1', file: 'text'}, {id: 'r1', file: new Blob(['x'])}, {id: 'r1', file: new Blob(['x'], {type: 'text/html'})}, {id: 'r1', file, mediaType: 'text/html'},
    {id: 'r1', file: new Blob([new Uint8Array(3145729)], {type: 'application/pdf'})}, {id: 'r1', file, files: {}}, {file}, {id: 'r1', file, reprDigest: 'x'}, null, []]) {
    await assert.rejects(sdk.uploadScan(input), error('invalid_input'));
  }
  await assert.rejects(sdk.uploadAnything({id: 'r1', file: new Blob(['x']), mediaType: 'text/plain\r\nx: y'}), error('invalid_input'));
  await assert.rejects(sdk.getRecord({id: 'r1', file}), error('invalid_input'));
  assert.equal(requests.length, before);
  // A refusal of the file names its code.
  await assert.rejects(client(async url => url.endsWith('/auth/session') ? session() : json({code: 'file.space'}, 413)).uploadScan({id: 'r1', file}), e => e.status === 413 && e.apiCode === 'file.space');
});
test('ST-SUP-RC24-OC18-T02 A download of the emitted client gives the bytes with their type and a safe name, and ends one that is too large or of another type', async () => {
  const bytes = new Uint8Array(3145728).fill(7);
  const answer = (body, headers) => client(async () => new Response(body, {status: 200, headers}));
  const got = await answer(bytes, {'Content-Type': 'application/pdf', ETag: '"h"', 'Content-Disposition': "attachment; filename*=utf-8''tr%C3%A4ck%201.pdf"}).downloadScan({id: 'r1'});
  assert.deepEqual([got.status, got.body.size, got.body.type, got.fileName, got.etag], [200, 3145728, 'application/pdf', 'träck 1.pdf', '"h"']);
  assert.deepEqual(new Uint8Array(await got.body.arrayBuffer()), bytes);
  for (const [disposition, want] of [['attachment; filename="a b.pdf"', 'a b.pdf'], ['attachment; filename=a.pdf', 'a.pdf'], ['attachment', null], ["attachment; filename*=utf-8''..%2Fx", null], ["attachment; filename*=utf-8''%zz", null], ['', null]]) {
    assert.equal((await answer('x', {'Content-Type': 'image/png', 'Content-Disposition': disposition}).downloadScan({id: 'r1'})).fileName, want);
  }
  await assert.rejects(answer(new Uint8Array(3145729), {'Content-Type': 'application/pdf'}).downloadScan({id: 'r1'}), error('response_limit'));
  await assert.rejects(answer('<script>', {'Content-Type': 'text/html'}).downloadScan({id: 'r1'}), error('invalid_response'));
  await assert.rejects(client(async () => json({code: 'file.busy'}, 503, {'Retry-After': '1'})).downloadScan({id: 'r1'}), e => e.status === 503 && e.apiCode === 'file.busy' && e.retryAfter === 1);
});
test('ST-SUP-RC24-OC18-T03 A command of the emitted client sends its JSON first and each file under its name, and only JSON when it has none and the document takes it alone', async () => {
  const requests = [];
  const sdk = client(async (url, options) => { requests.push([url, options]); return url.endsWith('/auth/session') ? session() : json({state: 'ready'}); });
  await sdk.addScans({body: {names: ['a', 'b']}, files: {a: new Blob(['1'], {type: 'image/png'}), b: new Blob(['22'], {type: 'image/png'})}});
  const form = requests[1][1].body;
  assert.ok(form instanceof FormData); assert.equal(requests[1][1].headers['Content-Type'], undefined);
  assert.deepEqual([...form.keys()], ['request', 'a', 'b']);
  assert.equal(form.get('request').type, 'application/json'); assert.deepEqual(JSON.parse(await form.get('request').text()), {names: ['a', 'b']});
  assert.deepEqual([form.get('b').type, await form.get('b').text()], ['image/png', '22']);
  await sdk.addScans({body: {names: []}});
  assert.deepEqual([requests[3][1].body, requests[3][1].headers['Content-Type']], ['{"names":[]}', 'application/json']);
  // A command whose document has only the form gets its JSON in the form too.
  await sdk.importScans({body: {names: []}});
  assert.deepEqual([...requests[5][1].body.keys()], ['request']); assert.equal(requests[5][1].headers['Content-Type'], undefined);
  assert.deepEqual(JSON.parse(await requests[5][1].body.get('request').text()), {names: []});
  const before = requests.length;
  const small = new Blob(['x']);
  for (const files of [{a: 'text'}, {request: small}, {'a"': small}, {'': small}, [small], null, {a: new Blob([new Uint8Array((1 << 20) + 1)])},
    Object.fromEntries(Array.from({length: 1001}, (_, i) => ['f' + i, small])), Object.fromEntries(Array.from({length: 17}, (_, i) => ['f' + i, new Blob([new Uint8Array(1 << 20)])]))]) {
    await assert.rejects(sdk.addScans({body: {names: []}, files}), error('invalid_input'));
  }
  assert.equal(requests.length, before);
});
test('ST-SUP-RC24-OC17-T01 The error of a limited request names its code and its retry time', async () => {
  for (const [code, after, wantCode, wantAfter] of [
    ['rate.caller_limited', '3', 'rate.caller_limited', 3],
    ['rate.tenant_limited', '40', 'rate.tenant_limited', 40],
    ['rate.search_limited', '2', 'rate.search_limited', 2],
    ['rate.other_limited', '3', undefined, 3],
  ]) {
    let calls = 0;
    const sdk = client(async () => { calls++; return new Response(JSON.stringify({type: 'about:blank', title: 'Too many requests', status: 429, code, detail: 'private'}), {status: 429, headers: {'Content-Type': 'application/problem+json', 'Retry-After': after}}); });
    await assert.rejects(sdk.getRecord({id: 'r1'}), e => {
      assert.ok(error('http_error', 429)(e));
      assert.equal(e.apiCode, wantCode, code);
      assert.equal(e.retryAfter, wantAfter, code);
      return true;
    });
    assert.equal(calls, 1, 'the client does not send a limited request again itself');
  }
});
