// ST-SUP-RC20-OC74-T12: the versions of a file through the generated TypeScript client, against the built service.
import assert from 'node:assert/strict';
import {createBrowserClient, SDKError} from '../tssdk/index.js';

const {base, tenant, owner, after, space, c} = JSON.parse(process.env.STEGO_CHECK_INPUT);
const origin = 'https://console.example.test';
const send = globalThis.fetch;
globalThis.location = {origin};
// The browser backend: it holds the session, and sends each request of the API with the token of the caller.
globalThis.fetch = async (address, {method, headers, body}) => {
  const url = new URL(address);
  if (url.pathname === '/auth/session') {
    return Response.json({authenticated: true, roles: [], user: {sub: 'owner'}, expires_at: Date.now() + 60000, csrf_token: 'a'.repeat(43)});
  }
  return send(base + url.pathname + url.search, {method, body, headers: {...headers, Authorization: 'Bearer ' + owner}});
};
const client = createBrowserClient();
const file = text => new Blob([text], {type: 'text/plain'});
const refusal = (status, apiCode) => e => e instanceof SDKError && e.status === status && e.apiCode === apiCode;

const first = await client.uploadNodesContent({space_id: space, stegoTenant: tenant, id: c, file: file('one'), authzRevocationAfter: after});
assert.deepEqual([first.status, first.body.version], [201, 1]);
await assert.rejects(client.uploadNodesContent({space_id: space, stegoTenant: tenant, id: c, file: file('two')}), refusal(428, 'file.version_required'));
const second = await client.uploadNodesContent({space_id: space, stegoTenant: tenant, id: c, file: file('two'), ifMatch: first.etag});
assert.deepEqual([second.status, second.body.version], [201, 2]);
await assert.rejects(client.uploadNodesContent({space_id: space, stegoTenant: tenant, id: c, file: file('three'), ifMatch: first.etag}), refusal(412, 'file.version_changed'));
const page = await client.listNodesContentVersions({space_id: space, stegoTenant: tenant, id: c, pageSize: 1});
assert.deepEqual([page.body.items.map(v => v.version), page.body.next], [[2], '2']);
const rest = await client.listNodesContentVersions({space_id: space, stegoTenant: tenant, id: c, cursor: page.body.next});
assert.deepEqual([rest.body.items.map(v => [v.version, v.bytes]), rest.body.next], [[[1, 3]], undefined]);
const old = await client.downloadNodesContentVersion({space_id: space, stegoTenant: tenant, id: c, version: 1});
assert.deepEqual([await old.body.text(), old.fileName, old.etag], ['one', 'c', first.etag]);
assert.equal(await (await client.downloadNodesContent({space_id: space, stegoTenant: tenant, id: c})).body.text(), 'two');
const sorted = await client.listTopNodes({space_id: space, stegoTenant: tenant, orderBy: 'content.bytes desc'});
assert.equal(sorted.body.items.find(item => item.name === 'a').children.bytes, 3);
console.log('all checks of the client passed');
