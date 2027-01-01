// ST-SUP-RC20-OC68-T21: the requests of a tree through the generated TypeScript client, against the built service.
import assert from 'node:assert/strict';
import {createBrowserClient, SDKError} from '../tssdk/index.js';

const {base, tenant, owner, friend, maker, after, space, a, b, c} = JSON.parse(process.env.STEGO_CHECK_INPUT);
const origin = 'https://console.example.test';
const send = globalThis.fetch;
const requests = [];
let token = owner, stub;
globalThis.location = {origin};
// The browser backend: it holds the session, and sends each request of the API with the token of the caller.
globalThis.fetch = async (address, {method, headers, body}) => {
  const url = new URL(address);
  assert.equal(url.origin, origin);
  if (url.pathname === '/auth/session') {
    return Response.json({authenticated: true, roles: [], user: {sub: 'owner'}, expires_at: Date.now() + 60000, csrf_token: 'a'.repeat(43)});
  }
  requests.push(method + ' ' + url.pathname.split('/nodes')[1] + url.search);
  return stub ?? send(base + url.pathname + url.search, {method, body, headers: {...headers, Authorization: 'Bearer ' + token}});
};
const client = createBrowserClient();
const names = result => result.body.items.map(item => item.name).join(' ');

// The levels, with the parameters of a list and the cursor of the next page.
const first = await client.listTopNodes({space_id: space, stegoTenant: tenant, orderBy: 'name', pageSize: 1, authzRevocationAfter: after});
const [item] = first.body.items;
assert.equal(names(first), 'a');
assert.equal(item.made_by, maker);
assert.ok(Date.now() - Date.parse(item.created_time) < 3600000 && item.updated_time);
assert.equal(JSON.stringify(item.can), '{"edit":true,"remove":true}');
assert.deepEqual([item.children.count, item.children.more, item.children.by.folder, item.children.by.leaf], [2, false, 1, 1]);
const second = await client.listTopNodes({space_id: space, stegoTenant: tenant, orderBy: 'name', pageSize: 1, cursor: first.body.next});
assert.equal(names(second), 'z');
assert.equal(names(await client.listChildrenNodes({space_id: space, stegoTenant: tenant, id: a, orderBy: 'name desc', search: "variant = 'leaf'"})), 'c');
assert.deepEqual(requests.map(r => r.replace(/cursor=[^&]+/, 'cursor=C')), [
  'GET /children?orderBy=name&pageSize=1', 'GET /children?cursor=C&orderBy=name&pageSize=1',
  `GET /${a}/children?orderBy=name+desc&search=variant+%3D+%27leaf%27`]);

// The path, the size and the shared rows.
assert.equal(names(await client.readPathNodes({space_id: space, stegoTenant: tenant, id: c})), 'a c');
assert.equal(JSON.stringify((await client.readSizeNodes({space_id: space, stegoTenant: tenant, id: a})).body), '{"bytes":0,"count":2,"more":false}');
token = friend;
const shared = await client.listSharedNodes({space_id: space, stegoTenant: tenant});
assert.equal(names(shared), 'a');
assert.equal(shared.body.items[0].can.edit, false);
token = owner;

// A refusal gives its code when the declaration lists it, as each code of a problem does.
const refusal = (status, apiCode) => e => e instanceof SDKError && e.status === status && e.apiCode === apiCode;
const {body: read} = await client.readNodes({space_id: space, stegoTenant: tenant, id: a});
await assert.rejects(client.updateNodes({space_id: space, stegoTenant: tenant, id: a, read, body: {name: 'a', variant: 'folder', parent_id: b}}), refusal(409, 'tree.circle'));
let parent = b, authzRevocationAfter = after;
const create = name => client.createNodes({space_id: space, stegoTenant: tenant, body: {name, variant: 'folder', parent_id: parent}, authzRevocationAfter});
for (const name of ['third', 'fourth']) {
  const made = await create(name);
  assert.equal(made.body.made_by, maker);
  parent = made.body.id;
  authzRevocationAfter = made.authzRevocationLocation;
}
await assert.rejects(create('fifth'), refusal(409, 'tree.depth'));
// This service deletes the rows below with a row, and too many shares are 10,000: a stand-in answers these two codes.
const problem = (status, code) => new Response(JSON.stringify({status, code}), {status, headers: {'Content-Type': 'application/problem+json'}});
stub = problem(409, 'tree.not_empty');
await assert.rejects(client.deleteNodes({space_id: space, stegoTenant: tenant, id: a, read}), refusal(409, 'tree.not_empty'));
stub = problem(422, 'tree.too_many_shared');
await assert.rejects(client.listSharedNodes({space_id: space, stegoTenant: tenant}), refusal(422, 'tree.too_many_shared'));
console.log('all checks of the client passed');
