// ST-SUP-RC20-OC75-T57: the requests of the trash and the archive through the generated TypeScript client, against the
// built service.
import assert from 'node:assert/strict';
import {createBrowserClient, SDKError} from '../tssdk/index.js';

const {base, tenant, owner, after, space, a, c} = JSON.parse(process.env.STEGO_CHECK_INPUT);
const origin = 'https://console.example.test';
const send = globalThis.fetch;
globalThis.location = {origin};
// The browser backend: it holds the session, and sends each request of the API with the token of the caller.
globalThis.fetch = async (address, {method, headers, body}) => {
  const url = new URL(address);
  assert.equal(url.origin, origin);
  if (url.pathname === '/auth/session') {
    return Response.json({authenticated: true, roles: [], user: {sub: 'owner'}, expires_at: Date.now() + 60000, csrf_token: 'a'.repeat(43)});
  }
  return send(base + url.pathname + url.search, {method, body, headers: {...headers, Authorization: 'Bearer ' + owner}});
};
const client = createBrowserClient();
const at = {space_id: space, stegoTenant: tenant};
const refused = (call, status, code) => assert.rejects(call, e => e instanceof SDKError && e.status === status && e.apiCode === code);

// The trash takes the row that was read, and its list gives the row that the restore takes.
const {body: folder} = await client.readNodes({...at, id: a, authzRevocationAfter: after});
const {body: gone} = await client.trashNodes({...at, id: a, read: folder});
assert.equal(Date.parse(gone.purge_time) - Date.parse(gone.trash_time), 30 * 24 * 3600 * 1000);
await refused(client.trashNodes({...at, id: a, read: gone}), 404, undefined);
const {body: trash} = await client.listTrashNodes(at);
assert.deepEqual(trash.items.map(row => [row.name, row.version]), [['a', gone.version]]);
const {body: other} = await client.createNodes({...at, body: {variant: 'leaf', name: 'other', code: 'T-1'}});
await refused(client.restoreNodes({...at, id: a, read: trash.items[0], body: {}}), 409, 'row.taken');
const {body: back} = await client.restoreNodes({...at, id: a, read: trash.items[0], body: {rows: [{id: c, code: 'T-2'}]}});
assert.equal(back.trash_time, undefined);
await refused(client.restoreNodes({...at, id: a, read: back, body: {}}), 409, 'row.not_in_trash');
assert.equal((await client.readNodes({...at, id: c})).body.code, 'T-2');
assert.equal(other.code, 'T-1');

// The archive, and a change of a row below an archived one.
const {body: kept} = await client.archiveNodes({...at, id: a, read: back});
assert.ok(kept.archive_time && !kept.archive_inherited);
const {body: below} = await client.readNodes({...at, id: c});
assert.equal(below.archive_inherited, true);
await refused(client.patchNodes({...at, id: c, read: below, body: {name: 'new'}}), 409, 'row.archived');
await refused(client.unarchiveNodes({...at, id: c, read: below}), 409, 'row.archived');
const {body: archive} = await client.listArchiveNodes(at);
assert.deepEqual(archive.items.map(row => row.name), ['a']);
const {body: live} = await client.unarchiveNodes({...at, id: a, read: archive.items[0]});
assert.equal(live.archive_time, undefined);
await refused(client.unarchiveNodes({...at, id: a, read: live}), 409, 'row.not_archived');
console.log('all checks of the client passed');
