// ST-SUP-RC24-OC13-T01 The emitted declarations compile under strict TypeScript and separate the two model directions
import {createBrowserClient, SDKError, type RequestSchemas, type Client} from './sdk/index.js';
const client: Client = createBrowserClient();
const body: RequestSchemas['Record'] = {id: 'r1', name: 'One', count: 0, enabled: false, description: null};
const response = await client.createRecord({body});
const name: string = response.body.name;
// The revocation of the create goes into the next write of the child (walkthrough 21, P-D).
const after: string | null = response.authzRevocationLocation;
void after;
await client.getRecord({id: 'r1', search: 'One'}, {signal: new AbortController().signal, traceparent: '00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01'});
await client.deleteRecord({id: 'r1'});
// A change takes the row that was read, whose version the client sends (ST-SUP-RC24-OC21).
const row = {...body, version: 7};
await client.replaceRecord({id: 'r1', read: row});
// @ts-expect-error A change with no row that was read does not compile.
client.replaceRecord({id: 'r1'});
// @ts-expect-error A required path argument is absent.
client.getRecord();
// @ts-expect-error The body has an incorrect field type.
client.createRecord({body: {...body, count: 'zero'}});
// @ts-expect-error OAuth credentials cannot be supplied by browser code.
client.getRecord({id: 'r1'}, {token: 'private'});
void name;
// ST-SUP-RC24-OC18: a file is a Blob, an upload takes only a declared type, and a download gives a Blob and its name.
const scan = await client.downloadScan({id: 'r1'});
const bytes: Blob = scan.body; const fileName: string | null = scan.fileName; void fileName;
await client.uploadScan({id: 'r1', file: bytes, mediaType: 'application/pdf'});
await client.uploadAnything({id: 'r1', file: bytes, mediaType: 'text/plain'});
await client.addScans({body: {names: ['a']}, files: {a: bytes}});
// @ts-expect-error The file is absent.
client.uploadScan({id: 'r1'});
// @ts-expect-error The field does not take this media type.
client.uploadScan({id: 'r1', file: bytes, mediaType: 'text/html'});

// @ts-expect-error Response-only fields cannot be sent.
client.createRecord({body: {id: "r", name: "x", count: 0, enabled: false, server_id: "server"}});
const again: string | undefined = new SDKError("sign_in_not_recent", 401).loginUrl;
client.login(again); client.login(); client.login({provider: 'google'});
const names: string[] = await client.signInProviders(); await client.addSignIn(names[0] ?? 'google');
