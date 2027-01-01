// ST-SUP-RC20-OC68-T23: the types that the generated TypeScript client gives to the requests of a tree.
import {createBrowserClient, type RequestSchemas, type Schemas} from './tssdk/index.js';
const client = createBrowserClient();
const top = await client.listTopNodes({space_id: 's', stegoTenant: 't', pageSize: 50, cursor: 'c', orderBy: 'name', search: "variant = 'leaf'", fields: 'name'});
const level = await client.listChildrenNodes({space_id: 's', stegoTenant: 't', id: 'r', pageSize: 50, cursor: top.body.next, orderBy: 'created_time desc'});
const shared = await client.listSharedNodes({space_id: 's', stegoTenant: 't', cursor: 'c'});
// One function takes an item of each of the three lists.
type Item = NonNullable<typeof level.body.items>[number];
const show = (item: Item): [string, string, string | undefined, boolean, boolean, number, boolean, number | undefined] => {
  const row: Schemas['Node'] = item;
  if (!item.can || !item.children) throw new Error('no item');
  return [row.name, row.made_by, item.created_time, item.can.edit, item.can.remove, item.children.count, item.children.more, item.children.by?.folder];
};
for (const page of [top, level, shared]) page.body.items?.map(show);
const next: string | undefined = shared.body.next;
const path = await client.readPathNodes({space_id: 's', stegoTenant: 't', id: 'r'});
const names: string[] | undefined = path.body.items?.map(row => row.name);
const size = await client.readSizeNodes({space_id: 's', stegoTenant: 't', id: 'r'});
const [count, more]: [number, boolean] = [size.body.count, size.body.more];
const body: RequestSchemas['NodeCreateRequest'] = {name: 'n', variant: 'folder', parent_id: 'p'};
await client.createNodes({space_id: 's', stegoTenant: 't', body});
void [next, names, count, more];
// @ts-expect-error The variant of a row is one of its values.
const wrong: RequestSchemas['NodeCreateRequest'] = {name: 'n', variant: 'other'};
// @ts-expect-error The level below a row needs the row.
client.listChildrenNodes({space_id: 's', stegoTenant: 't'});
// @ts-expect-error The top level takes no row.
client.listTopNodes({space_id: 's', stegoTenant: 't', id: 'r'});
// @ts-expect-error A path has no pages.
client.readPathNodes({space_id: 's', stegoTenant: 't', id: 'r', cursor: 'c'});
// @ts-expect-error A count is a number.
const text: string = size.body.count;
// @ts-expect-error A decision is a boolean.
const decision: string | undefined = level.body.items?.[0]?.can?.edit;
void [wrong, text, decision];
