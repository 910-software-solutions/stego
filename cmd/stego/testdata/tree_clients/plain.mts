// ST-SUP-RC20-OC68-T25: the types of a tree of a service with no envelope: a page is the array of its items.
import {createBrowserClient} from './tssdk/index.js';
const client = createBrowserClient();
const level = await client.listChildrenNodes({space_id: 's', stegoTenant: 't', id: 'r'});
const lists = [(await client.listTopNodes({space_id: 's', stegoTenant: 't'})).body, level.body, (await client.listSharedNodes({space_id: 's', stegoTenant: 't'})).body];
const counts: (number | undefined)[] = lists.flatMap(items => items.map(item => item.can?.edit ? item.children?.count : item.children?.by?.leaf));
const names: string[] = (await client.readPathNodes({space_id: 's', stegoTenant: 't', id: 'r'})).body.map(row => row.name);
const size: number = (await client.readSizeNodes({space_id: 's', stegoTenant: 't', id: 'r'})).body.count;
void [counts, names, size];
