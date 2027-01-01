This component generates the declared queries of a service. Each query gets
its slot contract in the package queries and one handler in the package
queries/serve.

The slot contract holds the read-only value of each entity that a query reads,
and for each query its request, response, handle and fill types, its
repositories and its refusals. The query slot (query.query) is this Go
contract, not a protobuf message. The fill of a query is the function Fill of
its package under fills. It gets the decoded request and one read-only query
handle.

Each get and list query gets one handler on query.Serve of the runtime library
(github.com/910-software-solutions/stego/registry/runtime/query), which serve.Handlers.Routes mounts. On the runtime
data path the compiler makes the handlers with the query runtime, the verifier
and the probes, and main.go registers the route of each query. The handler
verifies the
caller, opens one READ ONLY transaction of the caller's tenant and calls the
fill once. A get query decides its declared permission on its resource before
the fill: a deny is not found, as a missing row is. A list query pages with
the sealed cursor of the runtime.

A query with a gRPC method is also served over gRPC by the grpc-application
component (ST-SUP-RC07-OC19), with the same fill, decision and refusals:
query.ServeRPC reads the request from the method's message and writes the
JSON body of the HTTP handler into its response message. The compiler marks a
query whose method is a server stream as a stream query from the proto files
(ST-SUP-RC33-OC08). A stream query is served over gRPC only, through
query.ServeStream on its run function on query.RunStream, and gets no HTTP
route.

A secret field is never read: the read-only value and the reads leave it out.

An entity may declare `expected_cardinality: small`. Its lists then read only
the rows that the authorization provider's resource search gives (ST-SUP-RP11-LC20). An
ordered list takes at most 10000 keys. Above that, the list fails, and the
runtime counts it in the metric `query.list.over_bound`, with the entity as
an attribute. Alert on this metric. When it fires, the entity is not small:
declare it `expected_cardinality: large`, or remove the setting. There is no
quota at create (ST-SUP-Q116, decided 2026-11-12).

The search also gives what the person reaches in other tenants, because the
provider cannot search one tenant only. After 10000 such results the list pages
the table, as for a large entity, and the runtime counts it in the metric
`query.list.search_abandoned`, with the entity as an attribute. No alert is
needed: the list is complete, and only its work is larger.

The lists of one entity that one person runs at one time read one after another
on each replica. A search of more than 1000 results is long, and one person runs
one long search at a time, of each entity. A list that waits holds no database
connection. A list that waited 5 seconds answers 429 with the code
`rate.search_limited` and `Retry-After`, and the runtime counts it in the metric
`query.list.search_busy`, with the entity as an attribute. A person with a few
pages open does not get this answer. There is nothing to set: the number of long
searches of a replica follows from the size of its connection pool.

The component needs pooled tenancy with the key tenant_id and the
domain-probe component. The stage is ga.
