This component generates the per-service part of the ledger of an entity of
kind ledger, on top of the runtime library
github.com/910-software-solutions/stego/registry/runtime/ledger
(ST-SUP-RP08). An entity of kind ledger selects it (ST-GEN-INV37).

The runtime library holds what is the same for every declaration: the four
tables accounts, transfers, entries and balance_snapshots that every declared
ledger shares, each row keyed by ledger_id; the owner functions that post,
pend, post a pending transfer, void and reverse, each in one statement and
with the row lock of a limited account only; the guard triggers; the grants
(SELECT only for the runtime role); and the snapshot, ledger_check and expiry
sweep jobs.

From the declaration the component generates the package internal/ledger:

- Declared, the settings of each ledger: its ledger ID (the entity name in
  snake case), its one currency, its pending timeout, its snapshot interval
  (1000 when the declaration gives none) and its account codes, each with its
  normal side, hot flag and minimum balance;
- Migration, the runtime ledger's DDL text for the declared ledgers followed
  by Constraints: a CHECK constraint on transfers that holds each ledger to
  its declared transfer codes, and on accounts one CHECK constraint for each
  account code with a minimum balance, which pins that minimum. The owner
  role runs it in the migration job, so it owns the tables;
- Port, the ledger port of seven operations (post, pend, post a pending
  transfer, void, reverse, balance, balance at an effective time). Bind and
  BindAll give the ports over a transaction of a tenant. A slot fill posts only
  through a Port; it never gets a store, an SQL handle or a transaction;
- Jobs and Register, which register the three jobs for the controller mode
  only, and WatchHealth, which makes a failed ledger_check make the controller
  not ready, with the reason that names ledger_check;
- Routes, the endpoints of the declared operations of each collection over a
  ledger: create (POST /<collection>), post, void and reverse
  (POST /<collection>/{id}/post, /void, /reverse), read
  (GET /<collection>/{id}) and list (GET /<collection>). No endpoint updates
  or deletes. Routes takes the service authorizer (Authorizer) and registers
  nothing without one. Each endpoint first decides the permission that the
  ledger entity states for its operation, and a write also decides each
  account that it moves money out of, with the owner of its account code. A
  deny answers 404 and writes nothing. A refused post, void or reverse
  answers a fixed text, never a database message;
- openapi.json, the OpenAPI document of these endpoints, also embedded as
  OpenAPI. Every amount is an integer of minor units and every currency a
  string.

Generation refuses a money field of a float type, a ledger with no or more
than one currency, update, delete or any other operation that is not a
ledger operation on a collection over a ledger, an operation whose permission
the ledger entity does not state, and a path prefix that is not lower-case
path segments, each with a fault that names the field or the collection and
the operation. A CHECK constraint name that would be longer than 63 bytes
gets a short name with a hash of the ledger ID and the account code.

The package holds no posting SQL. The list endpoint reads one page of
transfer IDs with a SELECT and reads each transfer through the runtime
ledger.

The generated service does not call Migration, Register, WatchHealth and
Routes yet: wiring them into the runtime wiring of the compiler is the next
step of the component. Until then, generation refuses an entity of kind
ledger (ST-SUP-RC31-OC14), so no service holds a ledger that is half wired.
