# Proposed requirements and decisions for the STEGO release gate (2026-12-12)

Request: 01a2672f-385f-7beb-9e7f-4fa0da26391a, "STEGO release gate back to green".
Status: **draft for the Product owner. Nothing here is approved.** No design record changes until a person says so.
AGENTS.md forbids agents to add or change design records (requirements, invariants, flows, contracts), so each
item below waits for a decision.

Each item has: the ID (existing, or a proposed free ID), the code it covers, the proposed wording, and a proposal:

- **keep**: the behaviour is wanted. Write the record (or build and test the existing one).
- **retire**: the test or record proves nothing a user needs. Remove it. A test is removed only when another test
  that still covers the same behaviour is named.
- **rewrite**: the record or the test must change (for example, a flow step must invoke the command that the
  existing code carries out).

## Counts

Measured with `assure.CodeFaults` plus `assure.MeasureCoverage`, the code that `assure gate release` runs, with the
pinned Lathe (c9a591d8, `lathe check` runs on the Mac). Main is db23888f6 (tag registry/runtime/v0.238.0 lineage).

| Rule | main db23888f6 | after the three code branches | How |
|---|---|---|---|
| ST-STD-CODE-R02 | 19 | 0 | claude/stego-gate-r02: titles of 19 technical records |
| ST-STD-CODE-R03 | 1 | 1 | needs a decision, section 1 |
| ST-STD-CODE-R04 | 65 | 57 | claude/stego-gate-r04-covered: 8 files; 57 need the decisions of section 2 |
| ST-STD-CODE-R05 | 0 | 0 | |
| obligation gaps: designed / built / proved | 12 / 110 / 143 = 265 | 12 / 103 / 143 = 258 | claude/stego-gate-built-links: 7; the rest is section 3 |
| **total reasons** | **350** | **316** | |

## 1. ST-STD-CODE-R03: internal/generator/browserbackend imports internal/compiler

The only import against the domain order is in a test file: `internal/generator/browserbackend/generator_test.go`
(Supplying) calls `compiler.Assemble` (Generating) to assemble the generated module before it runs the runtime tests
(`testGeneratedRuntime`, `TestStartupAssembly`, `TestBrowserAssemblyUsesDeclaredPool`).

An agent cannot fix this without a decision, because each fix changes something that agents may not change:

- **Proposal (rewrite, recommended):** move the assembly harness and the tests that use it into a Generating package,
  for example `internal/compiler/browser_runtime_test.go`, which may import Supplying. This changes the test paths
  that `.github/workflows/browser-logout.yml`, `checks.yml`, `database-access.yml`, `proof-run.yml` and `sdlc.yaml`
  name (`go test ./internal/generator/browserbackend -run ...`). Agents may not edit workflows or sdlc.yaml, so a
  person must approve the workflow change in the same change.
- Other option: a shared assembly entry point outside both domains (in internal/gen). This moves compiler code and
  is an architecture decision.

## 2. ST-STD-CODE-R04: 57 test files that carry no test record's ID

### 2a. Ten example fill tests (keep; needs Jared)

`examples/user-management/fills/{admin-creation-policy,check-dependencies,org-name-validator,org-provisioner,rbac-policy,send-welcome}/*_test.go`
and `examples/user-management-rhsso/fills/{admin-creation-policy,org-name-validator,org-provisioner,rbac-policy}/*_test.go`.
The signed evidence of each fill holds the digest of its test file. A subtest name change needs `stego test` and
`stego fill sign` again with Jared's key. Proposal: keep; add the fill's slot contract test ID to each subtest name,
then Jared re-runs `stego test` and re-signs.

### 2b. Mechanical, no new requirement (an agent can do these after a yes)

| File | Existing record | Change |
|---|---|---|
| internal/generator/kubernetesservice/external_test.go | ST-SUP-RC15-OC08, ST-SUP-RC15-OC09 (OC08-T01, OC09-T01 describe this test) | rewrite: the test is only a string constant written into a temp module. Move it to a testdata file with subtests named OC08-T0x / OC09-T0x. |
| internal/generator/gosdk/nullable_test.go | ST-SUP-RC06-OC08 (OC08-T01 names this file) | rewrite: same string-constant problem; move to gosdk/testdata/nullable_test.go and repoint OC08-T01's file. |
| internal/generator/controller/testdata/admission_test.go (empty key part) | ST-SUP-RC05-OC24 | add test record OC24-T02 for the ErrKey check; the rest needs OC29 below. |
| internal/types/types_test.go, conditions_test.go | done in claude/stego-gate-r04-covered | |

### 2c. Retire (another test covers the same behaviour)

| File | Proposal and the test that still covers it |
|---|---|
| internal/registry/registry_load_benchmark_test.go | retire: benchmarks only; no workflow passes -bench. Loading the shipped registry is proved by ST-SUP-UC01-R05-T04 (TestShippedRegistryStatesPlace). |
| internal/responsemapping/json_objects_test.go | retire: duplicates ST-SUP-RC10-OC25-T03 and OC26-T03 (httpapplication/response_objects_test.go); namespace validity is ST-SUP-INV13-T. |
| internal/responsemapping/json_strings_test.go | retire: duplicates ST-SUP-RC07-OC12-T04, ST-SUP-RC10-OC25-T04 and OC26-T04. |
| internal/generator/oteltracing/testdata/outbox_test.go | retire, with the dead outbox.go.tmpl emission: ObserveOutbox has no caller since 2948c2ff0; outbox metrics are proved by ST-SUP-RP01-LC07-T01 and T02. |
| internal/generator/kubernetesclient/testdata/pinned_admission_test.go | retire, with pinned_admission.go.tmpl: it tests a withdrawn prototype (ST-SUP-RC14-OC51 says the output MUST NOT contain it). Keep only if pinned admission is still planned (then OC56 below). |
| internal/generator/grpcapplication/process_test.go | retire when ST-SUP-RC08-OC09 ("A process has no factory") is built; it proves the factory path the spec removes. Replace with ST-SUP-RC08-OC09-T01. |
| cmd/stego/allocation_test.go | retire, or rewrite when RC26 is built: the refusals are tested in internal/generator/kubernetesservice (TestAllocationNetworkPeerValidation, TestAllocationValidation), and the test declares allocation under kubernetes-service, which ST-SUP-RC15-OC38 forbids. |

### 2d. New requirements to approve (keep)

All IDs were checked free in data/*.jsonl, retirement.jsonl included. Statements follow ASD-STE100.

| File(s) | Proposed record | Title | Proposed statement |
|---|---|---|---|
| cmd/stego/recover_test.go | uc_requirement ST-GEN-UC06-R04 | Recovery with no pending apply changes nothing | When no journal is pending, recover MUST change no file, MUST NOT read the registry, and MUST end with success. Recover MUST refuse any argument. |
| internal/appbuild/state_test.go | uc_requirement ST-BLD-UC03-R05 | A build refuses generated code that differs from its record | A build MUST refuse, before it builds, a service whose generated files, whose set of generated files, or whose generation inputs differ from the record of the last apply. |
| internal/gen/gen_test.go (header tests; the file now passes R04) | invariant ST-GEN-INV44 | A generated Go file says it is generated | Each generated Go file MUST start with the line "// Code generated by stego. DO NOT EDIT." and a blank line. A generated file in another format MUST NOT get that line. |
| internal/gen/go_models_test.go | invariant ST-GEN-INV45 | A component's Go models are checked before another component reads them | Planning MUST stop when a component offers Go models that repeat a model, a Go type, a field or a field selection, that give a name or Go type that is not a Go identifier, a selection that is not one field, a field type that STEGO does not know, or a pointer to bytes or JSON. Each component MUST get its own copy of the models. |
| internal/gen/http_routes_test.go (literal test; the file now passes R04) | invariant ST-GEN-INV46 (or widen ST-GEN-INV28) | A route is declared as a literal on its multiplexer | A component MUST register each HTTP route as a literal pattern on the multiplexer it declares. Planning MUST stop on any other route expression. |
| internal/buildidentity/runtime_test.go (TestInvalidRecord; the file now passes R04) | constraints ST-VO42-C03, ST-VO42-C04 | The source state comes from the build metadata; Each identity field is one bounded line | C03: A build identity MUST take its source state from the Go build metadata: clean when vcs.modified is false, modified when it is true, and unknown in every other case. C04: Each field of a build identity MUST be present, MUST be at most 256 characters long, and MUST hold no line break. |
| internal/generator/browseridentity/identity_test.go | output_contract ST-SUP-RC03-OC18 | One service identity is resolved from the declaration | The compiler MUST resolve one telemetry service identity: the service_name setting of browser-telemetry or the telemetry_service_name setting of browser-backend when either is set, and otherwise the service name. It MUST refuse two settings that differ and an explicit value that is not a valid name, and MUST NOT use the service name in place of a refused value. |
| internal/generator/controller/testdata/admission_test.go | output_contract ST-SUP-RC05-OC29 (and clarify OC03) | A full keyed queue waits and loses no key | When its queue is full, the keyed runtime MUST make the next key wait for capacity, and MUST NOT drop, evict or reorder a key, reopen its watch or start a new scan. A wait MUST end at the caller's cancellation and MUST leave the queue as it was. A key whose action fails MUST NOT stop the scan from reaching later keys. ST-SUP-RC05-OC03 applies to the runtime without keys only. |
| internal/generator/controller/testdata/helper_telemetry_test.go | output_contract ST-SUP-RC05-OC30 | Each controller operation is recorded once | Each scan and each reconcile operation of the runtime this component emits MUST write exactly one controller.work.completed record with its operation and a fixed outcome: success, failure or timeout. A helper that runs inside another controller operation MUST NOT write a second record. A call that breaks a helper's contract MUST return its contract error and MUST be recorded as a failure. |
| internal/generator/grpcapplication/overlay_test.go | output_contract ST-SUP-RC07-OC21 | A proto source that pins a reference only extends it | When a declared proto source names a reference contract, the component MUST refuse the source unless it keeps every message, field number, field kind, cardinality, enum value and service method of the reference, with the same types, and gives each removed field a reserved number and name. It MUST refuse a reference that is not among its inputs or that is the import path of another declared source. |
| internal/generator/httpclient/local_test.go, httpclient/testdata/local_test.go | output_contract ST-SUP-RC02-OC60 (close part: ST-SUP-RC10-OC04-T02) | The local application client reaches only its fixed loopback port | The local application client this component emits MUST send every request to the loopback port that the compiler gives it. It MUST refuse a request that names another scheme, host or port, a path that leaves the root, a Host override, or a redirect, and MUST dial no other address. Generation MUST refuse a port below 1024 or above 65535. |
| internal/generator/httpclient/testdata/options_test.go | output_contract ST-SUP-RC10-OC36 (stream limit) | The stream limit is bounded and enforced | The HTTPS client this component emits MUST accept a stream limit from 1 through 128, MUST use 16 when the application gives none, and MUST refuse any other value when it is constructed. It MUST refuse a stream above the limit, and that refusal MUST NOT block an ordinary request. |
| internal/generator/keycloakprovider/testdata/mappers_test.go, scopes_test.go | output_contracts ST-SUP-RC13-OC30, OC31, OC33 | Access changes need a disabled client; Removal comes before addition, and a failure leaves the client disabled; Token mappers give the access token only the declared claims | OC30: The provider this component emits MUST change the scopes, the token mappers and the roles of a client only while that client is disabled, and MUST refuse that change for an enabled client with no write. An inspection MUST make no write. OC31: It MUST confirm each removal of excess scope, role or mapper before it adds one. When a read, a removal or an addition fails or is not confirmed, it MUST stop, MUST NOT add more, and MUST leave the client disabled. A later run with the same policy MUST complete the change. OC33: It MUST keep exactly the subject mapper and the declared audience and role mappers on the client, each with its declared settings only, and MUST put these claims in the access token only. It MUST refuse a reserved claim name, an unsafe claim path, two claims on one path, a duplicate audience and more than 16 audiences before any write. |
| keycloakprovider/testdata/scopes_test.go, scopes_live_test.go | output_contract ST-SUP-RC13-OC32 | A client scope policy is exact | The provider this component emits MUST detach every shared default and optional client scope from the client without a change to the scope definition. It MUST give the client exactly the declared leaf roles in its scope, and MUST refuse full scope, a composite declared role and a scope inventory that it cannot read directly. Its writes MUST stay on that client. |
| keycloakprovider/testdata/access_lifecycle_test.go, native_access_test.go | output_contract ST-SUP-RC13-OC34 | Native access is enabled last and disabled on any failure | The provider this component emits MUST enable a native client only after it repairs and checks the complete access policy, and MUST send the enable request one time only. When a later check, a cancellation, a panic or a goroutine exit stops the operation, it MUST disable the client again, and MUST return ErrAccessDisablementUnconfirmed when it cannot confirm that disablement. One operation MUST use one operation permit and MUST release it at the end. |
| keycloakprovider/testdata/migration_live_test.go | output_contract ST-SUP-RC13-OC35 | Ownership migration keeps the client | The ownership migration this component emits MUST keep the provider ID, the client credential and the mappers of the client, and MUST change only the ownership attributes. A repeat of a completed migration MUST change nothing. |
| keycloakprovider/testdata/native_lifecycle_live_test.go | output_contract ST-SUP-RC13-OC36 (close part: OC29-T06) | Native login stays off until the binding is saved | The native lifecycle this component emits MUST keep the client disabled until the journal acknowledges the save of its new binding. After a lost acknowledgement, a new journal MUST read the saved binding and complete the change. A closed native client MUST NOT open again. |
| keycloakprovider/testdata/client_roles_live_test.go, roles_live_test.go | output_contract ST-SUP-RC13-OC37 | A role policy changes only the roles it owns | The provider this component emits MUST give a service account exactly the roles of its policy, and MUST remove excess realm, client and group access from a service account it owns. For a shared user, it MUST change only the roles in the scope of the policy, MUST keep other roles and groups, and MUST refuse an excess role that the user gets through a group. A policy of client roles only MUST work without realm view or realm management permission. |
| kubernetesclient/testdata/rotation_telemetry_test.go | output_contract ST-SUP-RC14-OC55 | Client telemetry holds no credential or workload identity | The client this component emits MUST NOT put its token, a Bearer value, its namespace or its Pod UID in a trace, a log or a metric. |
| kubernetesservice/allocation_network_test.go | output_contracts ST-SUP-RC26-OC13, OC14 | A peer in an allocation profile is bound to this installation; An external subject is fixed in admission | OC13: A network peer that names an allocation profile MUST select only the namespaces of that profile in this installation, by the allocator marker and the profile label, and only the declared Pod label and port. The component MUST refuse a peer that names an undeclared profile, no selector, two selectors or an unknown selector. OC14: When a profile binding names an external namespace, the admission policy this component emits MUST deny a grant whose subject is not the declared account in that namespace. |
| kubernetesservice/optional_external_test.go | output_contract ST-SUP-RC15-OC47 | Optional external endpoints are declared whole and may stay unbound | The component MUST refuse an optional external endpoint name that is not a DNS label, that repeats, that is also a required name, or that brings the required and optional names of one workload above 32. The renderer this component emits MUST render a workload with no binding for an optional endpoint, and MUST render a given optional binding as a rule of ST-SUP-RC15-OC08. (The renderer half is a string constant; move it to a testdata file.) |
| oteltracing/testdata/controller_trace_test.go | output_contract ST-SUP-RC17-OC33 | Each controller operation is its own trace | The controller telemetry this component emits MUST start each watch session, scan, cleanup and reconciliation as a new root trace with no parent and no link, MUST keep the deadline, the cancellation and the values of the caller context, and MUST make each provider call a child of that operation. Each completion log line MUST carry the trace and span of its operation. |
| openapicontract/enums_test.go, models_test.go | output_contract ST-SUP-RC10-OC37 (response binding; OC36 is proposed above for the stream limit, pick one numbering) | A response model binds only a closed, plain schema, and a response enum is a bounded closed list | The response models this component emits MUST bind each selected OpenAPI schema field by field, with its JSON name, its required and nullable state and its omission when empty, also through a captured reference. The component MUST refuse a selection that is empty, repeated, unknown or of more than 128 schemas, a selected schema that is composed, a union, open or nullable as a whole, and a schema that gives two fields or two types the same Go name. It MUST bind a string enum as the sorted list of its values, and MUST refuse an enum with more than 256 values, a value longer than 4,096 bytes, values longer than 65,536 bytes in total, a duplicate value or a value that is not valid UTF-8. |
| openapicontract/go_test.go | output_contract ST-SUP-RC10-OC38 | Response models keep member presence and hold no client | The response models this component emits MUST give a required member a plain type, an optional member a pointer type and a nullable member the nullable type, and MUST contain no HTTP client. The same document MUST give the same bytes also when two generations run at the same time. (Retire TestGoClientPreservesPreviousBackendOutput and TestGoBackendRejectsInvalidSelection: SDK output is proved by ST-SUP-RC06-OC08-T01 and ST-SUP-RC20-OC15-T05.) |
| internal/ports/resolve_test.go | invariant ST-DECL-INV113 | A port binding names a component that provides the port | Checking MUST answer each port that a component of the active set requires with the component that the declaration's overrides name for the port, else with the archetype's default, unless the platform binds the port. An override MUST replace the archetype's default component in the active set. Checking MUST refuse a port with no binding, and a binding to a component that the registry does not hold, that does not provide the port or that requires the port itself. **Question:** Resolve refuses an unbound port with exactly one provider, which is stricter than ST-SUP-SP03; which rule holds? |
| internal/slot/generate_test.go, proto_test.go | invariant ST-SUP-INV25 | A slot's Go interface mirrors its protobuf service | The generated Go interface of a slot MUST hold one method for each RPC of each service in the slot's contract. Each method MUST take a context and the request message, and MUST return the response message and an error. Each message that a method reaches MUST have a generated Go type. Generation MUST refuse a contract that states no proto3 syntax, no package or no service. |
| internal/slot/operators_test.go | invariant ST-GEN-INV47 | The fills of a slot compose as their operator states | A gate MUST call each fill in order, MUST stop at the first result that is not ok and return it, and otherwise MUST return ok. A chain MUST call each fill in order, MUST stop at the first result that is not ok, MUST also stop at a result that halts when short_circuit is set, and MUST return the result where it stopped or the last result. A fan-out MUST call every fill at the same time, MUST wait for each, and MUST return the first error or else the first result that is not ok. (Rewrite the string-matching tests to run the emitted operators.) |
| scripts/test_allocation_account_identity.py, test_allocation_control_identity.py | standard rules ST-STD-LOCAL-R07, R10 | A cluster check passes only on the result it expects; A cluster check keeps its credentials | R07: A check that runs against a cluster MUST pass only when each probe gives the exact result that the check expects. A transport error, a timeout, a redirect, an admission error of another policy and a denial of a positive case MUST fail the check. A cleanup MUST NOT change a failed check into a pass. R10: It MUST send a credential only over a direct HTTPS connection that it verifies, MUST NOT send a credential after a redirect, MUST refuse an unsafe token or file path before it uses the network, and MUST NOT put a token or the output of a token request in an error or a log. |
| scripts/test_allocation_pods.py, test_isolated_allocation.py, test_network_metadata.py | standard rule ST-STD-LOCAL-R08 | A cluster check changes only what it owns | A check that runs against a cluster MUST send each Pod write as a server dry run, except at most one recorded Pod that cannot start. It MUST record the UID of each object that it creates, MUST delete only an object whose recorded UID it reads, and MUST keep an object whose UID changed. It MUST delete each object before the policies that guard it, and MUST keep those policies when a delete fails. Each fixture MUST set resource limits and security bounds. |
| scripts/test_allocation_setup.py | standard rule ST-STD-LOCAL-R09 | A cluster check settles an unknown result once | When a check that runs against a cluster cannot tell whether a read or a write was done, it MUST read again, or write the identical object again, at most once. It MUST adopt an object only when it holds the exact content and owner that the check wrote, MUST NOT overwrite an object that another write committed, MUST NOT take a timeout as proof that an object is absent, and MUST NOT repeat a request that the cluster denied. |
| scripts/test_capture_image_ca.py | uc_requirement ST-BLD-UC05-R04 (or a tooling note and retire) | The CA capture records each expiry | The capture of the CA bundle from the pinned SDK image MUST record the notAfter date of each certificate and the digest of each certificate that has expired at the capture time. A certificate that expires at the capture time counts as expired. The capture MUST fail on an expiry line that it cannot read. |

### 2e. Not a requirement question: a code-standard scope question

`internal/generator/browserbackend/testdata/fixture_test.go` holds only helpers that a generated module test copies
in beside the real tests. It has no test, so no ID can go into a test name without a new test. Decide either that
such a helper file is out of the scope of R04 (a change of the rule, so a person must approve it), or move the
helpers into a test file that already names records.

## 3. Obligation gaps (258 after the code branches)

Generated from `lathe check --json` at main. "missing" is what coverage lacks. The proposal is **keep** unless a
reason to change the design shows: 36 obligations have working code and tests, but their flow step invokes no
command or query, or no step fulfills them; those need a **design rewrite** of the flow (a person must approve).
The other "keep" items are planned work whose test notes already say what is not built yet: they need WIs to build
the code and automate the tests, not a product decision. No gap is proposed for retirement: none of them shows
code or a decision that contradicts it.

Other design-stage items that block "proved" and need a decision:
- **Test levels:** 48 tests run at a level their test kind does not allow (for example ST-GEN-INV36-T at system, use
  case tests of ST-GEN-UC08 at unit). Either the test plan allows the level, or the test moves to an allowed level.
- **Pattern rules** ST-PAT-GO-CODE-R01 and R02 per domain (4): their pattern rule tests are not automated yet.
- **ST-STD-TXN-R19** ("A statement names each table and function with its schema"): its test is automated, but no
  technical record meets it. Name which record meets it (the runtime library SQL and the generated SQL).

#### ST-ASR (5)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-ASR-UC02-R09 | uc_requirement | Every commit of a change names its work item | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-ASR-UC02-R10 | uc_requirement | A change merges only on a signed local pass of its exact content | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-ASR-UC02-R11 | uc_requirement | A merged content whose signed pass a full run contradicts is flagged | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-ASR-UC02-R13 | uc_requirement | The head of a batch of work items is tested in CI before it merges | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-PAT-GO-CODE-R02@ST-ASR | pattern_rule | A fill serves an essential record | proved | 3 test(s) not automated yet | keep |

#### ST-BLD (4)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-BLD-A3-SR01 | storage_requirement | A result folder is written once | proved | no test record | keep |
| ST-BLD-INV05 | invariant | A build uses the archetype's Go SDK | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-BLD-UC03-R02 | uc_requirement | A build uses the archetype's toolchain | proved | 2 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-PAT-GO-CODE-R02@ST-BLD | pattern_rule | A fill serves an essential record | proved | 3 test(s) not automated yet | keep |

#### ST-DECL (18)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-DECL-INV27 | invariant | A ledger is append-only | proved | 1 test(s) not automated yet | keep |
| ST-DECL-INV29 | invariant | A controller holds a lease and iterates tenants | proved | 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-INV77 | invariant | A process method binds one method of its process to one fill | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-DECL-UC02-R06 | uc_requirement | An unreadable registry gives no report | proved | 2 test(s) not automated yet | keep |
| ST-DECL-UC03-R04 | uc_requirement | An expired acceptance is named | proved | 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-UC04-R03 | uc_requirement | A fault names the allowed values | proved | 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-UC06-R05 | uc_requirement | A fill decides and relates only within its binding | proved | 3 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-UC06-R06 | uc_requirement | A relationship write by a fill is enqueued | proved | 3 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-UC07-R04 | uc_requirement | The fingerprint covers method, path and body | proved | 4 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-UC08-R06 | uc_requirement | A transfer balances | proved | 2 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-UC09-R05 | uc_requirement | Ledger jobs run in controller mode | proved | 2 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-DECL-UC09-R06 | uc_requirement | A schema change is declared with its steps and kept | built | step ST-DECL-UC09-FL-S08 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-DECL-UC09-R07 | uc_requirement | A service selects its generated clients | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-DECL-UC10-R02 | uc_requirement | Each provisioning change is audited with it | built | step ST-DECL-UC10-FL-S02, ST-DECL-UC10-FL-S03, ST-DECL-UC10-FL-S05 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-DECL-UC10-R03 | uc_requirement | Provisioning gives the workers their tuples | built | step ST-DECL-UC10-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-DECL-UC10-R04 | uc_requirement | A request for a tenant that is not provisioned is refused | built | step ST-DECL-UC10-FL-S04 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-DECL-UC10-R05 | uc_requirement | Retire stops the tenant's workers and keeps its rows | built,proved | step ST-DECL-UC10-FL-S03 invokes no command or query; 1 test(s) not automated yet | keep |
| ST-DECL-UC10-R06 | uc_requirement | The tenant list is the one source of tenants for workers | built,proved | step ST-DECL-UC10-FL-S02, ST-DECL-UC10-FL-S03 invokes no command or query; 1 test(s) not automated yet | keep |

#### ST-DIS (14)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-DIS-INV09 | invariant | A compiler artifact exists only when two isolated builds agree | proved | 1 test(s) not automated yet | keep |
| ST-DIS-PO01 | policy | Supersede the previous digest of a released version | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-DIS-PO02 | policy | Supersede the digest a graduated component takes over | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-DIS-PO03 | policy | Withdraw every digest of a withdrawn component | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-DIS-PO04 | policy | Verify a qualified release once it is published | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-DIS-UC04-R01 | uc_requirement | A fix carries no unrelated changes | built | step ST-DIS-UC04-FL-S01, ST-DIS-UC04-FL-S03 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-DIS-UC04-R04 | uc_requirement | The compiler pin and the registry pin move apart | built,proved | step ST-DIS-UC04-FL-S03 invokes no command or query; 2 test(s) not automated yet | keep |
| ST-DIS-UC04-R05 | uc_requirement | A runtime fix ships the same way | proved | 2 test(s) not automated yet | keep |
| ST-DIS-UC05-R01 | uc_requirement | Superseded warns and does not block | proved | 2 test(s) not automated yet | keep |
| ST-DIS-UC05-R02 | uc_requirement | The report names the successor and the date | proved | 1 test(s) not automated yet | keep |
| ST-DIS-UC07-R03 | uc_requirement | A withdrawn digest takes no new pin | built | step ST-DIS-UC07-FL-S04 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-DIS-UC10-R01 | uc_requirement | The measures come from the records alone | built,proved | ST-DIS-QRY05 has no handler; ST-DIS-QRY05 has no handler; 2 test(s) not automated yet | keep |
| ST-DIS-UC10-R02 | uc_requirement | Each measure names the services behind it | built,proved | ST-DIS-QRY05 has no handler; 1 test(s) not automated yet | keep |
| ST-DIS-UC11-R06 | uc_requirement | The release tags the pinned runtime version | built,proved | step ST-DIS-UC11-FL-S06 invokes no command or query; 1 test(s) not automated yet | keep |

#### ST-DLV (19)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-DLV-A4-SR01 | storage_requirement | Delivery state lives in version control and the attestation | proved | 3 test(s) not automated yet | keep |
| ST-DLV-INV05 | invariant | Every provider runs every STEGO check | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-DLV-INV06 | invariant | A candidate holds the recorded executable | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-DLV-INV07 | invariant | The Containerfile builds offline | proved | 1 test(s) not automated yet | keep |
| ST-DLV-PO01 | policy | The delivery check refuses an image built on a withdrawn digest | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-DLV-PO02 | policy | Move every pipeline pin through a new ci-pipeline version | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-DLV-PO03 | policy | Check each published image against the delivery policy | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-DLV-UC03-R02 | uc_requirement | Every STEGO check runs on every provider | built,proved | missing code: internal/delivery/check.go, internal/delivery/konflux.go; 4 test(s) not automated yet | keep |
| ST-DLV-UC03-R03 | uc_requirement | A Konflux image holds the recorded executable | built,proved | missing code: internal/delivery/check.go, internal/delivery/konflux.go; 1 test(s) not automated yet | keep |
| ST-DLV-UC03-R04 | uc_requirement | The Containerfile builds offline | built | missing code: internal/delivery/check.go, internal/delivery/konflux.go | keep |
| ST-DLV-UC03-R05 | uc_requirement | The provider's trusted signer's signature counts | built,proved | missing code: internal/delivery/check.go, internal/delivery/konflux.go; 4 test(s) not automated yet | keep |
| ST-DLV-UC03-R06 | uc_requirement | The gate and the check evaluate one delivery policy | built,proved | missing code: internal/delivery/check.go, internal/delivery/konflux.go; 3 test(s) not automated yet | keep |
| ST-DLV-UC03-R07 | uc_requirement | The build context holds only what the Containerfile copies | designed,built,proved | no flow step fulfills it; no test record | rewrite (design): add the fulfilling flow step, then build and test |
| ST-DLV-UC04-R02 | uc_requirement | A patch changes only the pin | proved | 1 test(s) not automated yet | keep |
| ST-DLV-UC04-R03 | uc_requirement | An unpinned reference is refused | proved | 1 test(s) not automated yet | keep |
| ST-DLV-UC04-R04 | uc_requirement | A hand-edited CI file takes no patch | proved | 2 test(s) not automated yet | keep |
| ST-DLV-UC06-R02 | uc_requirement | Only main and tags sign | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-DLV-UC07-R04 | uc_requirement | The delivery object holds no environment values | built | step ST-DLV-UC07-FL-S02, ST-DLV-UC07-FL-S04 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-DLV-UC07-R05 | uc_requirement | No delivery stanza, no delivery object | built | step ST-DLV-UC07-FL-S03 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |

#### ST-EXT (3)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-EXT-UC01-R06 | uc_requirement | The standard logger is a debug hatch with no contract | proved | 1 test(s) not automated yet | keep |
| ST-EXT-UC04-R04 | uc_requirement | An old fill manifest still loads, with a notice | built,proved | ST-EXT-CMD04 has no handler; 1 test(s) not automated yet | keep |
| ST-EXT-UC04-R05 | uc_requirement | Upgrading removes the old fields and nothing else | built,proved | ST-EXT-CMD04 has no handler; 3 test(s) not automated yet | keep |

#### ST-GEN (40)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-GEN-DS02 | domain_service | Run a component's generator | proved | 1 test(s) not automated yet | keep |
| ST-GEN-INV15 | invariant | Apply refuses a pin that does not stand unless overridden | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-GEN-INV27 | invariant | Generated concern checks are outputs a run must pass | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-GEN-INV34 | invariant | The code of a release runs on the schema of the next release | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-GEN-INV35 | invariant | A new database and an upgraded one reach the same schema | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-GEN-INV36 | invariant | A schema step waits for a running release that accepts it | proved | test level not allowed: system | keep |
| ST-GEN-PO01 | policy | Plan reports the standing of each superseded pin | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-GEN-PO02 | policy | Plan refuses a withdrawn pin after its fail date, and a new one at once | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-GEN-UC01-R05 | uc_requirement | The record lives in the service's repo | built | step ST-GEN-UC01-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC01-R06 | uc_requirement | Each file that STEGO owns keeps LF line endings in every checkout | designed,built,proved | no flow step fulfills it; no test record | rewrite (design): add the fulfilling flow step, then build and test |
| ST-GEN-UC03-R04 | uc_requirement | A pin that does not stand is refused unless overridden | proved | 6 test(s) not automated yet | keep |
| ST-GEN-UC03-R05 | uc_requirement | A fix lands only with qualified fills | proved | 2 test(s) not automated yet | keep |
| ST-GEN-UC04-R04 | uc_requirement | A pin that does not stand stops the run unless overridden | proved | 4 test(s) not automated yet | keep |
| ST-GEN-UC05-R04 | uc_requirement | Plan warns when a runtime release adds an entity | built,proved | step ST-GEN-UC05-FL-S05 invokes no command or query; 1 test(s) not automated yet | keep |
| ST-GEN-UC08-R04 | uc_requirement | The view is interactive | built | step ST-GEN-UC08-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC08-R08 | uc_requirement | The view is accessible | built | step ST-GEN-UC08-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC08-R09 | uc_requirement | A guided tour teaches a newcomer | built | step ST-GEN-UC08-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC08-R10 | uc_requirement | The view prints | built | step ST-GEN-UC08-FL-S05 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC08-R13 | uc_requirement | The model holds the grant paths | proved | test level not allowed: unit | keep |
| ST-GEN-UC08-R14 | uc_requirement | The view shows the access matrix | built | step ST-GEN-UC08-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC08-R15 | uc_requirement | Operations each collection offers | built | step ST-GEN-UC08-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC08-R17 | uc_requirement | Each change of the architecture schema changes its version | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-GEN-UC08-R18 | uc_requirement | Commands, queries and workers have request flows | designed,built | no flow step fulfills it | rewrite (design): add or name the flow step that fulfills it; the code and tests exist |
| ST-GEN-UC10-R01 | uc_requirement | An unaccepted declaration version is refused by name | proved | 1 test(s) not automated yet | keep |
| ST-GEN-UC10-R02 | uc_requirement | The fixer rewrites what it can and names the rest | built,proved | ST-GEN-CMD06 has no handler; ST-GEN-CMD06 has no handler; 3 test(s) not automated yet | keep |
| ST-GEN-UC10-R03 | uc_requirement | Past its fail date a declaration version is refused | proved | 1 test(s) not automated yet | keep |
| ST-GEN-UC10-R04 | uc_requirement | The sweep names each service on a superseded version | proved | 2 test(s) not automated yet | keep |
| ST-GEN-UC10-R05 | uc_requirement | The fixer changes the declaration alone | proved | 1 test(s) not automated yet | keep |
| ST-GEN-UC11-R01 | uc_requirement | Moving to the promoted component changes no code | proved | 1 test(s) not automated yet | keep |
| ST-GEN-UC12-R04 | uc_requirement | A rename keeps the field's name in the API | built | step ST-GEN-UC12-FL-S04 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC13-R01 | uc_requirement | One replica backfills under its own lease | built | step ST-GEN-UC13-FL-S01 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC13-R02 | uc_requirement | A batch of a stale holder is fenced | built | step ST-GEN-UC13-FL-S02, ST-GEN-UC13-FL-S05 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC13-R03 | uc_requirement | A batch is short and moves its checkpoint | built | step ST-GEN-UC13-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC13-R04 | uc_requirement | The backfill resumes from its checkpoint | built | step ST-GEN-UC13-FL-S05 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC13-R05 | uc_requirement | The backfill marks the change complete | built | step ST-GEN-UC13-FL-S04 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC13-R06 | uc_requirement | Progress is counts on the probe, and a stall is a probe signal | built | step ST-GEN-UC13-FL-S03, ST-GEN-UC13-FL-S06 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC13-R07 | uc_requirement | A fill value is declared with the expand step, and a later one is refused | built | step ST-GEN-UC13-FL-S07 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC14-R05 | uc_requirement | The documentation says a skipped release is the operator's risk | built | step ST-GEN-UC14-FL-S03 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC15-R01 | uc_requirement | Contract waits for the backfill | built | step ST-GEN-UC15-FL-S03, ST-GEN-UC15-FL-S05 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-GEN-UC15-R03 | uc_requirement | A finished change stays until a new baseline folds it | built,proved | step ST-GEN-UC15-FL-S04 invokes no command or query; ST-GEN-CMD06 has no handler; 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |

#### ST-STD (28)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-STD-GEN-R03 | standard_rule | A generator's output does not depend on map order | proved | 1 test(s) not automated yet | keep |
| ST-STD-LOCAL-R02 | standard_rule | One documented command runs each suite | proved | 3 test(s) not automated yet | keep |
| ST-STD-LOCAL-R06 | standard_rule | A cluster test is never the only proof | designed,built | not designed; no technical record builds it (no record that meets it) | keep |
| ST-STD-OBS-R01 | standard_rule | No record relies on the debug hatch | built,proved | no technical record builds it (no record that meets it); 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-STD-OBS-R02 | standard_rule | A local run turns the console sink on | built,proved | no technical record builds it (no record that meets it); 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
| ST-STD-RUNTIME-R03 | standard_rule | A breaking change is a new major module | proved | no test record | keep |
| ST-STD-RUNTIME-R05 | standard_rule | Static code lives here | proved | no test record | keep |
| ST-STD-RUNTIME-R06 | standard_rule | One transaction type from database/sql | designed,built,proved | not designed; no technical record builds it (no record that meets it); 2 test(s) not automated yet | keep |
| ST-STD-TRUST-R03 | standard_rule | Outbound calls reach only named origins | built,proved | missing code: internal/delivery/konflux.go; no test record | keep |
| ST-STD-TRUST-R04 | standard_rule | A pulled artifact is verified before use | built,proved | missing code: internal/delivery/konflux.go; no test record | keep |
| ST-STD-TRUST-R06 | standard_rule | A published event is a versioned record at a known address | built,proved | missing code: internal/compiler/events.go, internal/delivery/events.go, internal/registry/events.go; no test record | keep |
| ST-STD-TXN-R01 | standard_rule | Two tenant controls that fail differently | built,proved | no technical record builds it (no record that meets it); no test record | keep |
| ST-STD-TXN-R02 | standard_rule | The tenant setting is transaction-local | built,proved | no technical record builds it (no record that meets it); 2 test(s) not automated yet | keep |
| ST-STD-TXN-R04 | standard_rule | No tenant-less path from a request | proved | no test record | keep |
| ST-STD-TXN-R05 | standard_rule | The audit row commits with the change | built,proved | no technical record builds it (no record that meets it); no test record | keep |
| ST-STD-TXN-R06 | standard_rule | The audit table is append-only and copied out | built,proved | no technical record builds it (no record that meets it); 2 test(s) not automated yet | keep |
| ST-STD-TXN-R07 | standard_rule | A hash chain over redacted records, anchored outside | proved | no test record | keep |
| ST-STD-TXN-R08 | standard_rule | Deny is a decision with a consistency floor | proved | no test record | keep |
| ST-STD-TXN-R09 | standard_rule | System principals are subjects, never a bypass | proved | no test record | keep |
| ST-STD-TXN-R10 | standard_rule | Relationships are written only through the outbox | proved | no test record | keep |
| ST-STD-TXN-R11 | standard_rule | The idempotency record commits with the write | proved | no test record | keep |
| ST-STD-TXN-R12 | standard_rule | Money is integer minor units with a currency | proved | 2 test(s) not automated yet | keep |
| ST-STD-TXN-R13 | standard_rule | A ledger is append-only and balanced | proved | no test record | keep |
| ST-STD-TXN-R14 | standard_rule | Rows are owned by the lock that claimed them | built,proved | no technical record builds it (no record that meets it); 2 test(s) not automated yet | keep |
| ST-STD-TXN-R15 | standard_rule | A controller holds a lease with a fencing token | proved | no test record | keep |
| ST-STD-TXN-R16 | standard_rule | Modes are component sets in one binary | proved | no test record | keep |
| ST-STD-TXN-R18 | standard_rule | Authorization covers every exposed operation, or the declaration is refused | proved | no test record | keep |
| ST-STD-TXN-R19 | standard_rule | A statement names each table and function with its schema | built | no technical record builds it (no record that meets it) | keep |

#### ST-SUP (52)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-PAT-GO-CODE-R01@ST-SUP | pattern_rule | A hand-written record fills one slot | proved | 1 test(s) not automated yet | keep |
| ST-PAT-GO-CODE-R02@ST-SUP | pattern_rule | A fill serves an essential record | proved | 3 test(s) not automated yet | keep |
| ST-SUP-INV05 | invariant | Providers of one port agree on every field | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV06 | invariant | A declared slot is invoked | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV07 | invariant | A ga component meets the quality bar at its digest, or is reported | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV08 | invariant | An archetype pins one Go SDK | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV11 | invariant | A slot exposes a typed contract, never a framework handle | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV12 | invariant | A component emits no static file | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV14 | invariant | A slot contract changes only within Buf's FILE rules | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV15 | invariant | A ga archetype carries tenancy and audit-log | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV18 | invariant | A conformance suite includes the port's listed correctness tests | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV19 | invariant | The transactional-service archetype is curated once | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV20 | invariant | A provider that cannot check the fencing token runs one controller | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-INV21 | invariant | A component version ships only with the components that take over its work | built,proved | no technical record builds it (no rule); 1 test(s) not automated yet | keep |
| ST-SUP-PO01 | policy | Introduce a promoted component in the common registry | built,proved | no technical record builds it (no event handler); 1 test(s) not automated yet | keep |
| ST-SUP-RC01-OC18 | output_contract | No overlap is an exclusion constraint | proved | no test record | keep |
| ST-SUP-RC01-OC26 | output_contract | A new baseline is appended and covers the rows it folds | proved | no test record | keep |
| ST-SUP-RC05-OC27 | output_contract | The lease table migration | proved | no test record | keep |
| ST-SUP-RC05-OC28 | output_contract | Controller settings come from the declaration | proved | no test record | keep |
| ST-SUP-RC10-OC34 | output_contract | A server diagnostic goes through the probe runtime | built | missing code: internal/generator/httpapplication/diagnostic_probe.go | keep |
| ST-SUP-RC15-OC38 | output_contract | The base carries no namespace allocation | proved | no test record | keep |
| ST-SUP-RC17-OC31 | output_contract | Service events go through the probe runtime | built | missing code: internal/generator/oteltracing/service_probe.go | keep |
| ST-SUP-RC17-OC32 | output_contract | No sanctioned signal goes to standard error | built | missing code: internal/generator/oteltracing/service_probe.go | keep |
| ST-SUP-RC20-OC36 | output_contract | A slot fill gets its binding's probe | built | missing code: internal/generator/restapi/slot_probe.go | keep |
| ST-SUP-RC25-OC01 | output_contract | One trusted signer and one pinned pipeline per provider | proved | no test record | keep |
| ST-SUP-RC25-OC02 | output_contract | Every STEGO check runs before release | proved | no test record | keep |
| ST-SUP-RC25-OC03 | output_contract | Build and signing are separate jobs | proved | no test record | keep |
| ST-SUP-RC25-OC04 | output_contract | The signer runs pinned verification code the caller cannot choose | proved | no test record | keep |
| ST-SUP-RC25-OC05 | output_contract | The pipeline carries the delivery policy the gate enforces | proved | no test record | keep |
| ST-SUP-RC28-OC05 | output_contract | A fill's relationship write carries the slot name | proved | no test record | keep |
| ST-SUP-RC28-OC09 | output_contract | The entity history query reads the local table | proved | no test record | keep |
| ST-SUP-RC29-OC04 | output_contract | A list is filtered by its declared cardinality | proved | no test record | keep |
| ST-SUP-RC29-OC14 | output_contract | One allow and one deny per permission | proved | no test record | keep |
| ST-SUP-RC30-OC06 | output_contract | The conformance tests cover replay, reuse, race and crash | proved | no test record | keep |
| ST-SUP-UC01-R04 | uc_requirement | Each contract names the code and the test | built,proved | step ST-SUP-UC01-FL-S04 invokes no command or query; 1 test(s) not automated yet | keep |
| ST-SUP-UC03-R01 | uc_requirement | An unanswered port is named | proved | 2 test(s) not automated yet | keep |
| ST-SUP-UC03-R03 | uc_requirement | A scaffold for the archetype is accepted | proved | 3 test(s) not automated yet | keep |
| ST-SUP-UC04-R01 | uc_requirement | An experiment states its stage and its clock | built | missing code: internal/registry/introduce.go | keep |
| ST-SUP-UC04-R03 | uc_requirement | A request states its outcome, references and promises first | built,proved | missing code: internal/registry/introduce.go; 6 test(s) not automated yet | keep |
| ST-SUP-UC06-R03 | uc_requirement | Only a reviewed change promotes | built | step ST-SUP-UC06-FL-S02 invokes no command or query | rewrite (design): link the step to the command or query the existing code carries out |
| ST-SUP-UC08-R02 | uc_requirement | A breaking contract change takes a new slot name | proved | 3 test(s) not automated yet | keep |
| ST-SUP-UC08-R03 | uc_requirement | A dead slot is refused | proved | 1 test(s) not automated yet | keep |
| ST-SUP-UC08-R04 | uc_requirement | Old fills keep compiling | proved | 1 test(s) not automated yet | keep |
| ST-SUP-UC09-R02 | uc_requirement | A default provider is ga | proved | 2 test(s) not automated yet | keep |
| ST-SUP-UC10-R01 | uc_requirement | A ga archetype carries its default concerns | proved | 2 test(s) not automated yet | keep |
| ST-SUP-UC10-R02 | uc_requirement | An opt-out carries a reason | proved | 2 test(s) not automated yet | keep |
| ST-SUP-UC10-R05 | uc_requirement | A default concern is ga | proved | 1 test(s) not automated yet | keep |
| ST-SUP-UC11-R01 | uc_requirement | The provider lives in the runtime library | proved | 2 test(s) not automated yet | keep |
| ST-SUP-UC11-R02 | uc_requirement | A static file is refused | proved | 1 test(s) not automated yet | keep |
| ST-SUP-UC11-R03 | uc_requirement | The provider passes the port's conformance suite | proved | 2 test(s) not automated yet | keep |
| ST-SUP-UC11-R04 | uc_requirement | The provider is imported at the pinned version | proved | 2 test(s) not automated yet | keep |
| ST-SUP-UC12-R01 | uc_requirement | A component that will not graduate is withdrawn, and its consumers are named | built,proved | missing code: internal/registry/withdraw.go; 2 test(s) not automated yet | keep |

#### ST-VO48 (1)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-VO48-C01 | constraint | An official release by digest | proved | 1 test(s) not automated yet | keep |

#### ST-VO61 (1)

| ID | kind | title | missing | why | proposal |
|---|---|---|---|---|---|
| ST-VO61-C01 | constraint | Integer minor units, one currency | proved | 1 test(s) not automated yet | keep: build the missing part first (test notes say what is not built) |
