This component sends the effects of a service to the HTTPS API of a partner, such as an email or a payment
provider, through the outbox (ST-SUP-RC36). A command or a worker stages an effect for a destination in the
transaction of its write; the worker mode sends it later, and the outbox decides from the partner's status code
whether the message is done, waits and goes again, is parked for a person, or is in outcome unknown.

A declaration selects the component with its settings, and accepts it while it is alpha:

```yaml
experimental_acceptances:
  - {component: https-destination, accepted_until: 2027-04-30, reason: the service calls the partner's API}
overrides:
  https-destination:
    destinations:
      - name: partner-orders            # the destination of the effects, a lower-case label
        origin: https://partner.example  # https, a host, no path, query, user information or fragment
        path: /v1/orders
        method: POST                     # POST (the default), PUT or PATCH
        must_land: true
        idempotent: true                 # the partner acts once for one Idempotency-Key
        accepts_idempotency_key: true    # required when idempotent is true
        status_path: /v1/orders/status   # optional: the status lookup after an unknown outcome
        settle: 5s                       # required with status_path, from more than 0 to 1h
        timeout: 2s                      # 1s to 30s, 10s when omitted
        credential: partner-token        # a name, never a value
```

Each request:

- goes to the origin over verified TLS 1.3, with no redirect and no proxy from the environment;
- has the body the effect's payload as canonical JSON, the header `Content-Type: application/json`, the header
  `Idempotency-Key` with the message's outgoing key (the same on every attempt), and the header
  `Authorization: Bearer <token>`;
- reads the token again from the file that `STEGO_DESTINATION_<NAME>_CREDENTIAL_FILE` names, where `<NAME>` is the
  destination name in upper case with each hyphen as an underscore (`STEGO_DESTINATION_PARTNER_ORDERS_CREDENTIAL_FILE`).
  The file must be a regular file of at most 8 KiB with no execute, group-write or other access (for a Kubernetes
  Secret, `defaultMode: 0400` or `0440`). The worker mode does not start while a file is missing or not private, and a
  request whose file is missing or not private is not sent and goes back to pending.

The answer decides the message, from the status code alone:

| Answer | Message |
| --- | --- |
| 2xx | done |
| 408, 425, 429, 502, 503, 504; 409 at an idempotent destination | pending, sent again after the retry wait |
| every other 4xx, 409 at a destination that is not idempotent, every 3xx | parked, with an alert |
| 500 and every other answer, a timeout, a lost connection | outcome unknown: sent again with the same key at an idempotent destination, else asked with the status lookup, else parked |
| no connection | pending, marked as not sent |

A status lookup is a GET of the status path with the same `Idempotency-Key` header and no body. Only a 200 answer
of type `application/json`, at most 4 KiB, that is the object `{"idempotency_key": "<the key>", "state": "acted"}`
(or `"not_acted"`) settles the message; every other answer leaves it unknown.

The handler reads at most 64 KiB of an answer body and keeps no part of an answer, of its headers or of the
payload in the queue, a log or an alert.

The package `partnertest` beside the handlers holds a fake partner for each destination: an in-process TLS server on
127.0.0.1 with a test CA of its own, which records each request and plays the answer that the test sets (a status,
a hold, a dropped connection, a status lookup). A test points the outbox worker at it through `Ports.Partners` of the
outbox package.

Limits of 0.1.0: the worker ends an attempt at its own attempt timeout (10s by default) also when a destination
declares a longer timeout; the platform requirements do not yet name the credential files, so the deployment mounts
them by hand.
