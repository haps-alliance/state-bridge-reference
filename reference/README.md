# The reference implementation

*Informative. Working draft for discussion.*

A small open reference implementation of the State Bridge, kept with the specification (design rule 13.32, VT-4). It is a second implementation, written from the text of the specification in `spec/` alone.

It never imports the tools in `tools/`, and a test checks that it does not. That is the point of it: the test vectors, the verifier and the reference are three separate readings of the same text, so that where they disagree, one of them, or the specification, has a defect.

## What exists so far

The platform: the parameters, the error codes, the signed envelope, the schema loader, what a receiver holds, and a conformance harness that runs the test vectors and compares each outcome with the expected one. On it, the certificate check of section 2, and what a receiver holds of the published lists and of the boundary-map file, with how it takes a new copy (section 5, SB-0520 to SB-0538). Then the heart of the OIS: the check of each authorization and of the chains (section 3), polygons on the sphere (SB-0662), and the area query on the OIS’s side (section 6): the seven gates, the area applied, the selection, and the signed answer or the refusal. Then the check-in, on both sides (sections 4 and 5): the data client’s seven steps, the OIS policy of each list that names it, the compliance certificate, the receipt, the alerts and the `endpoints-changed` report; the OIS’s check of a receipt, with the fault report it owes; and the check-ins and check-outs an OIS owes, with the messages it sends. Then the identification query on the OIS’s side (section 7), which shares the area query’s gates and tests each ID on its own, and the fault report received, by an OIS or by a data client, checked as a query is up to its signature and answered with a signed receipt (section 9). Last, the data client that sends a query and checks what comes back (sections 6, 7 and 9): the answer or the error, in the fixed order that names the fault report it owes; the rerun of the area tests on what the OIS returned, by the same code as the OIS’s selection, with the client’s tolerance of 0.25 NM; and the results of an identification answer.

The harness runs every one of the 667 vectors: the 70 of kind `list` and `boundary-map`, the 225 of kind `area-query`, the 170 of kind `check-in`, `receipt` and `check-in-plan`, the 53 of kind `id-query`, the 24 of kind `fault-report`, and the 125 of kind `area-answer` and `id-answer`. It reads a vector as the README of the vectors states it: the context’s keys, the fleet file (the flights’ own positions and identifications, none made up by the harness), the comparison rule and where each key of an expected outcome is read. Where a vector and the reference disagree, the vector stays failing until the disagreement is ruled on. `disagreements.json` lists their vectors (none is open today): the harness still runs them and prints their differences, fails if any other vector fails or a listed one passes, and fails under `--strict` while any is open. No vector is skipped. The harness has no HTTP server and no real keys: it reads the TEST-ONLY keys of `spec/test-vectors/pki/`, and only inside `sbref/conformance/`.

Outside the harness, the core of `sbref` reads no clock, no network and no random source: a function that needs the time takes `now`, in seconds since 1970 (UTC), a participant takes each ID it must invent from a source its caller gives it, and a data client takes from its caller the answer to where an endpoint’s host name resolves (SB-5502). It has no loop either: the data client writes one request and checks one response. What gives it a loop, a server and a memory is the package `sbref/run/`, described below.

## Running it

```bash
make reference
PYTHONPATH=reference .venv/bin/python -m sbref.conformance --suite list
```

`make reference` runs the reference’s own tests, then every test vector. Options of the harness: `--suite`, `--kind`, `--id` (repeatable), `--strict` (a vector not implemented, or a disagreement still open, is a failure), `--verbose`, `--root`.

## Running an OIS and a data client

The package `sbref/run/` runs the core over HTTP and over time. Every decision in it is a pure step that takes `now`; its input and output go through three things the caller injects (a clock, a source of uniform random numbers, a transport) and a durable store. The tests run it on a fake clock and a fake network, with no socket, except the tests of the transport, the server and the loopback, which use sockets at 127.0.0.1 only.

```bash
PYTHONPATH=reference .venv/bin/python -m sbref.run ois --config ois.json
PYTHONPATH=reference .venv/bin/python -m sbref.run client --config client.json
PYTHONPATH=reference .venv/bin/python -m sbref.run ois --config ois.json --check
```

`--check` loads the config, builds the node, prints what it holds (trust anchors, each list with its `seq` and fetch time, each CRL, and the result of the certificate check of its own certificate, SB-0271) and exits without listening; the exit code is 1 when its own certificate fails. Without it, the node refuses to start with a certificate that fails that check, serves HTTP in a thread, and calls `tick` about once a second.

A first start needs CRLs loaded by hand. The check of a node’s own certificate needs a CRL from each CA above that certificate (SB-0262), and a node fetches CRLs only once it runs: with an empty store and none loaded by hand, `--check` reports `crl-stale` and the node does not start. So, before a first start, fetch the CRL of each CA from the address its certificates carry, name the files in `seed_crls` (DER or PEM), and run `--check`. A CRL loaded by hand is checked like a fetched one, against its CA’s signature and for its age. Once the node runs, it keeps in its store each newer CRL it fetches and, of one CA’s CRLs, uses the one with the highest number, so the files can stay in the config. The same holds after a stop that outlasts the CRLs it holds. The lab kit below loads them itself.

One JSON file for each participant; every path in it is read relative to the folder of the file. The signing key is read from `key_file` and nowhere else, and is never logged or printed.

| Field | What |
| --- | --- |
| `role`, `own_id` | `ois` or `client`; the participant ID |
| `key_file`, `chain_file` | The signing key (PEM) and the certificate chain, own certificate first (PEM) |
| `trust_anchors` | PEM files; the anchors under which an ID with the assigner `test` counts |
| `states` | For each state: `code`, `authorities`, `statement` (the address of the first authority’s statement), `cas`, `anchors` (PEM files) |
| `boundary_maps` | For each version: `file` and/or `sha256`; a file given with its hash must match it; with a hash alone, the file is fetched from the pin of a statement |
| `supported_versions`, `profile` | The versions it supports; the certificate profile (the defaults are section 2’s) |
| `data_dir` | The store: one folder of JSON files, each written to a temporary file and then moved into place, with the logs `log.jsonl`, `alerts.jsonl` and `checkins.jsonl` |
| `listen` | `host`, `port`, `tls_cert` and `tls_key` for TLS, and `trusted_proxies`: the addresses or networks of the proxies in front of it, if any; a request that comes from one is counted against the right-most address of `X-Forwarded-For` that is not itself one of them (SB-0552, SB-0626) |
| `test_addresses`, `test_routes`, `ca_file` | SB-0547: with the flag, plain HTTP and local addresses are allowed, and `test_routes` (a host name to `host:port`, `*` for any other) sends a name to a local server; `ca_file` holds the CAs TLS to a peer is checked against |
| `rate` | The per-address rate limit, `requests` in `window_s` seconds (SB-0552, SB-0626) |
| `seed_lists`, `seed_crls`, `crl_addresses` | Lists and CRLs loaded by hand (SB-0514), and CRL addresses beyond those the certificates carry |
| OIS: `endpoints`, `contacts`, `compliance`, `fleet_file` | Its base addresses in failover order, its 24/7 contacts, its compliance certificates (files), and the fleet, in the shape of the vectors’ fleet files, read again when the file changes |
| Client: `manifest`, `authorizations_dir`, `query`, `interval_s` | Its version manifest, a folder of compact JWS files, what it asks (`areas`, `boundary_map`, `content`) and the normal interval N between polls of one OIS |

Stdout carries one JSON line for each log row (`"stream": "log"`) and each alert (`"stream": "alert"`), their times in UTC (SB-0836). The rows: `request` (a request reached the node, with the row of section 12), `check-in`, `receipt-accepted`, `receipt-discarded`, `check-in-failed`, `check-in-refused`, `list-fetched`, `crl-fetched`, `map-fetched`, `poll-answered`, `poll-failed`, `poll-refused`, `poll-discarded`, `anomaly`, `ois-down`, `ois-back`, `lease-lapsed`, `retired`, `fault-report-sent`. A poll’s row holds its cycle ID and the request and the answer in full (SB-0835). The alerts: `ois-down`, `lease-lapsed`, `refusal` (class Fix or Stop), `check-in-refused`, `check-in-address-failed`, `no-common-version`, `list-next-update-passed`, `crl-past-grace`, `seq-conflict`, `operator-claimed-twice`, `endpoints-changed`, `polls-failing`, `no-data`, `restart-without-check-ins`, `fault-report-unanswered`, `fault-report-refused`. A client writes its picture to `data_dir/picture.json` at each change: the flights, each tagged with its OIS and operator, its age and whether it is stale; the cooperative zones; “no data from OIS Z since T”; the operators reported incomplete; what was retired and why; and the states whose credentials are not carried to an OIS.

A data client checks again each check-in it holds whenever the refresh takes a new copy of a list or a new CRL (SB-0434); one that no list naming the client allows any more, or whose OIS certificate is revoked, ends at once: the client stops polling that OIS and shows “no data from OIS X since T” with the flights kept, ageing, until a new check-in is accepted (SB-0435, SB-1016, SB-1116). T is the time of the last verified answer, or, with none, the time the check-in was accepted (SB-0819).

Where the text does not say what to do, the code takes the most conservative reading and marks it `# READING`, with its number and what it reads: `grep -rn "READING R" reference/sbref` lists them all. Each waits for a ruling of the working group. Not built yet: the conditional GET of SB-0510.

## A local trial: the lab kit

The fixtures are frozen at 2 November 2026, so their lists and CRLs are stale on a real clock. The package `sbref/lab/` makes a fresh, complete, local trial on TEST-ONLY keys, so that a state authority, an OIS and a data client run on one machine at today’s date, and either node can be swapped for another party’s implementation.

```bash
PYTHONPATH=reference .venv/bin/python -m sbref.lab init DIR [--now SECONDS] [--web-port P] [--ois-port P] [--client-port P] [--map FILE --state CODE [--regions CODE ...] [--flights-in CODE]]
PYTHONPATH=reference .venv/bin/python -m sbref.lab serve DIR
PYTHONPATH=reference .venv/bin/python -m sbref.lab refresh DIR [--now SECONDS]
```

`init` writes a whole trial into the new folder `DIR`, and refuses a folder that exists and is not empty, or that is inside the repository (unless it is under the temporary directory). `DIR` holds:

| Path | What |
| --- | --- |
| `keys/` | Every private key, `TEST-ONLY-*.key.pem`, mode 0600: the only place a key is, and nothing prints one |
| `pki/` | A mock PKI made on the spot: a root, an issuing CA, a signing certificate for the authority, the OIS and the data client (P-256, the profile of section 2, 90 days), and the CRLs of the root (which lists the CA as not revoked) and of the CA |
| `maps/` | A boundary-map file of two test regions of the mock state `xa`, with its SHA-256 |
| `authority/` | The config of `sbref.authority`, its ledger, and `out/`: its first `publish` and one credential for the data client, made by calling `sbref.authority` |
| `ois/`, `client/` | The two configs of `sbref.run`, the OIS’s fleet (two flights and one cooperative zone) and the client’s `authorizations_dir` holding the credential; `test_addresses` and `test_routes` send every address to a port on 127.0.0.1 |
| `lab.json`, `README.md` | The facts of the trial, and what is where, the four commands to run (`serve`, the client, the OIS, and `refresh` once a day), what to expect and how to replace a node |

`serve` is a static HTTP server on 127.0.0.1 for what the authority and the CA publish, at the paths the configs and the certificates name. `refresh` is what a scheduled job does: new CRLs (next update 24 h ahead, P-07, each number one higher), the authority’s `publish`, the credential reissued in its series when it is within 48 h of its expiry (P-14), and the fleet’s measured times moved to now. Participant IDs are `urn:sb:test:lab-authority`, `urn:sb:test:lab-ois` and `urn:sb:test:lab-client`.

A trial on a map and a state of one’s own: with `--map FILE --state CODE`, `init` copies the boundary-map file byte for byte into `maps/` under its own version, so the hash the statement pins and the nodes configure is the hash of your file, and the trial runs for the state `CODE` (two small letters, which the file must assign regions to). The trial claims the regions given with `--regions`, each in the file and assigned to that state, or by default every region the file assigns to it (at most 50, P-24): the statement, the data client’s list entry, the credential and the client’s query name them. The lab’s two flights and its cooperative zone are placed inside `--flights-in` (default the first region), at interior points of that region’s first shape. `--state`, `--regions` and `--flights-in` need `--map`. `lab.json` records the state, the regions, the map’s version and the places, which `refresh` and `serve` read; a folder made before this option still works. A participant who replaces a node configures that map’s SHA-256 and that state’s code, which the README in `DIR` gives.

To replace one node by another party’s, stop ours and start theirs on the same port, with the same ID. Give that party: the root certificate (`pki/root.cert.pem`) and its SHA-256 by a second channel (SB-0201), the state’s code (`xa`), the authority’s ID, the address of the statement, the name of the issuing CA, and the SHA-256 of the boundary-map file; and have it send the four host names of the trial to 127.0.0.1 and the ports, over plain HTTP (SB-0547). The README in `DIR` says them all.

## Modules

| Module | What |
| --- | --- |
| `sbref/params.py` | The parameters of section 14 |
| `sbref/codes.py` | The codes of core 0.0, section 9 |
| `sbref/jose.py` | The signed envelope of section 1: parse, sign, thumbprint, signature |
| `sbref/schemas.py` | The schemas of `spec/schemas/`, with their references resolved |
| `sbref/state.py` | What a receiver holds, and what a participant signs with |
| `sbref/http.py` | An HTTP request as it reaches a receiver, and the response it sends back |
| `sbref/pki.py` | The certificate check of section 2 and its revocation rules, with the CRLs a receiver holds |
| `sbref/versions.py` | The version a signed object names, read by its core major |
| `sbref/payloads.py` | The one payload adapter (decision 0068): the only module that names a payload field. Views of a position, a cooperative zone, an identification, a polygon, vertical limits, a region reference and a region’s shape |
| `sbref/geo.py` | Polygons on the sphere (SB-0662): a point inside one, crossing edges, two polygons that intersect, one inside another, distances in nautical miles; and the same tests with every shape taken a margin outward or inward, for the data client’s tolerance (P-30) |
| `sbref/maps.py` | The boundary-map file: its version, its hash and the state it assigns each region to |
| `sbref/trust.py` | The lists and boundary maps a receiver holds: a new copy offered, and what counts now, each listing read in its own state’s terms; a view of them at one moment, for one request (SB-5619) |
| `sbref/authz.py` | Section 3 and gate 7: each authorization judged in the order of SB-0340, the chains, and what the check relied on; and the chains a data client rebuilds from the authorizations it carried (SB-5609, SB-5611, SB-0743) |
| `sbref/relied.py` | What a decision rested on, as `relied_on` names it in an answer or a signed error (SB-0682, SB-0907) |
| `sbref/compliance.py` | Section 4: whether a compliance certificate counts, for one OIS, under one list (SB-0420 to SB-0425) |
| `sbref/responses.py` | What the receiver of a response reads of it before it verifies anything: the `typ` of its header and its `jti` |
| `sbref/faults.py` | Fault reports (section 9): the signed report a receiver owes, and the address it goes to; and `fault_report`, the report received by an OIS or a data client: its gates, the one-a-minute limit, then 202 and the signed receipt |
| `sbref/ois/state.py` | What an OIS is given and what it keeps from one request to the next |
| `sbref/ois/gates.py` | Gates 1 to 6, written once for an area query, an identification query and a fault report: what the three share up to the signature, what gate 2 reads of each query, and gate 6 of each |
| `sbref/ois/handling.py` | What the two queries share around their own last step: gates 1 to 5 in order, gate 7, and the refusal with its row |
| `sbref/ois/area.py` | The area applied: each chain cut to its authority’s statement, for the scope the query needs, each request item kept, partly outside or dropped. The data client’s rerun calls the same tests with its tolerance |
| `sbref/ois/selection.py` | The flights and the cooperative zones an answer returns; the tests of a position and of a cooperative zone against a chain and against the request’s items, shared with the data client’s rerun |
| `sbref/ois/answer.py` | The signed answer, its warnings and `relied_on` |
| `sbref/ois/errors.py` | The refusals of section 9, unsigned and signed, which a data client sends too at a check-in |
| `sbref/ois/rows.py` | The row an OIS logs for a request that passes gate 5 (section 12) |
| `sbref/ois/query.py` | `area_query`: the whole of section 6 on the OIS’s side |
| `sbref/ois/identify.py` | The test of each ID of an identification query: the chains kept, a flight by its position or by its cooperative zone, a cooperative zone for itself |
| `sbref/ois/id_query.py` | `id_query`: the whole of section 7 on the OIS’s side, with its signed answer |
| `sbref/ois/checkin.py` | The check-in on the OIS’s side: the check-ins and check-outs it owes (SB-0540, SB-0577), the messages it sends, and its check of a receipt or of a signed error received in its place (SB-0564, SB-0566, SB-0567) |
| `sbref/client/state.py` | What a data client is given and what it keeps from one message to the next |
| `sbref/client/steps.py` | Steps 1 to 5 of a check-in: size and rate, the check-in as read, the OIS’s certificate, its signature, one a minute |
| `sbref/client/policy.py` | Step 6: what each list that names the client says of the OIS, and the refusal when none allows it |
| `sbref/client/receipt.py` | Step 7, the receipt, what the client records, the alerts and the `endpoints-changed` report |
| `sbref/client/checkin.py` | `check_in`: the whole of a check-in or a check-out on the data client’s side |
| `sbref/client/query.py` | `build_area_query` and `build_id_query`: the signed request a data client sends one OIS (SB-0140, SB-0600 to SB-0607, SB-0702 to SB-0706) |
| `sbref/client/received.py` | What comes back, before its content is looked at: an error, signed or not, or the answer expected, checked in the order of SB-5616; the fault report owed and where it goes |
| `sbref/client/rerun.py` | The rerun of an area answer’s content: each chain rebuilt, cut to its own authority’s statement in the version it names, then each flight, cooperative zone and dropped item tested within 0.25 NM (P-30) |
| `sbref/client/answers.py` | `check_area_answer` and `check_id_answer`: the whole of the client’s checks of a response, the results of an identification answer, and what a newer copy of a list explains (SB-5620) |
| `sbref/conformance/context.py` | A vector’s context as holdings; a participant’s own key |
| `sbref/conformance/compare.py` | The comparison of an outcome with the expected one |
| `sbref/conformance/sent.py` | What a message the implementation sends must satisfy |
| `sbref/conformance/runner.py` | The runner, the integrity check of the vector tree, the command line |
| `sbref/conformance/kinds/` | One module per kind of vector: `lists.py`, for the kinds `list` and `boundary-map`; `area_query.py`, which builds an OIS from a vector’s context and reads the outcome from the message the OIS sends; `check_in.py`, for the kinds `check-in`, `receipt` and `check-in-plan`; `id_query.py`, which runs the identification query against the fleet file’s own identifications; `fault_report.py`, for a fault report that reaches an OIS or a data client; `answers.py`, for the kinds `area-answer` and `id-answer`, which gives the data client the check-in and the positions of the context |
| `sbref/run/clock.py` | The clock and the injected random source: the only place the time is read (SB-0836) |
| `sbref/run/transport.py` | `Transport`, and its implementation on the standard library: the address rule of SB-0546 and SB-5502 checked on the resolved addresses, relaxed only by `test_addresses` (SB-0547) |
| `sbref/run/store.py` | The durable store: JSON files written whole or not at all (SB-0534, SB-0570, SB-0571, SB-0572, SB-1025) |
| `sbref/run/config.py` | One JSON config for each participant, read into frozen dataclasses, and the holdings built from it and the store |
| `sbref/run/reactions.py` | What a sender does after a refusal or no answer, by class (SB-0549, SB-0916 to SB-0920), and the fault reports it owes, one a minute to each receiver (SB-0933) |
| `sbref/run/refresh.py` | The hourly refresh, each source at its own random offset: statements, lists, CRLs, boundary-map files; the alerts of SB-0530 and SB-0264 |
| `sbref/run/ois_duty.py` | The OIS’s check-in duty over time: first check-in, retry, renewal, renewal at once, check-out, each address in turn |
| `sbref/run/poller.py` | The data client’s cycles: whom to ask, the give-up time, failed polls, endpoint rotation, down and back-off, the identification query of new flights |
| `sbref/run/picture.py` | What the data client shows: flights with age and staleness, “no data since”, what is retired and why |
| `sbref/run/server.py` | The HTTP server on the standard library, plain or TLS: the body cap, 404 and 405 |
| `sbref/run/node.py` | `OisNode` and `ClientNode`: state built from the config and the store, `tick(now)` and `handle(request, now)` |
| `sbref/run/__main__.py` | `python -m sbref.run` with `ois` or `client`, `--config FILE` and `--check` |
| `sbref/authority/` | A state authority’s signing tool, `python -m sbref.authority publish`, `credential`, `withdraw`, `verify` and `show`: `config.py` reads its config, `issue.py` signs the statement, the lists and the credentials, `ledger.py` remembers what it issued and withdrew, `verify.py` judges what it published as a receiver would. It makes no certificate and no CRL |
| `sbref/lab/pki.py` | The lab’s own mock PKI: a root, an issuing CA, and a signing certificate for each participant, all TEST-ONLY, and CRLs |
| `sbref/lab/kit.py` | What `init` writes and `refresh` renews: a whole trial in one folder |
| `sbref/lab/__main__.py` | `python -m sbref.lab init`, `serve` and `refresh` |
| `tests/` | The reference’s own tests |
