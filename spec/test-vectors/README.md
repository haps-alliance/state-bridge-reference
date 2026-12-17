# Test vectors

*Informative. Working draft for discussion.*

The test vectors of the State Bridge: signed valid and invalid artifacts, each with the outcome the specification requires. They are specification (decision 0046); the programs that build and check them are published under the Apache License 2.0 in [`state-bridge-reference`](https://github.com/haps-alliance/state-bridge-reference), and in the working group’s workspace in `tools/`. **Everything here is TEST-ONLY.** The keys follow from a seed published in [`fixtures/world.json`](fixtures/world.json), so anyone can regenerate them; never use them, or anything signed with them, outside tests.

## Layout

| Path | What | Written by |
| --- | --- | --- |
| [`fixtures/world.json`](fixtures/world.json) | The test world: participants, the mock PKI’s seed and profile, test regions, authorizations, lists, compliance certificates and fleets | Hand |
| `pki/` | The mock PKI: a TEST-ONLY root, issuing CAs for State A, State B and the trial, each participant’s certificate and key, the CRLs, and `pki.json` | `make regen` |
| `fixtures/` | Boundary-map files, authorizations, signed lists, compliance certificates and fleets, built from the test world | `make regen` |
| `fixtures/derived/<suite>/` | The objects a suite derives from the fixtures for its own cases, some deliberately wrong: authorizations, lists and compliance certificates signed again or tampered with, fleets and boundary-map files | `make regen`, from the suite’s `cases.json` |
| `suites/<suite>/cases.json` | Each case of a suite: how its input is built, its expected outcome written from the requirements, and the requirement behind each expected value | Hand |
| `suites/<suite>/TV-<SUITE>-nnn.json` | One vector per case | `make regen` |
| `manifest.json` | Every vector: its file, the class that receives it and what arrives (role and kind), and the requirements it covers | `make regen` |

Test regions use four-letter codes starting with X, which ICAO assigns to no region. No ICAO data is used. Participant IDs are under `urn:sb:test:`.

## A vector

Each vector is one JSON file:

- `id`, `title`, and `covers`, the requirements it tests.
- `role`: the conformance class that receives the input, `ois` or `client`. An implementation runs the vectors of its class; the manifest gives each vector’s role and kind.
- `kind`: what arrives.

  | Kind | Role | The input |
  | --- | --- | --- |
  | `area-query` | OIS | The HTTP request to `/statebridge/v0/area-queries`: method, path, content type, remote address, body |
  | `area-answer` | client | The client’s request, the answer it received, and the endpoint the answer came from |
  | `id-query` | OIS | The HTTP request to `/statebridge/v0/identification-queries` |
  | `id-answer` | client | As `area-answer`, for an identification query |
  | `check-in` | client | The HTTP request to the client’s `/statebridge/v0/check-ins` |
  | `receipt` | OIS | The check-in the OIS sent, the receipt it received, and the address it posted to |
  | `check-in-plan` | OIS | None: the context holds the lists, maps and traffic, and the vector states the check-ins and check-outs the OIS owes |
  | `list` | either | A new copy of a list: its body, the address it came from, the issuer and kind it was fetched as, and for an entity’s or a tester’s list the authority whose list or statement files it (`listed_by`); or a fetch that failed |
  | `boundary-map` | either | A boundary-map file and the address it came from |
  | `fault-report` | either | The HTTP request to `/statebridge/v0/fault-reports` |

- `basis`, in the vectors written since phase 3: the requirement behind each expected value.
- `context`: everything the receiver holds:
  - its time and trust anchors, the trial’s mock root under which IDs with the assigner `test` count (decision 0041). A vector with a mock state’s ID (`urn:sb:xa:`) sets each mock state’s own root as its anchor in `states` (decision 0054). The issuing CAs of the two mock states share a subject name on purpose, and a context may hold the CRL of each: a CRL is its CA’s by name and key (SB-0262);
  - for each state it deals with, the unit it configures: the state’s code, its authorities, their statements, its anchors and its CAs (decisions 0035 and 0036, 0044);
  - the lists and CRLs it holds, and the boundary-map files, each a version whose SHA-256 the receiver configured;
  - for an OIS, the traffic of the operators it answers for, in a fleet file; for a client, the check-ins it recorded and its version manifest;
  - any state it keeps, such as replay entries and the time of the last request.

  A fleet file holds `operators`, each operator the OIS answers for with its completeness, as the answer reports it (SB-5600); `flights`, each with a `name` the cases use, its `flight_id`, its `operator_id`, its latest `position` when the OIS holds one, and its `identification` when the OIS holds one; and `cooperative_zones`, each with a `name` and its `area`. A flight with no `position` is one the OIS knows only through a cooperative zone that names it (SB-0721). The payloads are placeholders (decision 0024).

  Every file is named by its path relative to this folder. In a `boundary-map` vector, the context’s boundary-map files give only the hashes the receiver configured: it holds no file of the version it fetches (SB-0513).

  The keys:

  | Key | What the receiver holds | Kinds |
  | --- | --- | --- |
  | `time` | Its clock, in seconds since 1970 (UTC) | all |
  | `trust_anchors` | Its trust anchors | all |
  | `states` | For each state it deals with: the state’s code, its authorities, their statements, its anchors and its CAs. A statement held here, like a list, carries no fetch time | all |
  | `lists` | The lists it holds. A list named here carries no fetch time, so the compromise-date exception (SB-0533, SB-1022) does not apply to it | all |
  | `held_copies` | The copies it holds of the list a `list` vector brings a new copy of, each with the time it was fetched (`fetched_at`) | `list`, `boundary-map` |
  | `crls` | The CRLs it holds | all |
  | `boundary_maps` | Each version of the boundary map whose SHA-256 it configured, with its file | all but `receipt` |
  | `supported_versions` | The versions it supports, as it gives them in a refusal or a check-in. As a receiver it accepts every minor of a core major it names (SB-1304); it writes a message only in a version it names (SB-1321) | all |
  | `remote_address` | The network address an HTTP input came from | HTTP inputs |
  | `address_over_limit` | Whether that address is over the receiver’s per-address rate | HTTP inputs |
  | `replay` | The replay entries it holds | `area-query`, `check-in`, `area-answer` |
  | `ois` | For an OIS, its own participant ID | OIS kinds |
  | `fleet` | For an OIS, the traffic of the operators it answers for | `area-query`, `id-query`, `check-in-plan` |
  | `receipts` | For an OIS, the operators each client recorded in its latest receipt | `area-query`, `id-query` |
  | `receipt_times` | For an OIS, the `iat` of each client’s latest receipt (SB-5600) | `area-query` |
  | `last_accepted` | For an OIS, when it last accepted a query from each client | `area-query` |
  | `last_id_query` | For an OIS, when each client’s last identification query passed gate 5 (SB-0711) | `id-query` |
  | `last_fault_report` | When the receiver last accepted a fault report from each sender (SB-0935) | `fault-report` |
  | `checked_in` | For an OIS, the clients it is checked in with | `check-in-plan` |
  | `compliance` | For an OIS, its compliance certificates | `check-in-plan` |
  | `verified_authorizations` | For an OIS, its record of the authorizations it first verified, each by its SHA-256 with the time (SB-1025); an authorization not named there it has never verified | `area-query` |
  | `client` | For a data client, its own participant ID | client kinds |
  | `check_in` | For a data client, the check-in it recorded from the OIS that answers: its ID, endpoints and operators | `area-answer`, `id-answer` |
  | `held_positions` | For a data client, the positions it holds from the OIS (SB-0743) | `id-answer` |
  | `manifest` | For a data client, its version manifest | `check-in` |
  | `tester_lists` | For a data client, the revocation list it holds of each tester | `check-in` |
  | `last_check_in` | For a data client, when each OIS’s last check-in passed its signature check | `check-in` |
  | `check_ins_held` | For a data client, the check-ins it holds from each OIS: their endpoints and the one it last used; a fault report is taken only from an OIS listed here (SB-0934) | `check-in`, `fault-report` |

- `expected`, the outcome the specification requires:
  - for a refusal: the HTTP status, the code, its class, whether it is signed, the gate or step that refuses it, and what the refusal carries (the versions, the time, each rejected authorization, the lists relied on); `retry_after` says whether a `Retry-After` header comes, and `retry_after_s`, where a vector states it, its value (SB-0908); `jti_recorded`, where a vector states it, says whether the receiver holds the message’s `jti` against replay afterwards (SB-0151, SB-0648);
  - for an accepted area query: the area applied, the warnings, the flights, the cooperative zones and the lists relied on; and, where a vector states it, `first_verified`: the OIS’s record of SB-1025 after the request, for each authorization the request carried and the OIS verified with success, by `jti`, the time it first did so;
  - for an accepted identification query: one result per ID, in order, each `identified` or `not-available`; an identified result names the root credentials that cover it, a flight how it was found (`by`), and a cooperative zone whether the aircraft is given (`aircraft`);
  - for a check-in: the receipt, the lists that allow it and any fault report owed;
  - for a client checking an answer: the anomalies it finds, each naming the flight (`flight`), the cooperative zone (`area`), the request item (`item`, its position in the request) or the chain of the area applied (`chain`, its position there) and why (`reason`: `operator`, `area`, `credentials`, `payload`, `area-applied` or `dropped`), any fault report it owes, and, when it holds another copy of a list than the answer names, `stale_view`: each such list by issuer and kind, with the sequence number the answer names and the one held (SB-5620); a vector about a report that must not be sent states `"fault_report": null`; and for an answer kept under a certificate below a list’s level (SB-5623, SB-0748), `fault_report` is `level-not-met` and `level_not_met` gives the authorities whose minimum the certificate does not meet, those the report’s `detail` names;
  - for a client given a signed error in place of an answer: `accepted` with its problem code, or `discarded`;
  - for an accepted fault report: 202 and the receipt, bound to the report by its `jti` and SHA-256;
  - for an OIS checking a receipt: `accepted`, or `discarded` with the fault report it owes and the address it goes to;
  - for a check-in plan: the check-ins the OIS owes, each with its addresses, operators, whether a compliance certificate is owed and the version, and the check-outs;
  - for a list: `used` (the new copy is taken), `kept` (it is not, and the copy held still counts) or `absent` (the receiver holds nothing that counts); `held`, the copy that counts afterwards, by issuer, kind and sequence number, or `null`; and `reason`. When a copy held no longer counts, the reason says why: `expired` (SB-0531), `signer-expired` (SB-0532), `signer-revoked` for a signer’s certificate or a CA certificate on its path that is revoked (SB-0533), `crl-stale` for a CA of its path whose CRL is past its grace or not held (SB-0263), or `signer` for a signer that fails the certificate check otherwise. Otherwise it says why the new copy is not taken. When a signer fails in several ways, the reason is the first of `signer-revoked`, `crl-stale`, `signer-expired` and `signer`: a revocation first, as for an authorization’s signer (SB-0253):

    | Reason | The new copy |
    | --- | --- |
    | `fetch-failed` | Did not arrive (SB-0529) |
    | `address` | Came from an address that breaks SB-0520 |
    | `form` | Is not a compact JWS of typ `sb-list+jwt` (SB-0535) |
    | `schema` | Has claims the list schema refuses (SB-0535) |
    | `version` | Names a core major the receiver does not support (SB-0527) |
    | `issuer`, `kind` | Is not of the issuer, or of the kind, it was fetched as (SB-0535) |
    | `signer` | Is not signed as SB-0521 to SB-0524 ask, or its signature or its signer’s certificate fails, other than by the next three |
    | `signer-revoked`, `crl-stale`, `signer-expired` | Is signed with a certificate that is revoked or under a revoked CA certificate, under a CA whose CRL is past its grace or not held, or that has expired |
    | `expired` | Is already past its own expiry (SB-0528) |
    | `sequence` | Has a sequence number no higher than that of the copy held, whether or not that copy still counts (SB-0525) |

  - for a local alert that a rule requires, in a check-in refusal or a list outcome: `alert`, by the fields it must carry, a code for a list, and the state’s code, unverified, for a check-in from an ID whose state the client holds no anchors for; its field names are the verifier’s, so a vector that states one states it exactly: `{"code": "seq-conflict", "issuer": …, "list": …, "seq": …}` for two copies that differ at one sequence number (SB-0538);
  - for a boundary-map file: `used`, with the version and SHA-256 held, or `absent`, with the reason: `address`, `hash`, or `schema` for a file that matches its pin and is not a boundary-map file, which also raises the alert `{"code": "not-a-boundary-map", "version": …}` (SB-0526); a file that is used and holds a shape that is not a polygon raises the alert `{"code": "shape-invalid", "version": …, "regions": […]}`, naming each such region (SB-5506).

An implementation passes a vector when, given the input in that context, it produces the expected outcome. Where the specification leaves a choice open, such as which flights a truncated answer keeps, the vector checks only what is fixed: here, the count and the warning. A key left out of `expected` is not checked: TV-LIST-032 gives no reason, since its copy fails two checks whose order no requirement sets.

## Comparing an outcome

An implementation’s outcome is compared with `expected` key by key:

- Only the keys of `expected` are compared. A key the implementation adds is ignored; a key of `expected` it lacks is a difference, unless the expected value is `null`: an absent key counts as `null`, which is how a vector states that no fault report is owed.
- Below that first level a value is compared whole: an object must have exactly the expected keys, in any order, and numbers, strings and booleans must be equal. One exception: an entry of `results` is compared on the keys the expected entry states, so that a vector states `aircraft` only where it tests it.
- A list is compared in order when a requirement sets its order: `items`, by the request’s; `results`, the flight IDs then the cooperative-zone IDs, each in the query’s order (SB-0731); the `credentials` of a flight or a result, in the order of the request (SB-0678, SB-0732); the `authorizations` of a chain, in chain order; the `versions` of a receipt, its manifest, newest first (SB-1320). No requirement orders the others, which are sets, compared whatever their order. At the first level: `flights`, `accepted`, `cooperative_zones`, `anomalies`, `check_ins`, `check_outs`, `allowed_by`, `unauthorized`, `fault_reports`, `rejected`, `chains`, `level_not_met`, `stale_view`, `dropped`, `authorizations_rejected`, `operators`, the `versions` a refusal lists, and each list inside `relied_on`. Below it, wherever they appear: the `regions` and `capped` of a chain; the `addresses` and `operators` of a check-in owed; the `operators` and `operator_entries` of a receipt; the `endpoints` of a fault report; the `regions` of an alert. The order of `warnings` is not checked either, but a warning counts as many times as it appears.

An outcome also fails, whatever `expected` says, when a message the implementation sends carries an error code, a warning, a sub-reason, a drop reason or a fault-report code that [section 9](../09-errors.md) does not list for the version the message names (SB-0915, decision 0064).

## Where each key of an expected outcome is read

“Row” is what the receiver logs ([section 12](../12-audit.md)); it is not on the wire. “Conclusion” is what the receiver’s check concludes; it is not on the wire either.

| Kind | Key | Read from |
| --- | --- | --- |
| Any refusal | `status` | The HTTP status, which the problem’s own `status` equals |
| | `code` | The problem’s `type`, less `urn:sb:problem:` |
| | `class` | [Section 9](../09-errors.md)’s table, by the code |
| | `signed` | Whether the response is a compact JWS and not `application/problem+json` |
| | `retry_after`, `retry_after_s` | Whether a `Retry-After` header comes; its value |
| | `jti_recorded` | The receiver’s replay entries after the message |
| | `gate`, `step` | The row: the gate of sections 6 and 7, or the step of the check-in figure of section 5, 1 to 7, at which the message is refused; absent for a refusal at the area applied. For a fault report: 1 to 5 as for a query, and 6 for the limit of one a minute (SB-0935) |
| | `versions`, `time`, `rejected` | The problem |
| | `relied_on` | The signed error’s claims |
| `area-query`, accepted | `boundary_map`, `accepted`, `warnings`, `operators`, `truncated`, `relied_on` | The answer’s claims of those names; `boundary_map` is null when absent |
| | `items`, `chains` | `area_applied` |
| | `flights`, `flight_count` | The flight ID of each of the answer’s flights; their number |
| | `flight_credentials` | Each flight’s `credentials`, by flight ID |
| | `cooperative_zones` | Each zone’s ID and `extends_beyond` |
| | `first_verified` | The OIS’s record of SB-1025 after the request |
| `id-query`, accepted | `chains` | The row: the chains kept, as an area answer states them. No message carries them |
| | `accepted`, `warnings`, `relied_on` | The answer’s claims |
| | `results` | Each result’s ID, `status`, `credentials` and `by`; `aircraft` says whether an identified result’s Identification has an aircraft part, and is stated for a cooperative zone, and for a flight where a vector tests it |
| `check-in` | `receipt` | The receipt’s `lease_until` and `versions`, and the ID of each of its operators; where a vector states it, `operator_entries`: its operators as the receipt gives them, whole, in any order (SB-0565) |
| | `allowed_by`, `unauthorized`, `check_out` | The row: the lists that name the client and allow the OIS; the authorities marked under `warn` |
| | `alert` | The alert of SB-5504, as `{"code": state code, "unverified": true}` |
| | `fault_reports` | Each report owed: its `code`, its `endpoints` and the address it goes to |
| `receipt` | `outcome`, `code` | Whether the receipt, or the signed error in its place, is accepted; that error’s code |
| | `fault_report` | The code of the report owed and the address it goes to; null when none is owed |
| `check-in-plan` | `check_ins`, `check_outs` | The check-ins and check-outs owed |
| `fault-report`, accepted | `receipt` | The receipt’s `iss`, `aud` and `request` |
| `area-answer`, `id-answer` | `outcome`, `anomalies`, `stale_view`, `answered`, `level_not_met` | The conclusion |
| | `code`, `class` | Of an error received in place of an answer |
| | `fault_report` | The code of the signed report owed; null when none is owed |
| | `dropped` | Each `region-dropped` warning, less its code |
| | `authorizations_rejected` | The `jti` and reason of each `credential-rejected` warning |
| `list`, `boundary-map` | `outcome`, `reason`, `held`, `alert` | The conclusion |

The reason of an anomaly follows the requirement that finds it:

| Reason | The check that fails |
| --- | --- |
| `operator` | The operator of a flight, a cooperative zone or a result is not one of the latest receipt (SB-0693, SB-0742) |
| `payload` | A payload fails its schema, or a cooperative zone’s outline is not a polygon (SB-0695, SB-0742) |
| `credentials` | A flight’s or a result’s credential tags are not among the authorizations accepted (SB-0694, SB-0742) |
| `area` | A flight passes no chain it is tagged with: its position, either altitude against a chain’s vertical limits, its operator against a chain’s operator limits, or the request’s altitude band (SB-0694, SB-0743, SB-5609 to SB-5611); a cooperative zone fails its tests or is past its end time (SB-5606) |
| `area-applied` | The area applied does not match the request: an entry that names no item, an item it does not name, a chain whose authorizations the request did not carry or that form no chain (SB-0696) |
| `dropped` | An item is dropped that the client’s rerun keeps (SB-0696) |

No requirement orders these checks among themselves, so a vector’s flight, area or item fails one of them only.

## What the context leaves out

Three things a receiver needs are the same for every vector, so no context repeats them:

- **The certificate profile’s values**, in [`fixtures/world.json`](fixtures/world.json) under `pki`: `message_signing_eku`, the extended key usage a message-signing certificate carries, and `levels`, the assurance levels a state may ask for, lowest first, each with the policy OID a certificate asserts it by.
- **The schemas**, in [`../schemas/`](../schemas/).
- **The receiver’s own key**, for an outcome that is a signed message. [`pki/pki.json`](pki/pki.json) can hold several identities for one participant ID (`ois` or `client` in the context), some wrong on purpose; the receiver’s own is the one whose `name` is the last part of its ID, followed, when the assigner is not `test`, by a hyphen and the assigner: `ois-x` for `urn:sb:test:ois-x`, `ois-x-xa` for `urn:sb:xa:ois-x`. The expected outcome never depends on the signature’s bytes.

Objects that must be wrong on purpose (a claim the schema does not name, a list signed by the wrong key, a certificate shown with another key) are derived by the generator from valid fixtures, under `fixtures/derived/<suite>/`, so the fixtures themselves stay valid.

## Running them

```bash
make setup
make regen
make vectors
```

`make regen` rebuilds the PKI, fixtures, examples and vectors from the hand-written files, and changes no byte when nothing changed. `make vectors` checks that, then runs the verifier on every vector and compares its outcome with the expected one. `make vectors SUITE=aq` runs one suite.

The verifier is a test tool, written from the requirements, not a reference implementation. Expected outcomes are written from the requirements and never copied from the verifier, so a disagreement exposes a defect in one or the other.

## Suites

| Suite | Prefix | Covers | Status |
| --- | --- | --- | --- |
| area query | TV-AQ | Every gate in order, and what each refuses, with the order inside gates 1 and 6 and when a request’s `jti` is recorded; the authorization chains and their sub-reasons at gate 7, each chain’s listing by its state; the ICAO assignment of regions; the area applied, its warnings given once; a region as its own shape, with no buffer; the polygon cut; the 0.25 NM tolerance; truncation; an operator the OIS no longer answers for; the client’s checks of an answer, in order: the altitude band, the credentials a flight is tagged with, the area applied against the request, a cooperative zone past its end, a copy of a list other than the one the answer names, an answer under a certificate below a list’s level; and of a signed error, and what a V0 receiver does with a code, a status, a warning or a reason it does not know | 205 vectors |
| envelope | TV-ENV | `alg`, `x5c`, `x5t#S256`, the forbidden headers, a member name twice, `jti`, times and participant IDs; `typ`, `sb_ver`, freshness, replay and clock skew are in TV-AQ and TV-CI | 35 vectors |
| identity | TV-PKI | The certificate check, CRLs and their grace, a CA with no CRL, the CRLs of two CAs of one name, holds, key compromise, a revoked CA read by its reason, the record of first verification | 45 vectors |
| authorization | TV-AUTH | The sub-reasons TV-AQ cannot reach: malformed, a polygon that is not one, unknown claims, wrong purpose, signatures, revocation; the order of the checks | 34 vectors |
| lists | TV-LIST | Signers, sequence numbers, versions, expiry, addresses, a signer expired or revoked, a statement under a revoked CA, boundary-map pins, a boundary-map file that fails its schema or holds a shape that is not a polygon | 62 vectors |
| check-in | TV-CI | The client’s checks of a check-in, step by step; the OIS policy of each list; no statement, no lists; receipts, their operators and the level of their signer; the check-ins and check-outs an OIS owes and the version of each; check-out | 145 vectors |
| identification | TV-ID | The identification query, at the OIS and at the client; a flight with no position, a flight or a cooperative zone with no aircraft held | 74 vectors |
| errors | TV-ERR | `relied_on` in signed errors; fault reports and their receipts, a fault report with a code the receiver does not know included, and one signed below a list’s level | 33 vectors |
| versions | TV-VER | Unknown fields and claims, `sb_ver` as a string, profiles | 20 vectors |

The plan for the planned suites, and what each must cover, is in [SUITES.md](SUITES.md).

The payload fields in these vectors are those of [section 16](../16-payloads.md) (decision 0068), which replaced the placeholders of decision 0024 with the same expected outcomes.
