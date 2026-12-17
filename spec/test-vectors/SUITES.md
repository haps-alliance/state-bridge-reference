# Test-vector suites

*Informative. Working draft for discussion.*

The suites phase 3 built, as extended since. On 13 November 2026 the specification has 528 requirements: 291 are verified by vectors and 237 cannot be tested by a vector, each saying why in its “Verified by” line (a sender’s duty no receiver refuses, a configuration, a timing, a store, or a display). None is left planned. The [traceability matrix](../traceability/matrix.md) is the authoritative list, requirement by requirement; the counts below are that day’s.

## The suites

| Suite | Prefix | Vectors | Requirements verified | Sections | The input goes to | What the suite tests |
| --- | --- | --- | --- | --- | --- | --- |
| area query | TV-AQ | 205 | 145 | 1, 3, 6, 9, 13 | An OIS, or a data client checking an answer | Every gate in order and what each refuses; the authorization chains and their sub-reasons, each chain’s listing by its state, the ICAO assignment of regions, entity client lists, the receiver’s own boundary-map hashes; the wildcard, the band and the ID filters, vertical and operator limits; the area applied, a region as its own shape with no buffer, great-circle edges, selection and truncation; the order of the early refusals; a polygon cut to the shapes of its authority’s regions; the client’s checks of an answer in order, its 0.25 NM tolerance, a newer list that explains a difference, and a signed error; an error with a code or a status the client does not know acted on by its status, an answer with a warning, a sub-reason or a drop reason it does not know accepted as an answer in part, the query cap at 2,048 kB |
| check-in | TV-CI | 145 | 60 | 1, 4, 5, 9, 13 | A data client receiving a check-in, an OIS checking a receipt, or an OIS owing check-ins | The client’s checks step by step; the OIS policy of each state that lists the client, compliance certificates and their testers; one check-in across several lists; the receipt and the CA its signer’s listing names; the check-ins and check-outs an OIS owes, a superseded cooperative zone included; check-out; endpoint changes; the sunset refusal; the content and form of a receipt; a check-in from a state with no anchors |
| identification | TV-ID | 74 | 31 | 7 | An OIS, or a data client checking an answer | Gates 2, 6 and 7 of the identification query; the test of each ID by position or cooperative zone, with the chains’ limits; “not available”; the order of the results and the credentials that cover them; the client’s checks |
| lists | TV-LIST | 62 | 32 | 2, 3, 5, 10 | Any receiver loading a list or a boundary-map file | Form, issuer and kind; the signer bound to its state, its listing or its statement; one copy per issuer and kind, a conflict of two copies at one sequence number; sequence numbers; versions; expiry and the signer’s certificate over time; revocation, holds and the compromise date; addresses; boundary-map files judged by their hash alone |
| identity | TV-PKI | 45 | 37 | 2, 10 | Any receiver | The certificate check: paths, usages, participant IDs, curves and signature algorithms, CRLs and their grace, holds, a renewed certificate, and authorizations and copies held across a compromise date |
| envelope | TV-ENV | 35 | 31 | 1 | Any receiver | The header: `alg`, `x5c` in order and with extra certificates, `x5t#S256`, the forbidden headers; `jti`, whole-second times and participant IDs |
| authorization | TV-AUTH | 34 | 21 | 1, 2, 3 | An OIS | The sub-reasons TV-AQ cannot reach with valid fixtures: `malformed`, `unknown-claim`, `wrong-purpose`, `signature-invalid`, `revoked`; the order of an authorization’s checks, pair by pair, an `sb_ver` that fails its schema first |
| errors | TV-ERR | 33 | 25 | 6, 9 | Any receiver | `relied_on` in each of the eight codes that can be signed; fault reports, their checks, their receipts and their one-a-minute limit; a fault report whose code the receiver does not know, from a later minor, accepted (TV-ERR-004) |
| versions | TV-VER | 20 | 21 | 13 | Any receiver | Unknown fields ignored, unknown claims rejected; an `sb_ver` that is a string; a message written under a profile |

A requirement may be verified by vectors of several suites, so the column does not add up to 291.

## How a suite is built

- **Cases by hand, vectors by `make regen`.** Each suite has its `suites/<suite>/cases.json`, written from the requirements; the generator turns each case into `TV-<SUITE>-nnn.json`, with its expected outcome and the requirement behind each value (`basis`) ([README](README.md)).
- **Expected outcomes come from the requirements, never from the verifier.** A disagreement exposes a defect in one or the other. Each new vector is proved by turning it red: a changed expectation must fail `make vectors`.
- **Each case breaks one check,** except the cases that test the order of checks. Where the specification leaves a value open, such as the order of checks inside one gate, the vector leaves that key out.
- **Independent checks.** Every case was read against the requirement texts by checkers who did not write it, and each disagreement by a skeptic who tried to refute it. What survived was fixed before the suite was merged.
- **The verifier is a test tool, not a reference implementation.** Each kind of input has its module, written from a precise statement of its checks, with its tests and the mutations each must catch.
- **Objects the schemas refuse** (a claim the schema does not name, a wrong purpose, a broken signature) are derived by the generator from valid fixtures, so the fixtures themselves stay valid.
- **What no vector can decide** stays in its requirement’s “Verified by” line, with the reason: no vector invents a rule the specification does not state, and a vector cannot state that a message is not sent, since a key left out of `expected` is not checked.
