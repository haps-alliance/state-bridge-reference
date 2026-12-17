# HATM Cooperative Bridge — the State Bridge reference software

The software that goes with the
[State Bridge specification](https://github.com/haps-alliance/state-bridge-spec), under the
Apache License 2.0.

> **This release implements `v0.0.0-rc.1`**, release candidate 1 of version 0 of the
> specification, marked Draft. **The specification prevails:** where this software and the
> specification disagree, the software has a defect.

| Path | What |
| --- | --- |
| [`reference/`](reference/README.md) | The reference implementation, `sbref`: an OIS and a data client written from the specification’s text alone and run against every test vector; a runtime over HTTP, an authority tool, and a lab kit for a local trial on test-only keys |
| `tools/sbtools/` | The generator of the test PKI, fixtures, examples and test vectors, and the verifier that judges an outcome against a vector |
| `tools/checks/` | The checks of the schemas, the OpenAPI file, the examples and the vectors |
| `tools/tests/` | The tests of the generator, the verifier and the checks |
| `spec/` | The specification’s Code Components at that release, copied from [`state-bridge-spec`](https://github.com/haps-alliance/state-bridge-spec) under Section 2(b) of its licence notice: the JSON Schemas, the OpenAPI file, the examples and the test vectors. They keep that notice. The specification’s text is not in this repository: `make setup` fetches it from `state-bridge-spec` at the same tag, outside Git, because the tests check the code against it |

The reference implementation never imports `tools/`, and a test checks that it does not: the
test vectors, the verifier and the reference are three separate readings of the same text.

## Get started

```bash
git clone https://github.com/haps-alliance/state-bridge-reference
cd state-bridge-reference
make setup   # a Python 3.12 virtual environment, dependencies pinned and hash-checked,
             # and the specification's text at this release's tag, fetched outside Git
make check   # schemas and examples, the vectors regenerated and compared, the tools' tests,
             # then the reference's own tests and every test vector, strict
```

To run your own implementation against the vectors, start with
[`spec/test-vectors/README.md`](https://github.com/haps-alliance/state-bridge-spec/blob/v0.0.0-rc.1/spec/test-vectors/README.md):
it says how each vector is read and how an outcome is compared.

## Issues

Defects in this software are welcome as issues here. Comments on the specification itself
go to [`state-bridge-spec`](https://github.com/haps-alliance/state-bridge-spec).

## Licence

[Apache License 2.0](LICENSE), © 2026 the Cooperative Bridge contributors; see
[`NOTICE`](NOTICE). The files under `spec/` are not part of this software: they are Code
Components of the specification, © 2026 the HAPS Alliance, under its
[licence notice](LICENSES/LicenseRef-Cooperative-Bridge-Specification.md) (a Draft at this
release, under its Section 6). [`REUSE.toml`](REUSE.toml) records the licence of every file.
