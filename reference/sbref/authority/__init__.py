"""The state authority's side of the State Bridge, as a small signing tool.

A state authority publishes its statement, its data-client list and its revocation list, and issues credentials
(sections 3 and 5). This package is the issuer's side of those requirements, written from the text of `spec/`: it
signs with the key file its operator names and never creates, prints, logs or copies a key. It does no CA work: no
certificate, no CRL, no key is made here, and it delegates nothing.

Run it with `python -m sbref.authority --help`.
"""
