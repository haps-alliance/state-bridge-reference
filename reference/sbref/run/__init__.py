"""The runtime around the pure core: an OIS and a data client that speak HTTP and behave over time (SB-0836 and the
timing requirements of sections 2, 5, 8, 9 and 11).

Every decision in this package is a pure step that takes `now`. All input and output goes through three things the
caller injects: a clock, a source of uniform random numbers, and a transport; and, for what must survive a restart,
a durable store.
"""
