# Changelog

Versions are git tags. Each section is the message of that release's commit in
the public repository.

## 1.0.0

First tagged release, for current Zeek (8.1 or later).

- Fix: on a cluster the package raised nothing. Workers and the manager
  sent their messages to the wrong nodes. Workers now send what they see
  for a client to a proxy, chosen by the client's address; the proxy counts
  and raises the notice. A cluster needs at least one proxy node.
- Standalone results are unchanged.
- SIP::SIP_401_403_threshold can be changed with redef.
- The scripts load what they need, so they work in bare mode. Internal
  debugging output is removed.
- An older, unused copy of the detection script is removed.
- The test traces are now synthetic, built by tests/Traces/make-trace.py;
  they replace the earlier traces. Four self-contained tests, one of them a
  four-node cluster.
- README rewritten; zkg.meta has a summary, tags and a version dependency.
