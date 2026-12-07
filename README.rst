=====================================================
Zeek package to detect SIP scanning and brute forcing
=====================================================

Two heuristics for attacks on SIP (VoIP) servers:

- a client whose requests keep being refused: password guessing and
  extension scanning;
- a client that names itself as a scanner (``sipvicious``,
  ``friendly-scanner`` and the like).

Notices
-------

``SIP::Code_401_403``
    A non-local client has had ``SIP::SIP_401_403_threshold`` (default 10)
    requests answered with 401 Unauthorized, 403 Forbidden, 487 Request
    Terminated or 503 Temporarily Unavailable. Raised when the threshold is
    reached; the client is then left alone until 30 minutes have passed
    without a change to its entry.

``SIP::BadUserAgent``
    A non-local client sent a From, To or User-Agent header matching
    ``SIP::malicious_sip``. Raised once; the client then counts as a known
    scanner and is not reported again by either heuristic for 30 minutes.

Example (from the test trace)::

    id.orig_h      id.resp_h  note                msg
    198.51.100.9   10.1.0.25  SIP::Code_401_403   SIP bruteforce: 401-403 Forbidden
    198.51.100.10  10.1.0.25  SIP::BadUserAgent   Sipvicious Scan seen

Installation
------------

::

    zkg install https://github.com/initconf/sip-attacks

or copy the directory somewhere on ``ZEEKPATH`` and add to ``local.zeek``::

    @load sip-attacks/scripts

``Site::local_nets`` must describe your network: local clients are not
counted.

Tuning and acting on the notices
--------------------------------

::

    redef SIP::SIP_401_403_threshold = 20;
    redef SIP::malicious_sip += /my-scanner-name/;

The package only logs the notices. ``scripts/notice-policy.zeek`` is an
optional policy that adds ``Notice::ACTION_DROP`` to them; it is not loaded
by default. To use it::

    @load sip-attacks/scripts/notice-policy.zeek

Cluster
-------

A scanner's requests go to many servers and so to many workers. Workers
send every refused request and every scanner header to a proxy, chosen by
the client's address; the proxy counts and raises the notice, then tells
the workers that the client is known, so they stop sending. A cluster
therefore needs at least one proxy node. The cluster test splits every
client's requests between two workers so that neither sees enough alone.
Counts are lost when the proxy restarts.

Limits
------

- A client behind which many phones fail to register (a misconfigured
  site, an expired password on many devices) looks like a guesser.
- The refusal codes and reasons are fixed in the script
  (``SIP::sip_block_codes``, ``SIP::sip_block_reason``).
- Local clients are never reported.
- SIP over TLS is not seen.
- The notice types ``SIP_403_Forbidden``, ``SIP_401_Unauthorized`` and
  ``SipviciousScan`` are defined but not raised.

Tests
-----

::

    cd tests && btest -d

Four tests on synthetic traces: detection, the threshold, bare mode together
with loading from a directory of another name, and a cluster of manager,
proxy and two workers (ZeroMQ; skipped when Zeek has no ZeroMQ cluster
backend). They need btest and an installed Zeek, no Zeek source tree.
Passed on Zeek 8.1.1, 8.2.1, 9.0-dev and 9.1-dev; ``zkg.meta`` asks for 8.1
or later because older versions were not tested.

The traces are built by ``tests/Traces/make-trace.py`` (python3, standard
library only) and come out byte for byte the same on every run.
