"""
Split custody: the credential is stored whole nowhere.

At enrollment the secret K is XOR-split with a fresh random pad: k1 stays in
the helper's vault, k2 goes to a **custodian** — a user-owned second party (a
second host running `agent-keychain custodian serve`; later, the phone). For
one upstream attempt the isolated worker fetches k2 over a mutually
authenticated TLS channel, combines k1 ^ k2 in memory, sends the request and
exits. The custodian decides *independently* whether to release k2: it keeps
its own copy of the credential's policy, verifies the human approval
statement's signature against an approver key enrolled on the custodian,
enforces its own rate and budget, and refuses anything it would not allow.
Every release is logged (never the share).

What this is — honestly labelled **split custody at rest; full token present
during use**:
  * a stolen Mac image or helper state alone is useless (k1 is random bytes);
  * the custodian's state alone is useless (k2 is random bytes);
  * Mac root while the custodian refuses releases cannot reconstruct the token;
  * policy no longer depends on the Mac being honest: the custodian enforces its own.
What it is not: the token exists in the worker's memory during an attempt, and
a compromised Mac that obtains one release can keep the reusable bearer token.
Closing that gap is the MPC stage (5b), which replaces "combine then send" with
jointly producing the TLS record without either side holding the whole key;
the custodian's authorize/release interface here is the substrate for it.

Modules:
  certs      -- self-signed identities, SPKI fingerprints, pinned TLS contexts
  protocol   -- framing and message shapes over the mTLS stream
  custodian  -- the custodian daemon: shares, mirrored policy, approvers, releases, log
  client     -- helper/worker side: pairing, enrollment, release
  share      -- XOR splitting, masks, combine
"""
