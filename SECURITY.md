# Security

Navia is the cryptographic core of the Nyx messenger. This file covers how to report a
vulnerability and what the post-quantum ratchet claims. The full picture is in:

- [docs/whitepaper.md](docs/whitepaper.md): what Nyx protects, what its servers see, the threat
  model and the limits;
- [docs/protocol.md](docs/protocol.md): the wire protocol;
- [docs/transparency-report-template.md](docs/transparency-report-template.md): the format of
  the transparency report.

**No independent audit has taken place yet.** An external review of the cryptography is
planned. Its report will be linked here when it exists.

## Reporting a vulnerability

Send reports to **security@nyxchat.co**. Do not open a public issue for a security problem.

This address takes reports for all of Nyx: navia, navia-didcomm, the Android and iOS apps, the
mediator, the organisation gateway and the website.

Please include:

- what is affected (repository and commit, or app version and platform);
- what an attacker gains;
- steps or a proof of concept that reproduce it;
- whether anyone else knows.

If the report contains sensitive details and you want to encrypt it, say so in a first message
without the details and we will agree on a channel.

### What to expect

- An acknowledgement within 3 working days.
- A first assessment within 10 working days: whether we can reproduce it and how severe we
  think it is.
- Updates as the fix progresses, and a note when it ships.
- Credit in the release notes and the advisory, under the name you choose, unless you prefer
  none.

We ask for up to 90 days before public disclosure, less if a fix ships sooner. If we need
longer we will say why and agree a date with you. If a problem is being exploited, we will
publish as soon as users can protect themselves.

There is no paid bounty programme at present.

### In scope

- Breaks of confidentiality, integrity or authentication of messages, attachments, calls or
  whistles.
- Anything that links a whistle to a user's main account, device or network address.
- Ways for the mediator or the organisation gateway to learn more than the whitepaper says
  they can.
- Bypasses of the app lock, the duress PIN, hidden chats or backup encryption.
- Memory-safety and parsing bugs in navia, navia-didcomm and the apps that are reachable from
  the network or from a peer.
- Remote code execution, authentication bypass or data exposure on Nyx servers.
- Errors in the whitepaper or the protocol specification that overstate a protection.

### Out of scope

- Attacks that need a rooted, jailbroken or already-unlocked device, beyond what the
  whitepaper states about them.
- The limits the whitepaper already lists (for example metadata visible to the mediator,
  cooperative deletion, no post-quantum authentication), unless you show they are worse than
  described.
- Denial of service by volume, spam, and social engineering of staff or users.
- Findings in third-party services (push providers, the Tor network, app stores). Report those
  upstream; tell us too if Nyx uses them unsafely.
- Missing hardening headers or best-practice notes with no demonstrated impact.

### Rules for researchers

- Test with accounts and devices that are yours. Do not read, change or delete other people's
  data.
- Do not send whistles to real organisations for testing. Do not attempt to identify a source.
- Do not degrade the service: no load tests, no flooding of the mediator, the relay or the
  onion service.
- If you reach data that is not yours, stop, do not keep it, and tell us.
- Give us the time above before you publish.

If you follow these rules in good faith, we consider your research authorised, we will not
bring or support legal action against you for it, and we will say so if a third party does.

## Post-quantum protection (navia 5.0.0)

Navia's pairwise ratchet (`RatchetEngine`) is designed to protect message content against an attacker
who records traffic today and has a quantum computer later.

- **PQXDH from the first message.** The handshake combines X25519 with ML-KEM-768.
- **A post-quantum ratchet over the Olm ratchet.** A chunked ML-KEM-768 ratchet mixes a fresh
  ML-KEM-768 secret into the session keys every epoch. Every message is sealed under the post-quantum
  chain before Olm sees it.

Suggested wording for users: "Message content is protected with a hybrid of X25519 and ML-KEM-768 from
the first message, and a conversation is designed to recover from a device compromise, also against a
quantum attacker, after about two exchanges. Sender authentication and routing metadata are not
post-quantum."

### Limits

- **The composition is ours and has not been reviewed by an outside cryptographer.** It nests the Olm
  message inside a post-quantum chain and binds the two with a tag. No proof covers that composition.
  Say "designed to", never "proven".
- Sender authentication (DIDComm signatures and key agreement) and routing metadata (the outer DIDComm
  layers, the mediator's view) are classical, not post-quantum.
- An active attacker who holds a leaked session state is not covered, as in Signal.
- Pairs where only one side ever sends do not heal.

### Verification

`tests/interop` runs Rust, Kotlin/JVM, Swift and wasm/Node against each other: all 12 ordered pairs
pass handshake, restore on either side, shuffled bursts with duplicates, and reversed bursts across
epoch changes, up to epoch 14. Two iOS simulators through a real mediator also showed the epoch rising in
both directions and surviving an app restart. See `docs/POST_QUANTUM.md`.

An outside cryptographic review is open. Until it is done, do not claim the ratchet is proven or that
it "heals" without the "designed to" qualifier.
