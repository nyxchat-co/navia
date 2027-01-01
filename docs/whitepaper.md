# Nyx Security Whitepaper

Version of 12 December 2026. It describes navia 6.9.1, navia-didcomm 5.0.1, the mediator 1.11.1 (push retention and payment marks as of 1.20.0, closed addresses as of 1.27.0), the token issuer 0.4.0 and the Android and iOS apps built on them.

This paper says how Nyx protects messages, what its servers can see, and where the protection stops. It is written for readers who want to check the claims against the code. Every statement was taken from the source. Where a statement is about a server whose source is not published, the paper says so.

## Contents

1. Overview and threat model
2. Identities and keys
3. Encryption
4. The mediator
5. Contact setup
6. Groups, attachments and calls
7. Push
8. Tor and the privacy levels
9. Whistles
10. Backup and device transfer
11. Payments
12. Limits and known issues
13. Open source and audit status
14. Algorithms
15. Linked devices

## 1. Overview and threat model

### 1.1 Status

- **No independent audit has taken place.** Nobody outside the team has reviewed the code or the cryptographic design. Read every claim here as the designers' own.
- **The post-quantum ratchet is our own composition** of standard parts. No published proof covers it. Its recovery property is therefore stated as "designed to" throughout.
- The Android app is on Google Play and the iOS app is in the App Store.

### 1.2 Parts

| Part | Role | Holds message keys |
|---|---|---|
| App (Android, iOS) | Everything that touches plaintext | Yes, on the device only |
| navia | Crypto core of the apps and of the organisation web app: DIDComm packing, the ratchet, the embedded Tor client | It is a library |
| Mediator (`mediator.nyxchat.co`) | Store-and-forward relay, encrypted blob store, push sender, TURN credentials, signed directory of organisations, payment marks | No |
| Organisation gateway (`orgs.nyxchat.co`) | Lets an organisation's operators answer whistles in a browser | No. The keys are in the operators' browsers |
| Token issuer | Blind-signs subscription tokens | No |

An account is a set of keys the app makes on first start. There are no phone numbers, e-mail addresses, usernames or contact uploads. Two people become contacts by scanning a QR code, typing a one-time word code or opening an invite link.

### 1.3 What Nyx is built to protect

- The content of messages, attachments and calls, against everyone but the two ends, including the servers.
- Recorded message content against a later quantum computer.
- Past messages against a later compromise of keys, for messages in transit and on the servers.
- Your identity towards contacts: each contact and each group sees a different identifier for you.
- A whistle source's identity towards the organisation, the gateway and the mediator.
- Data on a locked phone against someone who holds the phone or a copy of its storage.

### 1.4 What Nyx does not protect

- **Metadata from the mediator.** While you are connected, the mediator knows which account sends to which recipient identifier, when, and in which size class. Section 4 is exact about this.
- **Traffic analysis.** Nyx sends no cover traffic and adds no random delay to messages.
- **An unlocked or compromised device.**
- **Stored history from forward secrecy.** History on a phone, a backup and an organisation's archive are protected by other keys, not by the ratchet.
- **What the other end does** with what you send it.

### 1.5 Adversaries

| Adversary | Can | Cannot |
|---|---|---|
| Network observer (ISP, Wi-Fi operator) | See that a device talks to Nyx, when, and the size classes of frames. With Tor on: that the device uses Tor | Read content. See who talks to whom |
| A contact | Keep everything you sent them, despite deletion requests. Know the pairwise identifier you gave them | Find your other contacts or groups from that identifier. Learn your network address, including on a call |
| A group member | Read the group. See the members' group identifiers and names | Link a member's group identifier to that member's other identities |
| The mediator, seized or served with an order for stored data | Yield what section 4.4 lists: ciphertext, bindings of identifiers to accounts, push registrations, and counters under keyed names | Yield content, keys, a record that names a sender together with a recipient, or a client's network address |
| The mediator, malicious | Record the metadata of section 4.2 from then on. Drop, delay, reorder or replay ciphertext | Read or forge messages. Read traffic recorded earlier |
| Push provider (Google, Apple, a UnifiedPush server) | See wake times per device and tell a call from a message | See senders or content |
| TURN relay | See both call parties' network addresses, call times and volume | Decrypt media. Learn an identifier |
| Group-call media server and its relay | See the participants' network addresses, how many are in a room, when and how much they send | Decrypt media. Learn a DID, a name or a group |
| Organisation gateway, malicious | Read the metadata of whistle threads. Answer a new whistle as the organisation. Serve altered web code to operators | Open stored threads without an operator's keys. Learn a source's network address or main account |
| Token issuer, payment processor, app store | Know that a payment was made, and by which store account or card | Learn which Nyx account the payment funds |
| Someone who records traffic now and has a quantum computer later | Break the outer DIDComm layer and learn the sender and recipient identifiers of recorded frames. Read recorded call media | Read recorded message content, subject to the review status in section 13 |
| Thief with a locked phone | Try PINs against the lockout | Search PINs offline from a copy of the storage |
| Someone who makes you unlock | Read everything, unless the duress PIN is entered instead | |
| Malware running as the app on an unlocked phone | Read what the app can read. Use the hardware key to try every PIN within hours | |

## 2. Identities and keys

### 2.1 Identifiers

Every identifier is a `did:peer:2` DID: a self-contained string that encodes an Ed25519 verification key, an X25519 key-agreement key and the address of the mediator. Nothing registers a DID anywhere. Whoever holds the private keys is the DID.

An installation uses many DIDs:

- one **account DID**, used only to authenticate to the mediator;
- a fresh **pairwise DID** for every contact;
- a fresh **group DID** for every group;
- a fresh **whistle DID** for every whistle, which is also a mediator account of its own (section 9);
- at the Maximum privacy level, a **mailbox DID** for every contact, which is also a mediator account of its own (section 8).

Two of your contacts therefore hold two unrelated identifiers and cannot tell, by comparing them, that they know the same person. The mediator is told which account a pairwise DID belongs to, because it has to route (section 4.3).

An account lives on one device at a time. The app presents a device epoch when it authenticates, the mediator keeps the highest one it has seen, and a device with a lower epoch is refused. A restored or transferred installation supersedes the old one.

### 2.2 Ratchet keys

Each DID that talks to a peer has a ratchet account: an X25519 identity key and one-time prekeys. A prekey is a pair of one X25519 key and one ML-KEM-768 key. There is no signed prekey and no last-resort key. An account keeps at most 256 unused prekeys. Ratchet keys are bound to a DID by the authenticated DIDComm layer.

### 2.3 The key vault and the PIN

The app is locked with a PIN of exactly six digits. The PIN is never stored.

Two random 32-byte values, the database key and the navia seed, are drawn when the PIN is set and kept in a vault file. They are wrapped with AES-256-GCM under a key-encryption key:

```
a   = Argon2id(PIN, salt, m = 64 MiB, t = 3, p = 1)
h   = HMAC-SHA-256(hardware key, a)
KEK = HKDF-SHA-256(ikm = a || h, salt, info = "nyx-kek-v1")
```

The hardware key cannot be exported. On Android it is an HMAC key in the Android Keystore, in StrongBox when the phone has one and in the TEE otherwise. On iOS the hardware-bound step is a P-256 key agreement in the Secure Enclave. A PIN is right when its KEK opens the vault; the GCM tag is the check.

A six-digit PIN has only 1,000,000 values, so neither its length nor the Argon2id cost protects it against an offline search. What does is that each guess needs one operation under this device's hardware key. A copy of the vault taken off the device cannot be searched.

**Lockout.** A wrong PIN is written to disk before the vault is consulted. After 5, 10, 15, 20 and 25 failures the app locks for 1 minute, 5 minutes, 30 minutes, 1 hour and 24 hours. The deadline runs on a monotonic clock, so changing the date does not shorten it.

**Step-up.** Creating a backup, starting a device transfer and enabling biometrics each ask for the PIN again.

**Biometrics** are optional. They are a second wrapping of the same two keys, under a hardware key that requires a strong biometric for every use. While a PIN lockout runs, biometric unlock is refused too.

**What the lock does not do.** Code running as the app on an unlocked, compromised phone can ask the hardware key directly, one guess per call, and try all 1,000,000 PINs in hours. The lockout does not stop it. Binding the hardware key to user authentication was weighed and refused, for the reasons given in the Android `SECURITY.md`.

### 2.4 Storage on the device

- **Database.** Messages and contacts are in a SQLCipher database (AES-256) keyed with the random database key from the vault, in raw-key form. The display name, the avatar and the account DID are inside it and cannot be read before unlock. The login screen greets by time of day, with no name.
- **DID keys** are in navia's encrypted store, opened with the navia seed.
- **Ratchet state** is in the database as sealed blobs: XChaCha20-Poly1305 under a key derived from a pickle key, which is `HMAC-SHA-256(database key, "nyx/ratchet/pickle-key/v1")`. Ratchet state is never part of a backup.
- **At lock,** the keys are wiped from memory, the database is closed and navia is closed. On Android a system alarm closes the session even when the process cannot run a timer.
- **Android system backup is disabled** for the app.

### 2.5 Duress PIN

A second six-digit PIN can be set. Typed anywhere a PIN is checked, it erases Nyx on the phone and restarts the app as a fresh install.

- It is a wipe, not a decoy profile.
- It makes no network call. The account and the push registration lapse on the mediator by their normal expiry.
- The vault always contains a duress slot of the same size, filled with random bytes when no duress PIN is set. Nothing on disk says whether one is set.
- One PIN check does one Argon2id run and one hardware operation, derives two keys (`nyx-kek-v1` and `nyx-duress-v1`) and always tries both, so the work does not reveal which PIN was typed.
- The first step of the erase deletes the hardware key and overwrites the vault. From that point the database, the navia store and the attachments are unrecoverable, even if nothing else runs.

Limits: a watcher sees the app restart on its welcome screen. Plaintext temporary files are deleted, not crypto-erased. **Biometric unlock never checks the duress slot**, so a forced fingerprint or face opens the app and the duress PIN never comes into play.

### 2.6 Hidden chats

A chat, group or whistle can be hidden behind a secret code of four to eight digits, typed into the chat list's search. The code is stored only as `HMAC-SHA-256(HKDF-SHA-256(data keys, "nyx-hidden-code-v1"), salt || code)` in the encrypted database. Up to 20 distinct wrong codes are answered per unlocked session. Hidden chats leave the lists, search and share targets, and their notifications stay generic. Someone who holds the unlocked phone and knows the code sees them.

### 2.7 Screen and notifications

- Android sets `FLAG_SECURE` by default in every build: screenshots, screen recording and the recent-apps preview are blocked. The user can turn this off in Settings, Screen security. The PIN pad and view-once media stay protected whatever the setting, and the recent-apps thumbnail is always hidden.
- iOS shows a cover in the app switcher and while the screen is being captured. iOS does not let an app block a screenshot.
- Every notification says "New message", "New connection" or announces a call. Names and message text never appear in a notification.
- The apps warn on a rooted device, a debugger or a hooking framework. The warning can be dismissed. There is no signature or installer check, so these checks are not tamper detection.

## 3. Encryption

Every message between two people is encrypted twice, by two independent mechanisms.

### 3.1 Outer layer: DIDComm v2

1. The message is padded (section 4.5) and authenticated-encrypted from the sender's DID to the recipient's DID: ECDH-1PU+A256KW on X25519, content encryption A256CBC-HS512.
2. That envelope is encrypted again anonymously to the recipient, so the sender's key id is hidden: ECDH-ES+A256KW, content encryption XChaCha20-Poly1305.
3. The result is the attachment of a `routing/2.0/forward` that is anonymously encrypted to the mediator and names only the recipient DID.

This layer proves who sent a message and tells the mediator where to put it. It uses static keys, so on its own it has no forward secrecy. Messages are not signed: a recipient is convinced of the sender but holds no transferable proof. Every frame carries a creation and an expiry time, and a receiver refuses a frame outside its window.

### 3.2 Inner layer: the hybrid ratchet

The body of every peer message is ciphertext of a pairwise ratchet session between the two DIDs.

**Handshake (PQXDH without a signed prekey).** A session starts with three X25519 exchanges and one ML-KEM-768 encapsulation to a one-time key pair of the peer:

```
IKM  = 0xFF * 32 || DH1 || DH2 || DH3 || SS
info = "NYX-PQXDH-v2 X25519 ML-KEM-768 HKDF-SHA-256 OLM" || 0x00 || caps_A || caps_B
       || IK_A || IK_B || EK_A || OTK_B || SHA-256(KEK_B) || SHA-256(kem_ct)
OKM  = HKDF-SHA-256(salt = 0x00 * 32, IKM, info, 96)
```

`DH1 = X25519(IK_A, OTK_B)`, `DH2 = X25519(EK_A, IK_B)`, `DH3 = X25519(EK_A, OTK_B)` and `SS` is the ML-KEM-768 shared secret. The output gives a root key, a chain key and a key that seeds the post-quantum ratchet. An attacker has to break both X25519 and ML-KEM-768 to recover the session secret. There is no classical-only mode, so nothing can be downgraded.

**Double Ratchet.** The handshake seeds an Olm Double Ratchet: the vodozemac implementation, pinned at version 0.12.0, with its version 2 session configuration (a full 32-byte HMAC-SHA-256 on every message). Each message has its own key, deleted after use, and each change of direction mixes in a fresh X25519 exchange.

**Post-quantum ratchet.** Olm alone is classical after the handshake. Nyx therefore runs a second ratchet beside it, on ML-KEM-768 (libcrux-ml-kem, pinned at 0.0.12):

- One side sends a fresh ML-KEM-768 encapsulation key, the other answers with a ciphertext, the shared secret is mixed into a second root through HKDF-SHA-256, and the roles swap for the next epoch.
- Keys and ciphertexts are large, so they travel in 32-byte chunks attached to ordinary messages, with a Reed-Solomon erasure code over GF(2^8). A key is 38 chunks and a ciphertext 35, so lost or reordered messages do not stall the exchange.
- Every message is sealed with XChaCha20-Poly1305 under a key from the post-quantum chain before Olm encrypts it.
- An HMAC-SHA-256 tag, keyed from the same chain, covers the whole envelope, the Olm header and the handshake fields included.
- The envelope is version 3. Versions 1 and 2 are refused, so there is no downgrade to the classical ratchet.
- The limits equal Olm's: a gap of 2,000 messages, 40 skipped keys per chain, and the receive chains of the five previous epochs are kept.

### 3.3 What this gives

- **Confidentiality** as long as either chain is unknown to the attacker.
- **Harvest now, decrypt later.** Traffic recorded today is designed to stay closed to a later quantum computer, from the first message of a conversation.
- **Forward secrecy.** Whoever later obtains a device's keys, a DID's static key or a session's state cannot decrypt messages already sent in that session, whether recorded on the wire or taken from the mediator's queue.
- **Post-compromise security.** Someone who copies a session's state once and then loses access is locked out again after messages have crossed in both directions. The post-quantum ratchet is designed to give the same recovery against a quantum attacker, after about two exchanges.

### 3.4 What it does not give

- **The composition has had no outside review** and no proof covers it.
- **Authentication is classical.** Identity keys are X25519 and the directory signature is Ed25519. A quantum attacker able to break these in real time could impersonate a party. Recorded content stays protected.
- **Metadata is classical.** The outer DIDComm layers that carry the recipient DID are not post-quantum.
- **An active attacker who holds a leaked session state and stays in the path** is not covered.
- **A conversation in which only one side ever sends** does not advance the post-quantum ratchet. Its content stays under the handshake's protection.
- **Forward secrecy covers messages in transit and on the mediator.** It does not cover history stored on a phone, a backup, or an organisation's whistle archive.
- **A stolen DID key lets the thief send as that DID** from then on. It gives no access to earlier traffic.
- We have not verified the compiled output of the ML-KEM implementation for side channels.

### 3.5 First messages and session loss

Forward secrecy and post-compromise security apply in full after the first round trip. For a chat or a group the first round trip is the invitation and its acceptance, so no user content precedes it. For a whistle, a source can write before the organisation has answered; see section 9.4.

Ratchet state is never backed up. A restored phone has its conversations but no sessions. It announces itself to each contact, sessions are rebuilt, and each side resends what the other missed. The restored phone names the time of the newest message it holds from a peer, and that peer sends again every message of its own that is newer, whatever its delivery state, if it is under 30 days old, at most 500 per peer.

## 4. The mediator

The mediator relays ciphertext between accounts. It is the part of the system that sees the most metadata, so this section is exact about it. The mediator's source is not published; section 13 says what that means for these claims.

### 4.1 The path of a message

1. The app opens one WebSocket to the mediator. Release builds dial only the mediator's host, over TLS, and accept only a certificate chain that ends at one of the pinned roots. The mediator sends a random 16-byte challenge, and the app proves control of its account DID by echoing it in an authenticated-encrypted frame.
2. The app sends a forward: an envelope encrypted to the mediator that says "deliver the enclosed ciphertext to DID X". The mediator refuses a forward whose inner envelope names a sender.
3. The mediator looks up which account DID X belongs to and appends the ciphertext to that account's queue.
4. The recipient's app receives it over its own socket, decrypts, stores and acknowledges. The mediator deletes the entry on the acknowledgement.

### 4.2 What the mediator can see

- **The account behind each socket,** and the network address the socket comes from, unless the client connects over Tor (section 8).
- **Which DIDs belong to which account.** The apps tell it, so that it can route.
- **For each forward, as it happens:** the sending account (the forward arrives on that account's socket), the recipient DID and so the recipient account, the time, and the size class.
- **For a call:** that the calling account rings a callee DID, and when; and the size of each later call signal (section 6.3).
- **Patterns:** how often two accounts exchange frames, when a device is online, and that a burst of equal-sized forwards to several accounts looks like a group message.
- **Which DIDs are funded** for the current month and the one before (section 11).

The mediator is not told what kind of frame a forward carries. A text, a reaction, an edit, a delete request and a receipt are all padded ciphertext of the same shape. Clients do not negotiate capabilities with each other and send no frame-type hint to the mediator.

### 4.3 Account binding

The mediator keeps a table that binds each pairwise DID, group DID and invite DID to the account that receives on it. This is how it routes, and it is not hidden: **the mediator links your DIDs to your account.**

- A binding lives 90 days from the last time the app confirmed it.
- No table stores pairs of accounts. A queued message carries no sender, and no counter names a sender together with a recipient: each limit counts per sending account or per receiving queue.
- Per-account counters are named by an HMAC-SHA-256 of the account's queue name under a key that exists only in the mediator's memory, is drawn anew each UTC day and at every start, and is never written to disk, a replica or a backup. A copy of the stores therefore holds counters that name no account. They hold numbers, for at most 26 hours (48 hours for wake counters).
- While connected, the mediator sees the sending account and the recipient DID of every forward. A mediator that recorded this would learn who talks to whom.

Do not read this paper as claiming that the mediator cannot learn the contact graph. It stores no such graph, and it could build one from the traffic it relays.

### 4.4 What the mediator stores, and for how long

| Data | Kept |
|---|---|
| Undelivered messages (ciphertext, no sender) | Until acknowledged, and at most 35 days: the next publish to a queue removes entries older than 30 days, and the queue's key expires 35 days after the last publish to it or connect of its owner. A queue holds at most 10,000 entries and 64 MiB |
| Acknowledged messages | Deleted from the queue at the acknowledgement. A copy can remain in the on-disk log of the queue store for up to one hour: the log is rewritten hourly, and a stream node holds one entry. A snapshot of the queue store is kept off-host, encrypted, for the two newest copies only (about 12 hours) |
| Waiting call signals (ciphertext) on the call lane, each tagged with a hash of the per-direction call token | At most 24 hours, and at most 64 per callee. The tag names no account |
| DID-to-account bindings | 90 days after the app last confirmed them |
| Encrypted attachment blobs, with size, upload time and a keyed owner tag per blob | 30 days, or until deleted by the uploader |
| Push registration: push token or endpoint and a device push key, both sealed; the DID and the token are indexed only as keyed HMACs | Until replaced; purged after 90 days without refresh |
| Per-DID attributes: wake types and "callable" in clear, the DID's class sealed, a call verifier | Purged after 90 days without refresh |
| The highest device epoch per account | 90 days after the last authentication |
| A closed DID: a hash of it and its signed closing, with no account and no time written | For ever, so that the DID cannot be used again |
| Rate-limit and byte-budget counters of an account, named by a keyed hash under a key held in memory | Up to 26 hours. Counters of wakes: 48 hours |
| Address-quota counters, named by a hash of the client address under a key held in memory | Up to 26 hours |
| The ML-KEM public key of a pending invite, named by a keyed hash of its DID | 26 hours |
| Word-code and recognition slots: a 16-byte id and a fixed-size ciphertext | The slot's lifetime, 5 minutes to 7 days |
| Payment marks: keyed hashes of (month, kind, DID), and hashes of spent tokens | A mark: until 2 days after the end of the month following its own, at most 71 days. The hash of a spent token: until 2 days after the end of its month, at most 40 days |
| Wake log (Maximum level): a public list of pseudorandom 8-byte tags; the daily tag counter of a mailbox | The log serves 7 days and keeps 8; the counter 26 hours |
| Link from a TURN username to an account | For the life of the credential, 10 minutes. The relay keeps no log |
| Client network address | Not stored. A hash under a random key is held for upload and TURN quotas for at most 26 hours. The key exists only in the mediator's memory, changes daily and at every start, and is never written to disk, a replica or a backup |
| Backups of the database: DID bindings, push registrations, per-DID attributes, call verifiers, wake keys | Encrypted, every 6 hours; 28 copies are kept off-host, about 7 days. A record deleted from the database leaves the backups after 7 days |

Queue names are `HMAC-SHA-256` of the account DID under a key derived from the server's secret, so a copy of the queue store alone names no DID.

No record in this table names two accounts, and a copy of the stores cannot tie a counter to an account.

**Live view.** The design removes records, not what the mediator sees while it runs. A mediator that is malicious while running sees which account sends to which DID, when, and how much.

**Logging.** The mediator writes an identifier only as a short keyed tag. No build logs a full DID, queue name, address or message body at any level, and release binaries are compiled without trace logging. The reverse proxy in front of the mediator keeps no access log.

These are properties of the mediator as we operate it. The clients cannot enforce them. A mediator that was modified or compelled to do so could record the metadata of section 4.2 from then on. It could not read content, and it could not read past traffic it had recorded, because it never holds a message key.

### 4.5 Padding

**Messages.** Before encryption, every message is padded to a fixed ladder: 2,048, 4,096, 16,384 or 65,536 bytes, then steps of 32,768 bytes. A message to a peer is at least 4,096 bytes; a control frame to the mediator is at least 2,048. The mediator refuses a frame with a proven sender whose plaintext is off the ladder. The outer forward is not padded: its size is the padded size plus an overhead that depends on the lengths of the DIDs.

**Attachments** are padded to size classes as well (section 6.2), and the mediator grants an upload only at a class.

Padding hides exact lengths. It does not hide the fact, the time or the rough size of a message.

### 4.6 Receipts and automatic frames

Nyx has no read receipts, typing indicators or online status. It has delivery receipts, and they are the one frame the app would otherwise send by itself, at a moment that marks when a message arrived.

- **A delivery receipt never travels alone.** The app holds it and sends it right behind the user's next frame to that contact, once the mediator has acknowledged that frame. A receipt the user's silence never releases is dropped at lock or when the process ends.
- In a whistle thread, a receipt is held for a random 2 to 8 seconds and batched instead.
- **Profile and group-info updates are held the same way.** A new name or picture, a group's new name or picture, and the profile sent after a contact is unblocked wait in the app's durable outbox, with no time limit, until another frame to the same DID has been acknowledged. They then go out behind that frame, so the mediator does not wake a phone for a change no person sent. A contact to whom the user never sends another frame keeps the old name or picture.
- **Setup frames leave on their own and can wake a phone:** `init` (failed, new and restored) and `hello`; history resends; the first profile sent to a new contact; the group information sent to a new member; rosters and their relays, removals, leaves and invite answers; `contact-confirm` and `contact-merge`; and `did-rebind`. A `did-rebind` never rides behind another frame, because that would link a mailbox to the main account. Frames a person's own action produces (a message, reaction, edit, deletion, pin, timer change or chat deletion) also leave at once. A list of linked devices leaves on its own only in the three cases of section 15.2, and for a device said to be lost or stolen.
- **A restored `init` is paced.** It repeats for a pair with no session every 10 minutes while the pair is younger than 24 hours, and every 7 days after that.

### 4.7 What a malicious mediator could do

Drop, delay, reorder or replay ciphertext; refuse service; withhold or keep attachment blobs; record which account sends to which DID; link accounts to network addresses. It cannot forge a message from a contact, read one, or substitute the keys of an invite without the fingerprint check failing (section 5.1). Replayed messages are refused by the ratchet and by message-id deduplication.

### 4.8 Servers

The mediator, its database, its queue store, the blob store, the TURN relay, the token issuer and the organisation gateway run on servers we rent from Hetzner: two data nodes, one in Germany and one in Finland, and a third node in Germany that holds no user data and only votes.

- Postgres runs under Patroni with etcd, with synchronous replication, so a committed write is on both data nodes. The queue store has a replica, and attachment blobs are mirrored every 15 seconds.
- Group calls run through a media server on a further node of its own, which holds no database and no message.
- Only the leading node runs the services. If it fails, the other node takes over automatically; measured, that is about 50 seconds. A planned switchover costs about 20 seconds. Clients reconnect by themselves.
- The onion service has the same address on both nodes.
- Backups are encrypted before they leave the node and copied off-host every 6 hours. Twenty-eight copies are kept off-host, about 7 days. Only the two newest copies hold a snapshot of the queue store.

This is not a statement of availability. No service level is promised.

### 4.9 Deleting an account

The app deletes an account from Settings, after a confirmation and the PIN. It sends the mediator `account-close` frames over the main socket: pages of up to 64 of the account's receive DIDs, then a last page. The mediator already holds the binding of each DID to the account, so the frame tells it nothing it did not know. When the last page is acknowledged, the app erases everything on the phone. If the mediator cannot be reached, nothing is erased unless the user chooses to erase the phone only.

**Deleted at once on the mediator:** the bindings of the listed DIDs and of the account; the waiting messages and call signals; the one-time slots and invite keys; every push registration; the per-DID attributes, wake types and call verifiers among them; and the device epoch.

**Not deleted, and lapsing by themselves:**

- Uploaded attachments, 30 days after upload. A blob's owner tag is per blob, so the mediator cannot list an account's blobs.
- Mailboxes (Maximum level) and whistle accounts, 90 days after last use. Each is an account of its own. Closing them in the same pass would let the mediator tie them to the main account, so the phone wipes them locally and they expire. A whistle already sent stays with the organisation until it is erased in the thread or the organisation's retention ends.
- Payment marks, 2 days after the end of the month following their own, at most 71 days after they were set. Counters, within 48 hours.
- Backups of the mediator's database, 7 days. The token issuer's records, 12 months after the paid-through date (section 11.3).
- A subscription. It is cancelled in the store.

**Not recorded:** no log line, no tombstone and no counter says that an account was deleted. The only thing the mediator keeps about a closed address is the record of section 15.5, which deleting an account does not make. Direct contacts are not told. Below the Maximum level, each group you administer is first handed to another member (section 6.1), and its members see that you left. A forward to a deleted DID is answered `gone`, as for a contact who deleted a chat, and messages already sent stay on contacts' phones.

## 5. Contact setup

### 5.1 QR code

A contact code carries a fresh pairwise DID made for that code, a display name, a random nonce and the public half of a ratchet bundle: an X25519 identity key, a one-time key, and `kh`, the SHA-256 fingerprint of an ML-KEM-768 key. The QR code is drawn at error-correction level L, which keeps it sparse enough to scan quickly.

The ML-KEM public key is 1,184 bytes, too large for a QR code. The inviter stores it at the mediator under the code's DID, where it is kept for 26 hours. The scanner fetches it and refuses any key that does not hash to `kh`, so the mediator cannot substitute it. The mediator learns that a public key was stored for one of an account's DIDs and that another account asked for it.

The scanner makes a fresh pairwise DID of its own and sends an invitation; the acceptance completes the first round trip of the ratchet.

**Recognising an existing contact.** A code also publishes, at the mediator, a sealed set of short recognition tags. Each tag is an HMAC under a secret that only the two ends of one existing chat hold. A scanner that already has a chat with the code's owner finds its tag and can offer to merge the two chats instead of creating a duplicate. Anyone who has read the code can open the set; it means something only to a reader who already shares a chat with the owner. The mediator sees a 16-byte id and a fixed-size ciphertext.

### 5.2 One-time word code

A word code is the same invite in a form that can be read aloud: eight words, or 18 letters.

- The code is 80 bits plus an 8-bit check, shown as eight 11-bit words of the BIP-39 English word list, or as 18 Crockford base32 characters.
- The invite payload, with the ML-KEM key itself, is padded to 3,072 bytes. The code is a commitment to it: `Argon2id(SHA-256("nyx-code/1 commit" || payload), m = 64 MiB, t = 3, p = 1)`, cut to 10 bytes.
- A second Argon2id run over the code gives a slot id and an AES-256-GCM key. The sealed payload, 3,100 bytes, waits in a one-time slot at the mediator.
- The requester types the code, takes the slot, opens the payload and checks the commitment before using any field.
- A slot is taken once. The first requester wins; any other claim gets the same answer as a slot that never existed.
- The owner sees one request, with the requester's display name and an optional short note, and accepts or declines. A decline sends nothing.

The mediator sees a 16-byte id that is a memory-hard hash of the code, and a fixed-size ciphertext that opens only with the code. It can neither read a slot nor guess one.

### 5.3 Invite links

An invite link is an `https` link whose fragment is the QR payload. The fragment is never sent to the host that serves the link's landing page, so that host never sees an invite. An invite link is only as trustworthy as the channel it was sent over. Verify such a contact afterwards.

### 5.4 Verification

To confirm that nobody sits between two contacts, the apps derive a **security code** from the two pairwise DIDs of the chat:

```
fp(did) = SHA-256("NyxContact/v1" || 0x00 || did)
```

The code is 60 digits: the first 30 bytes of each fingerprint, as six groups of five digits each, the lower fingerprint first. The two halves are kept apart on purpose; one hash over the pair would let a man in the middle search for a collision in about 2^50 work.

A contact is marked verified, with one small mark, by any of four routes:

- the first contact was made by scanning a code shown on a screen, in person;
- a later in-person scan of the contact's code, answered with a proof inside the chat;
- a verification link opened from an outside channel;
- comparing the 60 digits.

**Limit.** Verification binds the two DIDs, whose strings embed their keys. It does not bind the ratchet identity key, which changes on every restore. Continuity after verification rests on authenticated encryption from the verified DID.

## 6. Groups, attachments and calls

### 6.1 Groups

A group has no group key and no server-side existence. Each member joins with a fresh group DID, and every pair of members has its own ratchet session. A message to the group is encrypted separately for each member and sent as that many forwards.

- A group has the same per-message protection as a 1:1 chat, pair by pair.
- A removed member cannot read later messages: nobody encrypts to it any more.
- The mediator is not told about groups. It can infer one from fan-out traffic.
- A group has one administrator, at first its creator. The apps accept a removal, a rename and a new picture only from the administrator.
- An administrator who leaves names the member who takes over, in the message that says they left. Deleting an account below the Maximum level does the same for each group it administers, and members see an ordinary leave. At the Maximum level a deletion hands nothing over.
- Membership changes are messages between members. There is no cryptographic transcript that all members agree on, so a malicious member could tell different members different things.
- A group holds at most 100 members.
- A member that runs on several devices (section 15) is still one member. Each message is encrypted separately for each of that member's devices, so a group of 100 members with five devices each costs up to 500 forwards per message.

### 6.2 Attachments

A file is encrypted on the device with a fresh random 32-byte key, in the `nyx-blob-1` format:

```
object = header (72 bytes) || c_0 || c_1 || ...
header = "NYXB" || 0x01 || 0x10 || 00 00 || salt (32) || commitment (32)
K_enc      = HKDF-SHA-256(salt, K, info = "nyx-blob-1/enc")
commitment = HKDF-SHA-256(salt, K, info = "nyx-blob-1/commit")
c_i = AES-256-GCM(K_enc, nonce = 00 00 00 || final flag || u64(i), aad = header, chunk_i)
```

- Chunks are 64 KiB. The final-chunk flag makes truncation, extension and reordering fail authentication.
- The key commitment is checked before any chunk is opened, so one object and one key open to at most one plaintext.
- The key, a SHA-256 digest of the ciphertext, the sizes, and the file's name and type travel to the recipient inside a ratchet message.
- Thumbnails and voice-note waveforms are small and travel inside the message, not in the blob store.

**Size classes.** The content is padded before encryption: 64 KiB at least, then four classes per doubling (1.25, 1.5, 1.75 and 2 times a power of two), up to 100 MiB. The mediator grants an upload only at one of the 44 resulting sizes.

**Copies at the Maximum level.** At Maximum, copies of one file sent to several chats are padded to sizes drawn at random and uploaded one after another, but someone who watches several mailboxes can still suspect they belong together. Each copy takes the size class of the file or one of the two above it. This does not hide a very large file: its copies stay close to one another in size, few accounts upload anything that big, and a file near the 100 MiB limit has fewer classes to draw from, or none.

**Transfer.** The app asks the mediator for a grant and uploads or downloads through the mediator's own relay, with a random handle and a bearer token that are never the blob id. The mediator stores an opaque object and learns its size class, when it was uploaded and which account uploaded it. Only the uploading account can delete a blob. Blobs are deleted after 30 days.

**Link previews** are off by default. Nothing is fetched until the user turns them on, and never in a whistle.

### 6.3 Calls

Calls are voice or video, over WebRTC, between two contacts or in a group. Whistle DIDs and organisation accounts can neither call nor be called. The paragraphs before "Group calls" below are about calls between two contacts.

**Media.** Audio and video are encrypted end to end with DTLS-SRTP. The DTLS fingerprints travel in signalling messages that are authenticated-encrypted between the two contacts' pairwise DIDs, so a relay or the mediator cannot place itself in the middle without the fingerprints failing to match.

**Always relayed.** All media goes through a TURN relay that we operate. The apps set relay-only transport themselves and refuse a server grant that says otherwise. The two parties never learn each other's network address.

**Signalling.** Call messages are DIDComm messages between the two pairwise DIDs, carried in a `call-relay` frame on a separate fast lane of the mediator. The mediator never opens them.

**Who may ring.** A phone must not ring for a stranger who learned a DID, and the mediator should not learn which contact is calling. Both contacts derive a ring token from the static X25519 secret their two pairwise DIDs share:

```
token    = HKDF-SHA-256(ikm = shared secret, salt = "navia/call-token/1",
                        info = callee DID || 0x00 || caller DID)
verifier = SHA-256("navia/call-verifier/1" || token)
```

The callee gives the mediator the verifier. The caller presents the token. The mediator rings only when the hash matches, and no caller DID travels in the frame. Blocking a contact clears the verifier.

**What the mediator sees.** That an account sent a ring to a callee DID, and when; it resolves the callee DID to its account as for any forward. Each later signal of the call is charged to the sender's forward byte budget, like a forward. A signal waits on the call lane for at most 24 hours, tagged with a hash of the per-direction ring token, which names no account. The mediator keeps no window or counter that names two accounts. It also mints the TURN credentials. A credential's username is an expiry time and a keyed daily tag, never a DID.

**What the TURN relay sees.** Both parties' network addresses, that the two are connected through it, when, for how long and how much data. It sees encrypted media only.

**Limits.**

- **Call signalling has no forward secrecy.** It uses the DIDComm layer only, not the ratchet. A later compromise of a DID's static key opens recorded signalling. The media keys are ephemeral, so recorded media stays closed to that attacker.
- Signalling and the DTLS key exchange are classical. A call is not protected against a later quantum computer.
- The ring token is static per pair and direction. Whoever holds it, the contact or someone who took it from the contact's device, can make the callee's phone ring until the callee blocks the contact. A holder gains a ring, not a call: the offer inside is sealed to the callee's keys.
- The mediator and the TURN relay are run by the same operator. Together they can link an account to a network address, and to the peer's address, for the duration of a call.
- A person with linked devices (section 15) rings on every device that can take the call. The first to answer wins and the others stop ringing without logging a missed call.
- A decline is not told to the caller or to a group. The server that carries the connection may still infer it from when the phone goes offline.
- With Tor on, call signalling stays on Tor, but the media leaves from the phone's own address to the relay. The apps warn on both sides before such a call connects. Your contact never sees your address; the relay does.

**Group calls.** A group call takes up to 50 participants and runs through a media server that we operate, which forwards each participant's encrypted stream to the others.

- Each participant encrypts its media frames with its own random key and sends that key to the others inside the ratchet session of each pair. The media server never holds a key, a DID, a name or a group identifier. When someone leaves or is removed, the others change their keys.
- All media goes through a relay in front of the media server. The other participants learn no network address; the server side sees every participant's.
- The mediator sees which account opens a room, the group message that announces the call, and how many are in the room when someone asks. Joining is a request without an account. At the Standard level it comes from the address of your connection, so the operator can tell who joined. At Medium and Maximum it goes over Tor, and the media leaves from the phone's own address after a warning.
- A phone rings for a group of at most eight members; in a larger one the call arrives like a message. A muted or hidden group does not ring, and the mediator sees that the address takes no rings.

**Limits of group calls.** A participant who conspires with the media server can forge another participant's sound or picture, since every receiver holds the sender's key. A removed member who kept the room's secret can take a seat and see the shape of the traffic until the room lapses, at most 12 hours, but gets no new key.

## 7. Push

A phone that is not connected has to be woken. Nyx uses a push service for that and for nothing else.

### 7.1 What a wake contains

Every wake carries the same two members: a version and 46 bytes of `nonce || AES-256-GCM ciphertext || tag`, sealed under a 32-byte key that the app generated for this registration, with the associated data `nyx-push/1`. The plaintext is a format byte, one byte of kinds and 16 bytes of padding. The kinds are chat, connection request and call. A wake carries no sender, no recipient DID, no conversation, no text and no count.

The woken app decrypts the kind, posts a generic notification and does nothing else. On Android it opens neither the database nor navia and does not dial; the messages stay on the mediator until the user enters the PIN.

### 7.2 When the mediator wakes

- Only for a DID whose owner asked for wakes, and never for an organisation account.
- At once if the recipient is offline. If it is online, only when the delivery is still unacknowledged 10 to 20 seconds later.
- One wake per kind in any 30 minutes while the account is offline, at most 48 a day per account, and at most 3 a day for a pending invite's DID.
- A muted chat is advertised with no wake types. A mute for a limited time is not advertised, because that would let the mediator tell chats apart.

The mediator does not know what a forward contains, so any frame to a DID that accepts wakes can wake it, and the notification says "New message" whatever the frame was. This is why profile and group-info updates ride behind other frames, and why the setup frames listed in section 4.6 are the only automatic ones that leave alone.

### 7.3 Transports

- **Firebase Cloud Messaging (Android).** A data message, never a notification block, so Google never sees display text. Google sees the push token, the time, the priority, the lifetime, the collapse key and an opaque payload of constant size. It cannot tell a chat wake from a connection wake. It can tell a call from a message: a ring is sent with high priority and a lifetime of 30 seconds, a message wake with normal priority and a lifetime of 7 days.
- **UnifiedPush (Android).** The user's own push app delivers the wake. The mediator encrypts it again with WebPush encryption (RFC 8291, `aes128gcm`) and signs a VAPID header (RFC 8292). The push app's server sees the phone's address, that it uses Nyx and when it is woken. The mediator learns which push server is used. Nyx never picks an installed push app by itself; it asks once, and remembers the approved app by the SHA-256 of its signing certificate.
- **APNs (iOS).** The same sealed payload travels in an alert whose visible text is the neutral "New message", which the app's notification extension replaces on the device. Calls use a VoIP push.

### 7.4 Push by privacy level

| Level | Wake |
|---|---|
| Standard | Google's push where Play services exist; otherwise a UnifiedPush app the user approved |
| Medium (Tor) | A UnifiedPush app where one is installed and approved; otherwise Google's push |
| Maximum | No push service at all. The closed app is woken through the wake log (section 8.3) |

A linked desktop has no push: nothing wakes it while it is closed.

**Push stays outside Tor.** At the Medium level a wake still reaches the phone from Google or a push server over the phone's normal connection. The push provider can link the push token to the device and to the platform account. It learns nothing about who sent a message.

## 8. Tor and the privacy levels

The apps embed a Tor client: Arti, pinned at 0.48.0. Nyx connects to Tor directly and switches to a Snowflake or webtunnel bridge by itself when Tor is blocked. obfs4 is not included.

The app has one stored privacy setting with three levels, chosen during onboarding. Nothing dials until a level is chosen.

### 8.1 Standard

A direct TLS connection to the mediator. The mediator sees the device's network address while it is connected. Whistles use Tor at every level.

### 8.2 Medium: Tor for all chats

The main connection to the mediator and all attachment transfers go to the mediator's onion service.

- The app does not fall back to a direct connection if Tor fails. Messages wait.
- A new account pays a proof of work when it first connects through the onion service, since no address is there to rate-limit.
- The onion listener reads no peer address and no forwarded-for header, and logs neither.

The mediator no longer sees the device's network address. **It still sees the account** and everything else in section 4.2. Push still uses Google or a push app (section 7.4), and the media of a call, one-to-one or group, still leaves from the phone's own address (section 6.3).

### 8.3 Maximum: a mailbox per contact

At the Maximum level, the mediator is no longer told which DIDs belong to one account.

- **Every new contact and group gets a mailbox:** a DID that is a mediator account of its own. It authenticates only on the onion listener, on its own socket and its own Tor circuit. Two mailboxes never share a socket, a circuit or a frame.
- A mailbox is created with its own proof of work, counted apart from whistles and main accounts.
- A send that cannot use its mailbox link waits. It never falls back to the main socket.
- **No push.** A mailbox registers a 32-byte wake key and no token. When something waits for it, the mediator appends one 8-byte tag to a public daily log:

```
tag = HMAC-SHA-256(wake key, "nyx-wake-tag/1" || u32(day) || u8(n))[0..8],  n in 0..47
```

- The log serves 7 days of tags. It is read over Tor, without authentication, and every reader downloads every entry. Each tag is a fresh pseudorandom value: a reader without the key cannot tell which mailbox an entry is for, nor follow one mailbox across entries or days. The mediator holds each mailbox's tag key, so its operator can count a mailbox's wakes; the log names no sender. The app recomputes its own tags and dials only the mailboxes that were hit.
- The closed app can keep the log's stream open through an optional foreground service. That path opens no database and no key.
- A mailbox that is no longer needed is closed by its own request, at a delayed and spread-out time, and its queue, binding and slots are deleted.
- Calls work between mailboxes: a mailbox sets its call verifier on its own link, and a ring is a wake-log entry with the same shape as any other.

**What remains visible at Maximum.** The mediator sees each mailbox as an account that connects from Tor, with its own traffic. What links one user's mailboxes is nothing stored. A mediator that watched closely could still correlate mailboxes that connect at the same moments, or a mailbox link that opens right after a wake-log entry. The app spreads its dials by a random few seconds and closes idle links; it sends no cover traffic. The level gives every new contact and group a mailbox. A chat that already existed keeps its ordinary DID until it is moved onto a mailbox. Linked devices at this level are described in section 15.3.

## 9. Whistles

A whistle is an anonymous conversation between a source and an organisation, such as a newsroom, an NGO or a public body, that is listed in the app. The organisation's operators answer in a browser. The design goal is that neither the organisation, nor the gateway that serves it, nor the mediator can link a whistle to the source's Nyx account, device or network address.

### 9.1 The signed directory

The list of organisations is a document signed with an Ed25519 key over its RFC 8785 canonical form.

- The signing key is stored encrypted, decrypted only to make a signature, and used on an operator's workstation by a scheduled job. It never touches a server. Only the standby key is kept offline. The mediator serves the document and cannot alter it or add an organisation.
- The public keys are compiled into the apps: one production key and one standby. A release build accepts no other. A document with an unknown key id, another algorithm or a bad signature is refused whole.
- A document carries a version and an expiry: 30 days after signing by default, 45 at most. The apps refuse an expired or rolled-back document, and they re-fetch and re-verify an organisation's entry before a whistle is opened.
- The apps fetch the directory, the entry and the logos through Tor from the mediator's onion service. There is no server-side search, so the mediator does not learn which organisation a device looks at until a whistle is opened.

The directory signature is the root of trust for "this DID is that organisation". Whoever controls the signing key controls that mapping.

### 9.2 The source

For each whistle the app creates a new DID that is its own mediator account. This account:

- connects only through Tor, to the mediator's onion service, on a circuit of its own, at every privacy level;
- never shares a socket, a circuit or a stored record with the user's main account;
- has no push registration and does no background work; the app polls when it is opened. At every return the main account connects first, and the first whistle's poll follows 5 to 45 s later, each further one after another random wait;
- pays a proof of work at login instead of presenting any identity: a counter such that `SHA-256("nyx-pow-1" || challenge || DID || counter)` has enough leading zero bits, with a higher price for a new account than for a known one;
- can forward only to organisations;
- never pays and never sees the payment feature.

The opening message contains the organisation's id, a random nonce and the protocol version, and nothing else. It carries no text, because the gateway itself answers it.

The mediator keeps, for a whistle account: the DID binding, the week the account was created, its queue and its rate-limit counters. It keeps no device epoch, no push or presence record and no network address. The account is removed 90 days after its last use.

### 9.3 The organisation and its vault

The organisation answers from a thread DID that is made for one whistle. Its keys are generated in an operator's browser. Frames for a thread are decrypted in the browser by the same navia code as in the apps, compiled to WebAssembly.

- **Sign-in is a passkey and nothing else.** The passkey's PRF output, evaluated in the browser, derives the key that opens the seat's operator key (`HKDF-SHA-256`, then AES-256-GCM). The gateway never receives the PRF output.
- **The vault.** An organisation vault key is held by Leads only, sealed to each Lead's operator key. Each thread has its own vault key and content key. Messages, notes, attachment keys, the thread DID's secrets and the thread's ratchet state are stored only sealed under those keys.
- **Roles are enforced by keys.** A Lead can open every thread. A Handler can open the threads a Lead wrapped for it. An Admin manages seats and settings and holds no case key.

The claim is narrow: the gateway stores nothing that opens a whistle, a note or an attachment, and holds no key to one. A copy of its database together with its server secret opens none of them.

The gateway does see metadata: that a thread exists, its DIDs, timings, counts and sizes, which operator handled what, and the address and user agent of an operator's browser.

### 9.4 Limits specific to whistles

- **The browser trusts the gateway for its code.** The web app is served by the gateway. A gateway that served modified code could capture an operator's keys at sign-in and everything the seat opens afterwards. Integrity pins make a changed module detectable to someone who looks; they do not prevent it.
- **A compromised gateway can answer a new whistle as the organisation.** It holds the key of the organisation's public entry point and could answer a new whistle with a thread DID whose keys it holds. A source cannot tell. It cannot read existing threads this way.
- **The organisation's archive is not forward secret.** The organisation keeps the conversation, sealed under its vault keys. An operator with access, or anyone who compromises one, reads the archive whatever the ratchet did.
- **Vault rollback.** Vault seals are bound to an epoch that rises on rotation. A browser that never saw the newer epoch cannot detect a gateway that presents an older one.
- **First messages.** Messages a source writes before the organisation's first reply are sent in the handshake flight. Their forward secrecy depends on the organisation's side having deleted the one-time keys they were sent to, which happens when a browser first processes the thread.
- **The mediator does not restrict which organisation account may forward to a whistle DID.** Binding a whistle DID to one organisation would make the mediator store which organisation a source wrote to. The app accepts a frame only when it authenticates as the thread's DID.
- **The stricter send limits of the onion listener apply to whistle accounts only.** A main account that connects through Tor is held to its ordinary per-account budgets.
- **The source's anonymity rests on Tor** and on what the source writes. Nyx removes nothing from the text of a message. Images are re-encoded before sending, and video and voice notes lose their container metadata (timestamps are zeroed and no `udta` or `meta` boxes remain). Items sent as files keep their metadata.
- **Timing.** The mediator could notice that a whistle account's connection opens shortly after a main account's goes quiet. Nothing stored links the two, but an observer of both could correlate over time.
- **Proof of work is not an identity.** SHA-256 proof of work does not stop an attacker with a GPU. It puts a price on creating accounts, and the per-account limits bound the rest.
- **Deletion and legal hold.** A source can ask for a thread to be erased, and the organisation's retention period deletes threads. A legal hold placed by a Lead stops both. It does not stop the deletion of every thread, held ones included, when the organisation's subscription has lapsed and stays unpaid past its deadline.
- **Not yet field-tested.** Whistles over Tor have not yet been exercised on a public network end to end.

## 10. Backup and device transfer

### 10.1 Backup

A backup is a file the user saves where they choose. Nyx's servers never receive a backup or a recovery phrase.

- **Recovery phrase.** Twelve words of the BIP-39 English list: 128 random bits plus a 4-bit checksum, generated by the app for each backup file after a PIN step-up, shown once and not stored.
- **Key.** The words, lowercase and joined by single spaces, go through Argon2id (128 MiB, 3 passes, 1 lane; 64 MiB when written on a low-memory Android phone) into the archive key.
- **Encryption.** AES-256-GCM in a streaming mode with HKDF-derived segment keys (Tink's AES-GCM-HKDF streaming), in 1 MiB segments, with the archive header as associated data.
- The same phrase opens the same archive on Android and iOS.

A backup contains contacts, DIDs and their keys, and message history. It never contains ratchet sessions, the key vault, whistles, the hidden-chat code, call history, push keys or subscription tokens.

### 10.2 Device transfer

The old phone shows a QR code. The new phone scans it and the two connect directly over the local network (private address ranges only), never through a server.

```
proof = HMAC-SHA-256(psk from the QR code, transcript)
K     = HKDF-SHA-256(X25519(own private, peer public), salt = session id,
                     info = "nyx-transfer-v1" || SHA-256(transcript))
SAS   = six digits from HKDF-SHA-256(K, info = "sas")
```

Both phones display the six digits and the user compares them before the transfer proceeds. The old phone then sends a confirmation tag derived from `K`, so a man in the middle, who would hold a different `K` on each side, ends the transfer on the new phone as well. The archive moves under a key derived from `K`. The old phone retires only after the new phone has proved that the import was committed.

### 10.3 After a restore

The vault is device-bound and never in a backup, so a restored phone has no duress PIN and no hidden-chat code until they are set again. Sessions with all contacts are rebuilt (section 3.5), and the restored device supersedes the old one at the mediator (section 2.1).

A chat can move to a new address after a backup was made. A phone restored from that backup speaks from the old address, and the contact's app takes the chat back to it by itself. It says that the contact is on a new device and clears the verification, so compare the security code again. What proves the sender is the key of the old address, which is on the contact's phone and in backups from before the move. Whoever opens such a backup can take the chat back, exactly as with a chat that never moved. Messages sent between the backup and the restore are not sent again in such a chat.

## 11. Payments

Nyx is a paid service. The design goal is that paying does not link a payment identity to a Nyx account.

### 11.1 Blind tokens

- The issuer blind-signs batches of 1,024 tokens per credential per calendar month. A credential gets up to three distinct batches a month, so that a reinstall that lost its tokens can ask again. A token is an RFC 9578 token of type `0x0002` (publicly verifiable, blind RSA-2048) on RFC 9474 `RSABSSA-SHA384-PSS-Deterministic`.
- The issuer signs blinded messages. It never sees a token, so it cannot tell which token is spent where.
- Every request asks for exactly one batch with one fixed challenge. A token carries nothing but its month.
- The issuer has one key per month. The list of keys is a document signed with the directory key (section 9.1), and the apps and the mediator accept a token only under a key in that document. Neither a compromised issuer nor a compromised mediator can hand one user a key of its own to tell them apart.

### 11.2 Spending a token

The app spends a token at the mediator to put a **mark** on one DID for the month. While a DID carries a mark, anyone who knows it may forward to it; a second kind of mark allows rings. The first kind also counts through the following month, so a chat does not stop on the 1st before the app has renewed its mark; the second counts in its own month only.

- The mediator holds public keys only. It verifies an ordinary RSA-PSS signature and cannot mint.
- A mark is a keyed hash of the month, the kind and the DID. A spent token is kept as a hash. The store holds no DID, no account and no token, and no record of who paid.
- Who funds which DID is the client's rule. A subscriber's app funds the contact's DID and its own, so that the contact can answer. An account without a subscription can therefore receive, and reply to subscribers.
- A call signal that is not a ring passes when the callee's DID holds an `in` or a `ring` mark. The mediator keeps no window between two accounts. Before an offer, the caller funds an `in` mark on its own DID, so that the callee's answer reaches it and a free account can answer a call it was rung with. Where payment is enforced, a caller that cannot fund that mark fails before the phone rings.
- Whistle sources and organisation accounts are never asked for a mark.

### 11.3 Getting tokens

The app reaches the issuer through Tor first, then through bridges, then over the plain network. It presents one of three credentials:

- **An activation code.** The buyer's page makes a 128-bit code. Only its SHA-256 goes to the payment processor (Polar) as a reference on the checkout, and the issuer credits that hash when the processor reports the payment. The issuer reads no e-mail, name, address or customer id from the processor's events. The open checkout route asks for a proof of work first: a nonce such that `SHA-256("nyx-voucher-pow/1" || hash || nonce)` has 22 leading zero bits by default.
- **A Google Play purchase token** or **an App Store signed transaction.** The issuer asks the store what the purchase is worth at every issuance. The apps give no account or profile id to the billing flow.

**Family plan.** A family subscription costs 39.99 euros a year and covers the payer and up to four members. The payer's app makes up to four member codes and registers their hashes with the issuer. A member code is a code credential that follows the payer's paid-through date. A family is issued at most five credentials a month, so replacing codes mints no more tokens.

**What the issuer stores.** The SHA-256 of each credential, its kind, its paid-through date, the date of its last check with the store and a revoked flag; for each month issued, a hash of the request; and, for an activation code, the processor's order id next to the code hash, kept so that a refund can revoke the code. It also keeps the processor's event ids, to ignore a repeated event. It deletes a credential with its records 12 months after its paid-through date, and the request hashes and event ids older than 12 months. A family member code goes with its parent.

The issuer logs no credential, hash or address, and has no column for a DID or an address.

### 11.4 What each party learns

| Party | Learns | Does not learn |
|---|---|---|
| Payment processor or app store | Who paid, by their own records | Which Nyx account it funds |
| Issuer | A hash of the credential, its kind, its paid-through date, which months were issued | A DID, a network address, how many tokens are spent or on what |
| Mediator | That an account presented valid tokens for some DIDs, and which DIDs are funded this month | Which purchase, store account or code paid |

### 11.5 Limits and status

- **Timing.** A store's record says when a purchase happened, and the mediator sees when an account first funds a DID. With few subscribers, whoever holds both could match a first purchase by time.
- **The mediator sees which account funds a DID,** so it can infer that the account holds tokens. Nothing links that to a purchase and nothing of it is stored.
- **Tokens are bearer instruments.** A modified client can fund any DID. The batch size and the cap of three batches a credential a month bound sharing, not secrecy.
- If Tor is blocked and the plain network is used, the issuer's network sees the device's address for that request. The issuer does not log it.
- The blind-signature library has no published audit. It is checked against the RFC 9474 and RFC 9578 test vectors.
- **Status.** The purchase flows for Google Play and the App Store are built in both apps. They have not yet been run against a real store. Payment enforcement is switched on in production: the mediator refuses unfunded traffic.

## 12. Limits and known issues

In one place, the things Nyx does not do, does not yet have, or does by design in a way a reader should know.

**Review**

1. No independent audit of any part. The hybrid ratchet composition is unreviewed. Internal reviews are not an audit.
2. The mediator, the gateway and the issuer are closed source. Their retention and logging behaviour is an operator promise that cannot be checked from outside.

**Metadata and traffic analysis**

3. The mediator links DIDs to accounts and, while you are connected, sees which account sends to which DID, when, and in which size class. It stores no contact graph and could build one from traffic.
4. No cover traffic, no paced sending and no random delay on messages. Padding hides exact sizes only. An observer of the network or of the mediator can still do traffic analysis.
5. Tor hides the network address from the mediator, not the account. Only the Maximum level separates contacts into mailboxes, and timing can still correlate them.
6. Push wakes go through Google or Apple unless UnifiedPush or the Maximum level is used. The provider sees wake times and can tell a call from a message.

**Cryptography**

7. No post-quantum authentication. No post-quantum protection for metadata, call signalling or call media.
8. Forward secrecy does not cover data at rest: the phone's history, a backup, or an organisation's whistle archive.
9. Call signalling has no forward secrecy. The ring token is static and replayable until the callee blocks the contact.
10. A conversation where only one side sends does not advance the post-quantum ratchet.
11. Contact verification binds the two DIDs, not the ratchet identity key.
12. Group membership is not cryptographically agreed between members.

**Calls**

13. The TURN relay and the group-call media server's side see the participants' network addresses. With Tor on, call media still leaves from the phone's own address. In a group call, a participant who conspires with the media server can forge another's media.

**Device**

14. A compromised or unlocked device is outside what the app can protect. Code running as the app can use the hardware key and try every PIN in hours.
15. Biometric unlock skips the duress PIN.
16. The integrity checks only warn. There is no tamper detection.
17. iOS cannot block screenshots. On Android the user can turn screen protection off; the PIN pad and view-once media stay protected.

**Cooperative features**

18. Disappearing messages, view-once, edit and delete for everyone are requests that Nyx apps honour. A modified client can ignore them, and nothing stops someone photographing a screen.
19. Disappearing-message timers run on the device's wall clock. There is no trusted time source; a phone with a wrong clock deletes early or late.
20. Deleting a 1:1 chat for everyone asks the other phone to delete its whole copy of the conversation, and a Nyx app does so. Either side can therefore erase the other's history of that chat.

**Whistles**

21. The organisation's web app is delivered by the gateway on each visit. A compromised gateway can answer a new whistle as the organisation. See section 9.4 for the rest.

**Not built or not yet verified**

22. The desktop app is a linked device: it needs a phone as the main device, and nothing wakes it while it is closed.
23. Push to iOS goes through Apple's push service only; there is no UnifiedPush there.
24. Store purchases have not been run against a real store.
25. Whistles over Tor have not been exercised on a public network end to end.
26. The setup frames of section 4.6 leave on their own and can wake a phone: at most one profile per new contact and one group-info per new member, and `init`, `hello`, history resends, rosters, confirmations and `did-rebind`, and a device list in the three cases of section 15.2.

**Account deletion**

27. Deleting an account removes what section 4.9 lists. With linked devices, the main device sends the deletion to the others, and a device that is offline runs it when it next connects. Attachments, mailboxes, whistle accounts, payment marks and counters lapse by themselves, and contacts keep what they received.

## 13. Open source and audit status

- **Published:** the Android and iOS apps and navia under AGPL-3.0, and navia-didcomm (with navia-messaging) under Apache-2.0.
- **Closed:** the mediator, the organisation gateway, the token issuer and the deployment. What this paper says about them cannot be checked from source by an outside reader. The protocol limits what they are able to learn; sections 4, 9 and 11 say exactly how far.
- **Audit:** none. An external review of the cryptography is planned. Until it is done, the hybrid ratchet's recovery property is a design goal, not a proven one.
- **Interoperability testing:** the ratchet is exercised across its four runtimes (Rust, Kotlin, Swift and WebAssembly) in every ordered pair, through handshake, restore, reordered and duplicated messages, and epoch changes. This tests agreement between implementations, not the security of the design.
- **Reporting.** Vulnerability reports go to the address in the repositories' `SECURITY.md`. Errors in this paper that overstate a protection are in scope.

## 14. Algorithms

| Purpose | Algorithm |
|---|---|
| DID keys | Ed25519 (verification), X25519 (key agreement), in `did:peer:2` |
| DIDComm authenticated encryption | ECDH-1PU+A256KW, A256CBC-HS512 |
| DIDComm anonymous encryption | ECDH-ES+A256KW, XChaCha20-Poly1305 |
| Ratchet handshake | 3 x X25519 + ML-KEM-768, HKDF-SHA-256 |
| Double Ratchet | Olm (vodozemac 0.12.0): X25519, AES-256-CBC, HMAC-SHA-256 |
| Post-quantum ratchet | ML-KEM-768 (libcrux-ml-kem 0.0.12), HKDF-SHA-256, XChaCha20-Poly1305, HMAC-SHA-256, Reed-Solomon over GF(2^8) |
| Ratchet state at rest | XChaCha20-Poly1305, key from HKDF-SHA-256 |
| Message padding | Ladder 2,048 / 4,096 / 16,384 / 65,536 bytes, then +32,768 |
| Attachments | `nyx-blob-1`: AES-256-GCM in 64 KiB chunks, HKDF-SHA-256 key commitment, SHA-256 digest |
| Push wake payload | AES-256-GCM; WebPush `aes128gcm` and VAPID on UnifiedPush |
| Wake log tag | HMAC-SHA-256, cut to 8 bytes |
| Call media | DTLS-SRTP (WebRTC), relay-only ICE |
| Call ring token | HKDF-SHA-256 over a static X25519 secret; SHA-256 verifier |
| Device list | Ed25519 signature of the root DID's own key, SHA-256 tag |
| Directory and payment-key signatures | Ed25519 over canonical JSON (RFC 8785) |
| Subscription tokens | RFC 9578 type `0x0002`, RFC 9474 blind RSA-2048, SHA-384, PSS |
| Proof of work | SHA-256, leading zero bits |
| Word code | Argon2id (64 MiB, t=3, p=1), HMAC-SHA-256, AES-256-GCM, BIP-39 English word list |
| Security code | SHA-256 over each pairwise DID, 60 digits |
| PIN key derivation | Argon2id (64 MiB, t=3, p=1), one hardware-key operation, HKDF-SHA-256, AES-256-GCM |
| Local database | SQLCipher (AES-256), random 256-bit raw key |
| Backup | Argon2id (128 MiB, t=3, p=1), AES-256-GCM-HKDF streaming, 1 MiB segments |
| Device transfer | X25519, HKDF-SHA-256, HMAC-SHA-256, six-digit comparison |
| Operator vault (browser) | WebAuthn PRF, HKDF-SHA-256, AES-256-GCM |
| Tor | Arti 0.48.0, with Snowflake and webtunnel bridges |

## 15. Linked devices

An account can run on up to five devices: one main device and at most four linked devices. Linking needs a subscription: a free account works on one device.

### 15.1 What is linked, and what is not

Each device has its own mediator account, its own address (DID) for every contact and group, and its own ratchet keys. No key is copied between devices, and there is no account-wide key or identifier. The main device alone holds the keys of the addresses that contacts already verified. It is the only device that links, removes and creates contacts or groups. A linked device that needs one asks the main device and waits. At the Maximum level the main device does none of that for a linked device: showing your code, adding a contact, creating a group, inviting to one and accepting a group invite are done on the main device, because the request followed at once by its result would tie the two for the mediator. A device linked below Maximum is removed when the account moves to Maximum, after the app asks, and can be linked again.

Why only one device holds those keys: with two signers and no server to order their changes, two devices could sign conflicting lists at once. A removed device would still hold the signing key, so removal would force a new address and a changed security code. A stolen unlocked device could evict the others. Malware on one computer could add a hidden device. Moving the main role is a backup or a transfer (section 10). After a loss, when the role moves by a restore on a new phone, the new main device has new session keys and tells every contact and every linked device of a contact. Each of them starts a new device list when it accepts that message, so the keys left on the old phone are not enough to change a list. Until a contact device has accepted it, a stolen main device still acts as the main device towards it.

### 15.2 What contacts learn

For each contact, the main device signs the list of your linked-device addresses with the key of the address that contact already verified. Only a list with a valid signature of a verified address and a higher version is applied, so no server and no other device can add a device. The security code never changes, because it covers the verified address only.

A contact's app encrypts each message separately for each listed device, in the ratchet session of that pair, so forward secrecy and the post-quantum ratchet apply per device exactly as before. A contact learns:

- how many devices you use in that one chat or group, and their addresses;
- roughly when that number changed: a new list normally leaves behind your next message to each contact, so two contacts do not see the change at the same moment.

A contact does not learn device names or platforms. Two contacts cannot compare lists, because every address is unique to one contact.

Linking or removing a device sends nothing to any contact and wakes nobody, unless you say that a removed device was lost or stolen (section 15.5). Below the Maximum level a list leaves ahead of your next message in three cases. A linked device is about to write to or call a contact that may not know it yet: the main device then sends the list, which can wake that contact's phone, and the linked device waits for this before it writes. Or a contact's message shows an old list and has just reached the server: the list goes back right behind it. Or a contact is calling you at that moment. At the Maximum level a list waits for a message in that chat.

### 15.3 Syncing your own devices

Your devices talk over pairs of addresses of their own that never wake a phone: each linked device has one with the main device. Over it they sync, through the same end-to-end ratchet: what you sent, what you read, mute, pin, archive, block, nickname and delete-for-me, and your profile, pictures and settings. The main device passes on to the other linked devices what one of them did, and keeps a copy that waits for a device for at most 30 days. A read is never sent alone: it waits for the next message you send or the next connection. Receipts go only to the device that sent the message.

Some state stays per device: sessions, push registration, PIN, duress PIN, hidden chats, notification settings, drafts, scheduled sends and whistles. Linking sends a snapshot of conversations and settings and no secret. Then the new device takes the message history from the main device over the local network, as in section 10.2, as part of setting up. The history is not sent through any server. The code that the camera would have read travels over the pair of your own devices, so no digits are compared. At the Standard level the linked device asks for the history by itself; with Tor for all chats or at Maximum, when you ask or when you are on the setup screen that waits for it.

When a contact's app has not yet learned about a new device, your main device relays the messages the new device missed. A linked device therefore depends on the main device for such chats until the contact has the new list.

**At the Maximum level** a linked device writes each chat from a mailbox of its own. It makes them only for chats added after it was linked, one at a time with long random gaps, so it usually takes days; until then the chat says that it is not set up there, and it does not ring. The device reports each new mailbox to the main device hours later, one at a time. A report is filled to a fixed size, but a large group still needs several report frames, so their number still hints at its size. You can ask for one chat at once, after a warning: the mediator can then tell that the chats you asked for belong to one person, and probably those the device set up by itself.

### 15.4 What the mediator learns

The mediator stores nothing that ties your devices together. Each device is an independent account, with no shared row, key or counter. It sees one more kind of platform, `desktop`. One subscription covers all devices: the main device holds the credential and gives payment tokens to the others, and tokens carry only a month.

A mediator that is malicious while it runs can pair your devices by timing: one sender writes to two queues at once, and your devices exchange sync messages after you send. At the Standard level, when you decline a ring or join a group call on one device, it tells your others at once so that they stop ringing, and the mediator can then tell that a call was declined on an account with several devices. At Medium and Maximum no such word is sent. Push providers see each device separately, and wakes of your devices coincide in time.

### 15.5 Removing a device, and limits

Removing a device is quiet: the main device signs a new list without it, and contacts get it behind your next message, or sooner in the cases of section 15.2. A contact you never write to keeps sending to the removed device until it gets the new list or learns that the address is closed. The removed device is told to close its accounts and wipe itself; that instruction waits until the server takes it. If the device is lost or stolen, you can say so, at the removal or later: every contact is then told at once, which can wake their phone.

The main device also cuts the removed device off at the mediator. When a linked device creates an address, it signs one statement with that address's own key, "this address is closed for ever", and gives it to the main device. The statement lets its holder close that address and do nothing else. On removal the main device presents these statements, each only over a connection that already sends to that address. The mediator closes the address, deletes what waits for it, refuses it from then on, and keeps a hash of it with the statement. No account and no time is written, though records made together lie together in its store. Presenting them from your main account tells the mediator that the two accounts belong to one person, which the traffic between your devices already shows. At the Maximum level the addresses that are mailboxes are closed only if you say the device is lost or stolen, because closing several chats' addresses lets the mediator infer that those chats are one person's, and the account of a device linked at that level stays open until the level is lowered. A contact's app that is told an address is closed leaves that device out and asks for your list again.

Removal stops new messages to the device. It cannot erase what that device already holds. The addresses of a device that was not cut off and never connects again lapse after 90 days.

- If the main device is lost with no backup, linked devices keep working with every existing contact but can no longer link, remove or add. The app says so.
- A linked device chats and calls with contacts that know it without the main device; a contact that does not know it yet, and a new contact or group, need the main device online.
- A stale list from a linked device could re-add a removed device at a contact that has seen no list until the main device's next message.
- A group or a contact you only read, and never write to, goes on sending to the old list, so a linked device receives that conversation through the main device only.
