# CS 6349 Project Build Guide: Secure Instant Messaging with Moving-Target Defense

Team: Abhishek Vaidya and Naitik Hareshkumar Dangar. Code, report and demo due Sun Dec 6, 2026.

This guide walks you through building your own design report, section by section. It does not include the implementation. You write the code, and anything here that your report leaves open is marked **Unspecified** along with a suggested choice. Before the TA discussion, both of you should be able to explain every line of the protocol.

Source: your design report (Sections 1 to 15). I could not find a separate course project prompt on file. The only course facts I have are that the project is worth 20% and that no late work is accepted. Before you start, check the eLearning project prompt for any required report sections, file names or demo format.

---

## 0. Ground rules from your design (do not break these)

| Rule | Where it comes from |
|---|---|
| RSA only for signatures: 2048-bit keys, RSA-PSS over SHA-256, via the `cryptography` library. RSA never carries a secret. | Sec 4, 9, 15 |
| DH: RFC 3526 group 14 (2048-bit MODP), g = 2, 256-bit exponents, Python big ints (`pow(g, x, p)`). | Sec 4 |
| Reject a received DH value unless 1 < y < p-1. | Sec 4 |
| HMAC-SHA256 for everything after setup: keystream, tags, KDF, proofs, handles. Tags are full 32 bytes and are checked with `hmac.compare_digest`. | Sec 4, 7 |
| Randomness: Python `random` (Mersenne Twister), seeded once with `random.seed()`, and its output is always passed through HMAC with K_local. Raw `random` output never goes on the wire. | Sec 4 |
| No TLS, SSL, SSH, AES or ChaCha20. Do not use `secrets` or `os.urandom` for protocol values either (the spec forbids a CSPRNG; the OS entropy is only the seed). | Sec 4, 15 |
| Lengths: nonces 16 B, S1 16 B, handles 8 B, sequence numbers 8 B, tags 32 B. | Sec 4 |
| No decision may depend on a source IP or port. | Sec 3 |
| The server never relays chat, never sees DH exponents, never learns successor endpoints, and never lists endpoints. | Sec 1, 8, 14 |

---

## 1. How the whole system works (plain language)

There are three programs: one server and several clients (Alice, Bob and Trudy). Eve is not a program in your design. She is the network, and in your demo she becomes a small proxy and flood tool that you write.

1. **Login.** Alice opens TCP to the server and sends HELLO (her name, a nonce N_C, g^a). The server answers CHALLENGE (a fresh ChanID, nonce N_S, g^s). Alice signs the transcript T = (CS-AUTH, Alice, SERVER, ChanID, N_C, N_S, g^a, g^s) with her RSA key and sends AUTH (the signature plus Fin_C). The server verifies the signature with Alice's preloaded public key and checks Fin_C, then sends Fin_S as the first protected frame. Both sides now hold four channel keys (enc and mac, one pair per direction). Every later server message travels in protected frames.
2. **List.** Alice sends LIST and gets back the IDs of the other READY users. Endpoints are never included.
3. **Chat request.** Alice sends CHAT_REQ(Bob, E_A), where E_A is her current listening endpoint. If Bob is READY, both users become PENDING and Bob gets CHAT_NOTIFY(Alice, ReqID). If Bob is busy, Alice gets CHAT_REFUSED. A pending request times out after 15 s.
4. **Accept and S1.** Bob sends ACCEPT(ReqID, E_B). The server moves both users to CHATTING, creates a random 128-bit S1, and sends CHAT_OK to each client with S1, the peer's name, the peer's endpoint and a role. Alice (the requester) is the initiator and Bob is the responder.
5. **Peer handshake.** Alice dials E_B. M1 carries SetupHandle, g^x, N_A and MAC1 (keyed with S1). Bob checks SetupHandle and MAC1 first, which is cheap, and only then does DH and signing. M2 is g^y, N_B and Sig_Bob(T_R). M3 is Sig_Alice(T_I) plus Fin_A. M4 is Fin_B. Both compute K_dh = g^(xy) and derive the master key and the per-direction keys.
6. **Endpoint lists.** M5 and M6 are protected frames, and each carries the sender's endpoint pool. It is used only by the cut-connection fallback.
7. **Chat.** MSG frames flow both ways over the record layer, each direction with its own keys and its own Seq counting from 1.
8. **Migration.** The owner of the exposed endpoint (Bob at first) opens a new listener E' and sends a protected MIGRATE_NOTICE. The peer ACKs, dials E', and proves itself with RESUME_REQ. The mover answers RESUME_RESP. Both derive new epoch keys, the dialer sends RESUME_DONE plus any queued frames, and the old connection closes. Sequence numbers continue across the move.
9. **Termination.** /end sends a protected END and the peer replies END_ACK. Both erase their keys and send SESSION_END(S1) to the server, which returns both users to READY.

### Mermaid diagrams (paste into the report or GitHub)

```mermaid
sequenceDiagram
  participant A as Alice (client)
  participant S as Server
  A->>S: HELLO(Alice, N_C, g^a)
  S->>A: CHALLENGE(ChanID, N_S, g^s)
  Note over A: T = CS-AUTH|Alice|SERVER|ChanID|N_C|N_S|g^a|g^s
  A->>S: AUTH(Sig_Alice(T), Fin_C)
  Note over S: verify sig with Alice's pubkey, check Fin_C
  S->>A: Fin_S (first protected frame)
```

```mermaid
sequenceDiagram
  participant A as Alice
  participant S as Server
  participant B as Bob
  A->>S: LIST
  S->>A: USER_LIST(READY IDs only)
  A->>S: CHAT_REQ(Bob, E_A)
  Note over S: Alice, Bob -> PENDING (15 s timer)
  S->>B: CHAT_NOTIFY(Alice, ReqID)
  B->>S: ACCEPT(ReqID, E_B)
  Note over S: create S1, both -> CHATTING
  S->>A: CHAT_OK(S1, Bob, E_B, initiator)
  S->>B: CHAT_OK(S1, Alice, E_A, responder)
```

```mermaid
sequenceDiagram
  participant A as Alice (initiator)
  participant B as Bob (responder)
  A->>B: M1: SetupHandle, g^x, N_A, MAC1(S1)
  Note over B: cheap check: handle + MAC1, S1 unused, not expired
  B->>A: M2: g^y, N_B, Sig_Bob(T_R)
  A->>B: M3: Sig_Alice(T_I), Fin_A
  B->>A: M4: Fin_B
  A->>B: M5: [protected] Alice's endpoint list
  B->>A: M6: [protected] Bob's endpoint list
  A->>B: MSG Seq=1 [protected]
  B->>A: MSG Seq=1 [protected]
```

```mermaid
sequenceDiagram
  participant M as Mover (owns exposed endpoint)
  participant P as Peer
  Note over M: trigger: schedule, risk or manual
  Note over M: open listener on E' (from private pool)
  M->>P: MIGRATE_NOTICE(epoch, E', lastSeq) [old conn, protected]
  P->>M: ACK [old conn, protected]
  Note over M,P: both queue new chat frames
  P->>M: RESUME_REQ(newHandle, N_P', proof_P) [new conn]
  M->>P: RESUME_RESP(N_M', proof_M)
  Note over M,P: epoch keys from master, N_M', N_P'
  P->>M: RESUME_DONE + queued frames [new keys]
  Note over M: close old listener and old connection
```

```mermaid
sequenceDiagram
  participant A as Alice
  participant B as Bob
  participant S as Server
  A->>B: END [protected]
  B->>A: END_ACK [protected]
  Note over A,B: both erase chat keys
  A->>S: SESSION_END(S1)
  S->>B: SESSION_END(S1)
  Note over S: Alice, Bob -> READY
```

---

## 2. Repo layout mapped to your modules

```
secure-im/
  README.md                 how to run each demo
  config/
    users.json              names, pubkey paths, endpoint pools
    dh_group14.py           P (copied from RFC 3526), G = 2
  keys/                     generated by tools/genkeys.py (gitignore the private keys)
  common/
    rng.py                  K_local + HMAC-wrapped random (Sec 4)
    crypto.py               sign/verify (RSA-PSS), dh_keypair, dh_check, kdf, keystream
    codec.py                canonical field encoding, message type table, padding
    transport.py            TCP length-prefix framing, recv_exact, timeouts, caps
    record.py               RecordLayer: seal/open frames, Seq, Dir (Sec 7)
    timers.py               constants (all timeouts and limits in one place)
  server/
    server_app.py           ServerApp: listener, bounded pool, login handshake
    session_broker.py       SessionBroker: user states, ReqIDs, S1, rate limits
  client/
    client_app.py           ClientApp: CLI, server channel, event loop
    chat_session.py         ChatSession: peer keys, Seq, send buffer, epochs
    handshake_login.py      client side of HELLO/CHALLENGE/AUTH/Fin
    handshake_p2p.py        M1..M6 for initiator and responder
    migration.py            MigrationController: notice/ack/resume, fallback
    monitor.py              Monitor: per-second c, i, u, p counters
    scorer.py               RiskScorer: baselines, z-scores, R, 2-of-3 rule
  attack/
    eve_proxy.py            one bounded loopback relay to the local IM server
    flood.py                bounded local connection, garbage and frame replay
    replay_login.py         replay a local login exchange against the server
  tests/
    test_crypto.py  test_record.py  test_broker.py  test_handshakes.py  test_migration.py  test_scorer.py
```

### common/rng.py (Sec 4 PRNG seeding)

```python
import random, hmac, hashlib, threading

class Rng:
    """random seeded once from OS entropy; every output is HMAC(K_local, raw || counter)."""
    def __init__(self) -> None:
        random.seed()                                    # no argument: OS entropy, once per process
        self._k_local = random.getrandbits(256).to_bytes(32, "big")
        self._ctr = 0
        self._lock = threading.Lock()

    def bytes32(self) -> bytes:
        with self._lock:                                 # random is shared state; counter must not repeat
            self._ctr += 1
            raw = random.getrandbits(256).to_bytes(32, "big")
            ctr = self._ctr.to_bytes(8, "big")
        return hmac.new(self._k_local, raw + ctr, hashlib.sha256).digest()

    def nonce(self) -> bytes: ...        # 16 B  (bytes32()[:16])
    def handle(self) -> bytes: ...       # 8 B
    def dh_exponent(self) -> int: ...    # 256-bit int from bytes32(); retry if < 2
    def pick_index(self, n: int, label: bytes) -> int: ...   # endpoint picks
```

Create one `Rng` per process and pass it around. Never call `random.*` anywhere else.

### common/crypto.py

```python
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

def sign(priv, transcript: bytes) -> bytes: ...            # priv.sign(transcript, PSS, hashes.SHA256())
def verify(pub, sig: bytes, transcript: bytes) -> bool: ... # catch InvalidSignature -> False

def dh_keypair(rng) -> tuple[int, int]: ...                 # x, pow(G, x, P)
def dh_check(y: int) -> None:
    if not (1 < y < P - 1):
        raise ProtocolError("bad DH value")                  # rejects 0, 1, p-1, >= p
def dh_shared(y: int, x: int) -> bytes:
    dh_check(y)
    return pow(y, x, P).to_bytes(256, "big")                 # fixed 256-byte encoding

def int256(v: int) -> bytes: return v.to_bytes(256, "big") # always encode DH values this way

def kdf(key: bytes, label: str, *parts: bytes) -> bytes:
    return hmac.new(key, enc(label.encode(), *parts), hashlib.sha256).digest()

def keystream(k_enc: bytes, seq: int, n: int) -> bytes:
    out, i = bytearray(), 0
    while len(out) < n:                                      # block i = HMAC(K_enc, Seq || i)
        out += hmac.new(k_enc, seq.to_bytes(8, "big") + i.to_bytes(4, "big"), hashlib.sha256).digest()
        i += 1
    return bytes(out[:n])

def tag_ok(expected: bytes, got: bytes) -> bool:
    return hmac.compare_digest(expected, got)                # never use == on tags or MACs
```

**Unspecified:** the byte width of the block counter i. A 4-byte counter is a sensible choice.

### common/codec.py: canonical encoding (important)

Your signatures and KDF inputs are lists of fields, so two different field lists must never produce the same bytes. Use a length-prefixed concatenation for every transcript, KDF input and MAC input:

```python
def enc(*fields: bytes) -> bytes:
    return b"".join(len(f).to_bytes(4, "big") + f for f in fields)

# T for login:   enc(b"CS-AUTH", b"Alice", b"SERVER", chan_id, n_c, n_s, int256(ga), int256(gs))
# T_R:           enc(b"P2P-R", s1, b"Bob", b"Alice", n_a, n_b, int256(gx), int256(gy))
# T_I:           enc(b"P2P-I", s1, b"Alice", b"Bob", n_a, n_b, int256(gx), int256(gy))
```

Note the different label and name order in T_R and T_I. Those two details are the reflection defense.

Plaintext inside a protected frame: `type (1 B) | body_len (2 B) | body | zero padding`. **Unspecified:** the padding size. A reasonable choice is to pad every plaintext up to a multiple of 256 bytes and cap short text at around 200 bytes, so every chat frame has the same size.

Suggested type codes (the type travels inside the ciphertext, so it is hidden):

| Server channel | P2P channel |
|---|---|
| FIN_S, LIST, USER_LIST, CHAT_REQ, CHAT_NOTIFY, CHAT_REFUSED, ACCEPT, DECLINE, CANCEL, CHAT_OK, SESSION_END | FIN_B (M4), ENDPOINTS (M5/M6), MSG, END, END_ACK, MIGRATE_NOTICE, MIGRATE_ACK, RESUME_DONE |

Cleartext handshake messages (HELLO, CHALLENGE, AUTH, M1, M2, M3, RESUME_REQ, RESUME_RESP) have no type byte. The connection state already tells the receiver which message is expected next, which also keeps RESUME_REQ down to just a handle, a nonce and a tag (Sec 14). Encode each one as `enc(field1, field2, ...)`.

### common/transport.py

```python
MAX_FRAME = 64 * 1024

def send_msg(sock, payload: bytes) -> None: ...   # 4-byte big-endian length + payload, sendall
def recv_exact(sock, n: int) -> bytes: ...        # loop on recv until n bytes; b"" means peer closed
def recv_msg(sock, timeout: float) -> bytes: ...  # read length, reject > MAX_FRAME, then body
```

### common/record.py (Sec 7)

```python
HEADER = struct.Struct(">B8sBQ")   # Ver(1) | Handle(8) | Dir(1) | Seq(8) = 18 bytes

@dataclass
class DirKeys:
    enc: bytes
    mac: bytes

class RecordLayer:
    def __init__(self, handle: bytes, send_dir: int, recv_dir: int,
                 send_keys: DirKeys, recv_keys: DirKeys, send_seq: int = 0, recv_seq: int = 0): ...
    def seal(self, msg_type: int, body: bytes) -> bytes: ...
        # seq += 1; pt = pad(type|len|body); ct = pt XOR keystream(enc, seq, len(pt))
        # hdr = HEADER.pack(VER, handle, send_dir, seq); tag = HMAC(mac, hdr + ct)
    def open(self, frame: bytes) -> tuple[int, bytes] | None: ...
        # 1) parse header, split ct and tag  2) compare_digest(tag) FIRST
        # 3) dir == recv_dir  4) seq == recv_seq + 1 exactly  5) decrypt, unpad
        # any failure: return None, change nothing, count as invalid (i)
    def rekey(self, handle: bytes, send_keys: DirKeys, recv_keys: DirKeys) -> None: ...  # migration; Seq kept
```

Also check the handle against the current one (an unknown handle counts as invalid in Sec 13). Direction codes: **Unspecified**. Suggested: 1 = C2S, 2 = S2C, 3 = A2B (initiator to responder), 4 = B2A. **Unspecified:** the starting Seq. Your Sec 10 diagram shows MSG Seq=1, so start each direction at 1, which means the first sealed frame is Seq 1. On the server channel, Fin_S is S2C Seq 1.

### Key derivation (labels you choose; the design only says "distinct labels")

```python
# Server channel (Sec 6). Unspecified in design; suggested:
k = dh_shared(g_s, a)                          # client side; server uses (g_a, s)
m = kdf(k, "CS-MASTER", chan_id, n_c, n_s, int256(ga), int256(gs))
enc_c2s, mac_c2s = kdf(m, "enc-C2S"), kdf(m, "mac-C2S")
enc_s2c, mac_s2c = kdf(m, "enc-S2C"), kdf(m, "mac-S2C")
fin_c = kdf(m, "fin-C", sha256(T))             # sent in AUTH
fin_s = kdf(m, "fin-S", sha256(T))             # body of first protected frame

# Peer session (Sec 9)
setup_handle = kdf(s1, "setup-handle")[:8]
mac1 = kdf(s1, "MAC1", setup_handle, int256(gx), n_a)
master = kdf(k_dh, "P2P-MASTER", s1, b"Alice", b"Bob", n_a, n_b, int256(gx), int256(gy))
K_mig = kdf(master, "migrate")
# epoch 0 keys: kdf(master, "enc-A2B"), kdf(master, "mac-A2B"), kdf(master, "enc-B2A"), kdf(master, "mac-B2A")
fin_a = kdf(master, "fin-A", sha256(T_I)); fin_b = kdf(master, "fin-B", sha256(T_R))
handle_e = kdf(K_mig, "handle", epoch.to_bytes(4, "big"))[:8]     # changes every epoch (Sec 14)

# Migration (Sec 12)
proof_req  = kdf(K_mig, "RESUME-REQ",  ep, new_handle, n_dialer)
proof_resp = kdf(K_mig, "RESUME-RESP", ep, new_handle, n_dialer, n_mover)
epoch_key  = kdf(master, "EPOCH", ep, n_mover, n_dialer)
# epoch keys: kdf(epoch_key, "enc-A2B") ... same four labels
```

Always order names and nonces by role (initiator first, then responder), never by "me first". Otherwise the two sides derive different keys.

Fin_A goes in M3 as a raw 32-byte value, as your diagram shows. Sending Fin_B (M4) as the first protected frame A2B/B2A is your choice. Either works, as long as both sides do the same thing.

### server/session_broker.py

```python
class UserState(Enum): OFFLINE, READY, PENDING, CHATTING

@dataclass
class UserRec:
    name: str
    state: UserState
    conn: "ServerConn | None"
    outstanding_req: str | None = None          # max 1 (Sec 8)
    req_times: deque = field(default_factory=deque)   # CHAT_REQ timestamps, max 5 per 60 s
    session: bytes | None = None                # S1

@dataclass
class PendingReq:
    req_id: bytes; requester: str; target: str; e_req: tuple[str, int]; created: float

class SessionBroker:
    def __init__(self, rng): self.lock = threading.Lock(); ...
    def login(self, name, conn) -> bool: ...
    def list_ready(self, asker) -> list[str]: ...
    def chat_req(self, requester, target, e_req) -> "Notify | Refused | Throttled": ...
    def accept(self, target, req_id, e_tgt) -> tuple[ChatOk, ChatOk] | None: ...
    def decline(self, target, req_id) -> None: ...
    def cancel(self, requester) -> None: ...
    def session_end(self, name, s1) -> str | None: ...    # returns peer to notify
    def disconnect(self, name) -> None: ...
    def sweep_timeouts(self) -> list: ...                  # every 1 s: PENDING > 15 s -> READY
```

Every method takes `self.lock` and returns a list of "messages to send". The caller sends them after releasing the lock. Never hold the broker lock while you do socket I/O.

### client/chat_session.py and migration.py

```python
@dataclass
class ChatSession:
    s1: bytes; me: str; peer: str; role: str        # "initiator" | "responder"
    master: bytes; k_mig: bytes
    epoch: int
    record: RecordLayer
    sent_buffer: dict[int, tuple[int, bytes]]      # seq -> (type, body), kept until peer confirms
    peer_endpoints: list[tuple[str, int]]          # from M5/M6
    my_pool: list[tuple[str, int]]
    recent: deque                                   # recently used endpoints (skip list)
    exposed_owner: str                              # who owns the listener the live conn uses
    state: str                                      # ACTIVE | MIGRATING | ENDED

class MigrationController:
    def start_move(self, reason: str) -> None: ...      # mover side
    def on_notice(self, epoch, endpoint, last_seq): ... # peer side: ACK, then dial
    def on_resume_req(self, sock, frame): ...            # mover: verify within 2 s
    def on_cut(self) -> None: ...                         # fallback (Sec 12)
    def next_planned_endpoint(self) -> tuple: ...        # HMAC(local secret, counter), skip recent (Sec 14)
    def fallback_endpoint(self) -> tuple: ...            # HMAC(K_mig, epoch+1) mod n, skip recent
```

### client/monitor.py and scorer.py (Sec 13)

```python
class Monitor:            # per exposed listener; roll every 1 s
    def on_new_conn(self, is_expected_peer: bool): ...  # c (peer resume dial does not count)
    def on_invalid_frame(self): ...                     # i (bad tag, unknown handle, stale seq, wrong state)
    def on_first_frame_timeout(self): ...               # u (no valid first frame in 2 s)
    def pressure(self) -> float: ...                    # p in [0, 1]
    def roll(self) -> Sample: ...                       # Sample(c, i, u, p)

class RiskScorer:
    def update(self, s: Sample) -> float: ...           # returns R
    def should_move(self) -> bool: ...                  # R >= 0.6 in 2 of last 3 windows

def anomaly(z: float) -> float:
    return min(1.0, max(0.0, (z - 3.0) / 3.0))          # 0 below 3 sd, 1 above 6 sd
# R = min(1, max(r_c, r_i, r_u) + 0.25 * p)
```

---

## 3. Build order: milestones Dec 1 to Dec 6

Split rule: Abhishek owns crypto, handshakes and migration. Naitik owns transport, server, monitor/scorer and the attack tools. Each of you reviews the other's code on the day it lands, because either of you may be asked about any part.

| Day | Abhishek | Naitik | Done when |
|---|---|---|---|
| Tue Dec 1 | M0 crypto + rng, M1 record layer | M0 transport + codec, keygen, config | Unit tests for crypto and record pass |
| Wed Dec 2 | M2 login handshake (client + server side) | M3 SessionBroker + ServerApp pool | Alice and Bob log in; LIST works |
| Thu Dec 3 | M4 P2P handshake M1 to M6 | M3 finish CHAT_REQ/ACCEPT/timeouts, eve_proxy.py | Two clients chat and /end |
| Fri Dec 4 | M5 manual + scheduled migration, no lost messages | M6 monitor + scorer, flood.py | Manual move mid-chat with no loss |
| Sat Dec 5 | M5 cut fallback, bug fixes | M6 risk-triggered move, captures | All Sec 15 tests run end to end |
| Sun Dec 6 | Report sections 1 to 3, demo rehearsal | Report test section, screenshots | Report done, demo run twice, submitted |

### M0: Skeleton, keys, crypto, rng (Dec 1)
- `tools/genkeys.py` makes 2048-bit RSA keys for Alice, Bob, Trudy (and the server if you want one). Store them as PEM files. Note that key generation happens offline, before the protocol runs.
- Copy group 14 P from RFC 3526 as a hex string. Do not retype it by hand.
- **Done when:** `sign`/`verify` round-trips, `verify` fails on a 1-bit change, `dh_shared` matches on both sides, and `dh_check` rejects 0, 1, p-1, p and p+5.
- **Quick test:** `pytest tests/test_crypto.py`.

### M1: Record layer (Dec 1)
- **Done when:** seal/open round-trips, a flipped bit anywhere fails, a replayed frame fails, a reordered frame fails, a frame sealed A2B and fed back to the A2B sender fails (reflection), and a frame under another session's keys fails.
- **Quick test:** loop over every bit position of a sealed frame, flip it, and assert `open` returns None and the receiver Seq is unchanged.

### M2: Login and server channel (Dec 2)
- Server: bounded `ThreadPoolExecutor` (for example 32 workers) and a cap on concurrent unauthenticated connections. Every handshake read has a timeout (suggest 5 s; **Unspecified**).
- Failure: close the socket silently. Send no error message, so there is no oracle.
- **Done when:** a correct key logs in, a wrong key is rejected, and a replayed AUTH from an earlier capture is rejected.
- **Quick test:** run `replay_login.py` against the server and see the rejection in the server log.

### M3: Discovery and chat setup (Dec 2 to 3)
- Implement the Sec 8 state machine exactly: LIST, CHAT_REQ, CHAT_NOTIFY, ACCEPT, DECLINE, CANCEL, CHAT_REFUSED, CHAT_OK, SESSION_END, the 15 s timeout, at most 1 outstanding request, at most 5 CHAT_REQs per minute, and dropping any message that does not fit the current state.
- **Done when:** Trudy cannot lock Bob in PENDING for more than 15 s, Trudy's 6th CHAT_REQ inside a minute is throttled, and a request to a CHATTING user gets CHAT_REFUSED.
- **Quick test:** a scripted Trudy client that spams CHAT_REQ.

### M4: Peer handshake, chat, termination (Dec 3)
- Bob opens his listener before sending ACCEPT (he advertises E_B in it). He keeps a table of S1 entries in states expected / in-progress / used, each expiring 30 s after CHAT_OK.
- **Done when:** Alice and Bob chat both ways, /end returns both to READY, and later frames for that S1 are dropped.
- **Quick test:** run two pairs at once (Alice to Bob and Trudy to Carol, or a 4th user) to show that different pairs can chat at the same time.

### M5: Migration (Dec 4 to 5)
- Order of work: manual `/move`, then scheduled moves (120 s plus jitter; **Unspecified** jitter, suggest plus or minus 20 s), then the cut fallback.
- **Done when:** during a stream of numbered messages ("msg 1" to "msg 200" every 100 ms in both directions), a move happens and both sides receive every number exactly once, in order.
- **Quick test:** a `/spam 200` debug command plus a receive-side checker that asserts it sees 1..200.

### M6: Monitor, scorer, risk-triggered moves, attack tools (Dec 4 to 5)
- **Done when:** normal chat and a valid-message burst cause no move, a connection flood or garbage flood causes a move within a few seconds while chat continues, and repeated attacks stay bounded by the cooldown and the 6-per-5-minutes cap.
- **Quick test:** run `flood.py` against the exposed endpoint and watch the per-second R log.

### M7: Evidence, report, rehearsal (Dec 5 to 6)
- The README contains live Wireshark capture steps and a per-test capture checklist. No capture artifacts are checked in yet; this environment's tcpdump could not open `/dev/bpf0`, so collect actual loopback captures during rehearsal with capture privileges. Do not synthesize packets as evidence.

---

## 4. Test and demo plan (matches Sec 15)

**Local demo tools.** `attack/eve_proxy.py` relays one connection from `127.0.0.1` to the fixed project server at `127.0.0.1:5000`; it does not parse or alter frames and stops after 30 seconds or 256 KiB. Start it with `python -m attack.eve_proxy`, then point the client at `--host 127.0.0.1 --port 5001`. `attack/replay_login.py` creates one valid exchange against the local server, then replays its HELLO/AUTH and expects a fresh challenge followed by rejection. `attack/flood.py` is restricted to loopback chat demo ports 6100–6307, 50 connections per second, and 10 seconds; its `replay` mode requires a captured, length-prefixed frame as hex. None of these tools accepts an arbitrary remote target.

Logging: give every program a `--verbose` flag that prints one line per decision, for example `DROP frame: bad tag`, `DROP frame: seq 7 expected 9`, `MOVE reason=risk R=0.83 windows=[0.71,0.83,0.12]`. These lines are your proof on screen.

| # | Test | How to stage it | What proves it |
|---|---|---|---|
| 1 | Wrong-key login | Trudy runs the client as "Alice" with Trudy's private key | Server log: `AUTH fail: bad signature for Alice`, connection closed, Alice still OFFLINE |
| 2 | Replayed login | Run `python -m attack.replay_login --name Alice` against the local server | Server sends a fresh ChanID, N_S and g^s, the old signature does not verify, and the attempt is rejected |
| 3 | Tampered handshake | Proxy flips a bit in g^x (M1), in g^y (M2) or in a signature (M2/M3) | MAC1 fails, or the signature verify fails; the handshake aborts and no keys are created |
| 4 | DH range check | Proxy (or a test client) sends y = 1 or y = p-1 | `dh_check` rejection in the log |
| 5 | Bit flip in chat | `flip:N` on a MSG frame | Receiver: `DROP bad tag`, Seq unchanged, and the next real message still arrives |
| 6 | Injected frame | Proxy `inject` | `DROP bad tag` or `unknown handle`, counted in i |
| 7 | Replayed frame | `replay:N` | `DROP seq N expected M` |
| 8 | Reflection | Proxy sends Bob's frame back to Bob | `DROP wrong dir` or bad tag (per-direction keys) |
| 9 | M1 replay | Replay a captured M1 after the handshake, and again after 30 s | `DROP M1: S1 used` / `S1 expired`, with no DH or RSA work logged |
| 10 | Normal chat and termination | Alice and Bob chat, then /end | Messages shown, END/END_ACK, server shows both READY, later frames dropped |
| 11 | PENDING abuse (Trudy) | Trudy spams CHAT_REQ | Throttled after 5 per minute, and the 15 s timeout frees Bob |
| 12 | Manual migration | `/move` during the numbered stream | Every message 1..N received once, in order; new port in the log |
| 13 | Scheduled migration | Set the period to 20 s for the demo (120 s by default) | Several moves, no loss |
| 14 | Cut fallback | Automated test closes both peer sockets mid-chat | Both compute the same successor, resume, and chat continues |
| 15 | Risk: normal vs burst | Normal chat, then a 50-message valid burst | R stays near 0, no move |
| 16 | Risk: connection flood | `flood.py conn` at 50/s at the exposed port | R goes to 1, a move happens in a few seconds, chat continues, the flood keeps hitting the old closed port |
| 17 | Risk: garbage/replay flood | `flood.py garbage` or `flood.py replay --frame-hex <captured-frame>` | Same as 16 |
| 18 | Repeated attacks | Restart the flood at each new port | Cooldown 15 s, then 30 s, and so on; max 6 moves in 5 min; accept limits tighten instead |
| 19 | Unlinkability capture | Wireshark across two moves | No S1, no names, the handle changes, the notice is padded and opaque, and RESUME_REQ is 8 + 16 + 32 bytes |

### Wireshark tips
- Capture on loopback: `lo` (Linux), `lo0` (Mac), or "Adapter for loopback traffic capture" (Npcap, Windows).
- Filter: `tcp.port >= 6000 && tcp.port <= 6999` (your port range), or `tcp.port == 5000` for the server.
- Right-click a stream, choose Follow, then TCP Stream, and show it as hex dump. Point out that the chat bytes are unreadable and every frame has the same length.
- For the unlinkability shot, use Statistics, then Conversations, to show successive ports, then open the first frame of each connection and show that the handles differ and contain nothing recognizable.
- Save one `.pcapng` per test and name it after the test number.

---

## 5. Common pitfalls

1. **TCP is a stream, not messages.** One `recv` can return half a frame or two frames. Always use `recv_exact` with the length prefix, and cap the length before you allocate memory.
2. **Tag before anything.** Check `compare_digest` first, then Dir, then Seq, then decrypt. A failed frame must not change any state (not Seq, not the timers).
3. **Seq handling.** Use per-direction counters, 8-byte big-endian, require exactly next, and keep them across epochs. Never reset Seq at migration. Keys change, so the keystream is still unique.
4. **Nonce and keystream reuse.** Keystream uniqueness depends on (K_enc, Seq, i). If you ever reset Seq without new keys, or reuse a key in both directions, you have a two-time pad. Keep separate enc keys per direction and epoch.
5. **Canonical encoding.** Sign `enc(...)` bytes. Never sign `str(dict)` or JSON, because key order and spacing can differ between the two sides.
6. **Role order.** Derive keys with initiator fields first on both sides.
7. **Threading.** The client has a CLI input thread, a peer reader thread, a server reader thread, the monitor's 1 s tick and the scheduler timer. Route all of them into one `queue.Queue` of events handled by a single main loop, so session state is changed by one thread only. On the server, use one broker lock, and never do I/O while holding it.
8. **Migration with no lost messages.** Keep `sent_buffer` until the peer confirms. Stop sending new chat frames at NOTICE/ACK (queue them), and after resume, resend from the peer's reported last received Seq + 1. See gap G4 below for the extra field you need.
9. **Both move at once.** If a side gets MIGRATE_NOTICE while its own is outstanding, the setup initiator's move wins. The responder abandons its move (closes E') and ACKs.
10. **Timeouts everywhere.** Every blocking read gets a timeout. Keep all constants in `timers.py`: PENDING 15 s, S1 expiry 30 s, first valid frame 2 s, unused new listener closes at 5 s, resume abort 5 s, fallback total 30 s, scheduled 120 s plus jitter, cooldown 15 s doubling, max 6 moves per 5 min, warm-up 30 s.
11. **Do not use source IPs.** Rate caps per source are fine for resource limits (Sec 11), but identity and "is this the peer" must come from handles and MACs only.
12. **Erase on END.** Overwrite the key fields and drop references (Python cannot truly zero memory; say so honestly if asked).
13. **No raw random.** A stray `random.randint` in a port pick or nonce is a design violation. Grep for `random.` before you submit.
14. **Windows vs Mac.** `SO_REUSEADDR` behaves differently on the two. Test the migration demo on the machine you will present from.

---

## 6. Gaps and contradictions found in the design (decide these together)

| # | Gap | Suggested choice |
|---|---|---|
| G1 | Byte-level message formats and encoding are not specified | Length-prefixed `enc()` fields, 4-byte frame length, type byte inside the ciphertext |
| G2 | Server-channel KDF labels and Fin_C/Fin_S/Fin_A/Fin_B contents are not specified | HMAC(master, "fin-X", SHA256(transcript)), as above |
| G3 | SetupHandle derivation, epoch handle derivation and RESUME proof inputs are not specified | As in the KDF snippet; include epoch and both nonces |
| G4 | Lost-message recovery: MIGRATE_NOTICE carries the mover's lastSeq, but nothing carries the peer's lastSeq, so the mover does not know what to resend, and frames the peer sends between NOTICE and ACK make the notice value stale | Put the peer's last-received Seq in ACK, and have both sides state their last-received Seq in the first protected frame after resume (RESUME_DONE, plus a small reply from the mover); resend only what is missing |
| G5 | Initial Seq value and padding size are not specified | Start at 1 (matches Sec 10); pad to a multiple of 256 bytes |
| G6 | The scorer needs a minimum deviation: in quiet chat c, i and u are 0 with sd 0, so z is undefined; EWMA weight and "hard caps" are not given | sd floor of 1.0, EWMA alpha 0.1, keep the warm-up absolute thresholds as permanent hard caps; define p as the max of bounded application-queue fill, busy-worker share, and oldest queued-task delay normalized linearly over 2 s. The report does not specify the delay normalization, so 2 s is an implementation choice, not exact equivalence. |
| G7 | "Recently used" endpoints (fallback skip list) and the cooldown reset rule are not defined | Skip the last 3 endpoints (both sides track the same history); reset the cooldown to 15 s after 5 min with no move |
| G8 | Scheduled-move jitter amount, and who runs the schedule, are not given | Only the exposed-endpoint owner schedules; 120 s plus or minus 20 s |
| G9 | E_A (requester's endpoint) is sent to Bob but never used in the base flow; non-mover's old listener closing is not described | Say E_A is kept for symmetry and future roles; each client closes any listener it no longer needs after a move |
| G10 | Termination: Sec 10 text says both sides notify the server, but the diagram shows only Alice sending SESSION_END and the server forwarding it to Bob | Both send SESSION_END; the server handles it idempotently and forwards to the peer if it was not already received |
| G11 | Lost server connection during a chat returns users to READY (Sec 8), but the P2P chat may still be running | Server sends SESSION_END to the peer; the client ends the chat (or, if you prefer, keep chatting and report the mismatch as an accepted limit) |
| G12 | Duplicate login for an already logged-in user is not specified | Reject the second login while the first connection is alive |
| G13 | "Per-source caps" (Sec 11) vs "no decision depends on source IP or port" (Sec 3) | Retain a global unauthenticated-connection cap; per-source accounting would violate the hard rule against source-IP/port-dependent decisions |
| G14 | Seeding from OS entropy (`random.seed()` uses `os.urandom`) and RSA-PSS salts (generated inside `cryptography`) both touch the OS CSPRNG | State it in the report: the OS source is used only for the one-time seed and inside the allowed RSA signature primitive; all protocol values come from the HMAC-wrapped `random` |
| G15 | Wording: Sec 14 says "after the first setup message, neither S1 nor user names appear on the wire", but M1 itself does not carry S1 either (only a handle and MAC1) | Fine as is; just do not put S1 in M1 |

---

## 7. Final report checklist

- [ ] Title, team names, and a short overview that matches what you built
- [ ] Every Sec 1 to 14 design element, with changes from the design report clearly marked (for example the G1 to G13 choices)
- [ ] Exact formats: frame header, message fields, KDF labels and transcripts
- [ ] Build and run instructions (Python version, `pip install cryptography`, the commands for server, clients, eve_proxy and flood)
- [ ] Test section: one subsection per Sec 15 test with setup, command, expected result, observed log lines, and a screenshot or pcap excerpt
- [ ] Risk-migration evidence: a per-second R log or small chart for normal, burst and flood
- [ ] Unlinkability evidence: Wireshark shots across two moves
- [ ] Accepted limits (from Sec 11 and 14), stated honestly
- [ ] Per-member contribution statement. Suggested wording: "Abhishek Vaidya: crypto utilities, login and peer handshakes, record layer, migration and fallback, report sections X to Y. Naitik Hareshkumar Dangar: transport and codec, server and SessionBroker, monitor and risk scorer, attack tools and test captures, report sections Z." Edit it to match what each of you actually did.
- [ ] Code: README, no private keys of real value committed (generated test keys only), and tests run with one command
- [ ] Check the eLearning prompt for required sections, page limits, file names and the submission format, and check the course's AI-use policy

---

## 8. TA discussion prep (either of you may be asked)

1. **Why doesn't the server generate the chat key?** A key server is a single point of failure. If it were compromised, it could read every chat. With peer DH, a compromised server still cannot read chats.
2. **How do you stop a man in the middle on the peer DH?** Each side signs a transcript containing both DH values, both nonces, both names and S1, and verifies it with the peer's preloaded public key.
3. **Why is a recorded login useless to Eve?** ChanID, N_S and g^s are fresh per connection and sit inside the signed transcript, so an old signature never matches a new challenge.
4. **How does your encryption work without AES?** Keystream block i = HMAC(K_enc, Seq || i), XORed with the plaintext. It is a counter mode built on HMAC, and the unique (key, Seq, i) means the keystream never repeats.
5. **Why check the tag before decrypting?** XOR ciphertext is malleable: flipping a ciphertext bit flips the same plaintext bit. The tag covers the header and ciphertext, so any flip is caught before we act.
6. **How do you stop reflection?** Separate keys per direction, a Dir field in the tagged header, and transcripts with different labels (P2P-R vs P2P-I) and name order.
7. **How do you stop replay of chat frames?** Per-direction Seq that must be exactly the next value, and per-session keys, so frames from another session fail the tag.
8. **What stops Eve from flooding Bob with fake M1s to burn CPU?** The setup handle and MAC1 keyed with S1 are checked first, which is cheap. RSA and DH run only after that, at most one handshake per S1, and S1 expires 30 s after CHAT_OK.
9. **Why is Python random acceptable here?** The spec forbids a CSPRNG. We seed once from OS entropy and pass every output through HMAC with a secret K_local, so observed values do not reveal the Mersenne Twister state. We list it as an accepted limit.
10. **How does migration authenticate without RSA or DH?** RESUME proofs are HMACs under K_mig, which is derived from the master key, so only the peer authenticated at setup can produce them. New epoch keys come from the master key plus fresh nonces.
11. **How do you guarantee no lost messages during a move?** Seq continues across epochs, new frames are queued during the move, and unconfirmed frames are resent after resume based on the last Seq each side received.
12. **What if Eve cuts the connection before the notice?** Both sides compute the same successor as HMAC(K_mig, epoch+1) mod n into the mover's protected endpoint list, skip recent ones, and resume with the same proofs. If that fails, they re-dial the last endpoint, and after 30 s the session ends.
13. **Why can't Eve trigger endless moves?** A move needs R ≥ 0.6 in 2 of 3 windows, there is a 15 s doubling cooldown and a cap of 6 moves per 5 minutes, pressure alone can contribute at most 0.25, and valid peer traffic never counts.
14. **Why can't Eve poison the baseline slowly?** The baseline updates only from windows with R below 0.3, and hard caps give r = 1 regardless of the baseline.
15. **What can an on-path observer still learn?** Network addresses and that a new connection appeared. We do not claim anonymity or protection against a global observer. We remove application-level links: no S1 or names after setup, handles that change every epoch, a padded opaque notice, a minimal RESUME_REQ, and a successor chosen by a secret HMAC.
16. **What is S1, and is it a key?** No. It is a 128-bit session identifier and one-time setup token. It keys only MAC1 for cheap filtering, and it is bound into the signatures and the KDF so keys cannot be moved to another session.
