# Secure IM with Moving-Target Defense

CS 6349 project. The submitted design PDF was provided as an external attachment and is not present here as the verified submitted artifact. The tracked same-named `docs/design_report.pdf` has not been verified as that attachment and is not linked as authoritative. The build order is `docs/BUILD_GUIDE.md`.

## Implementation and evidence status

This README describes the implementation and does not claim exact equivalence with the report. The global unauthenticated-login cap is retained instead of a per-source cap because no decision may depend on source IP or port. Migration rollback, listener lifecycle, and localhost-only replay/proxy demos are implemented below; pressure includes an explicitly normalized processing-delay signal. No Wireshark capture artifacts are currently checked in; capture instructions are in Milestone M7.

Python 3.11 or newer. RSA-PSS (signatures only) comes from the `cryptography` package. Everything else in the protocol is the Python standard library.

## Live Next.js showcase

The showcase in `frontend/` controls the real Python client and server. The bridge exposes only the connect, request/accept/decline, send, spam demo, flood demo, end, migrate, disconnect, state, and event-stream operations. It binds to `127.0.0.1`, validates the browser origin and request shape, and uses only the Alice/Bob loopback profiles. The browser never receives keys or protocol secrets. This is a local demo, not a deployed service.

If the private demo keys do not exist yet, generate them once from `secure-im/` (this creates ignored private-key files in `keys/`):

```bash
python tools/genkeys.py
```

In the first terminal, start the Python bridge and its in-process secure-im server:

```bash
python -m client.showcase_bridge
```

In a second terminal, start the frontend:

```bash
cd frontend
npm install
npm run dev
```

Open `http://127.0.0.1:3000`. Connect Alice and Bob, request a chat from either client card, accept on the other card, then send a message or manually migrate/end the active session. The numbered stream attempts up to 200 messages through the selected Python client at a bounded cadence; the UI reports completion only after Python has emitted all 200 received-message events. Migration stays available during the stream, and queued messages are resumed by the existing protocol. Ending the chat stops the stream.

The local flood controls have only two fixed modes: connections or malformed frames. The Python session owner selects its currently exposed listener internally; requests contain no target host or port. Each run is capped at 10 attempts per second for at most 3 seconds (30 attempts total), and only one traffic demo can run at a time. The listener and bridge are loopback-only. This explicitly labeled local attack demo affects this local showcase only; observed risk and migration events appear only when emitted by Python, and a flood is not guaranteed to cause a move.

Status, received chat messages, risk samples, and migration entries come from the running Python clients. A production frontend bundle can be checked with `cd frontend && npm run build`; to run it locally, use `npm run start` while the Python bridge is running. Both processes remain loopback-only.

If the default ports are occupied, the bridge accepts `--port` and `--frontend-port` (both remain loopback-only), and the Next.js rewrite accepts `SECURE_IM_BRIDGE_PORT` after validating it as a numeric port; its destination host stays fixed at `127.0.0.1`. For a production build on alternate ports, set that variable when building so the rewrite is included in the generated bundle, for example `SECURE_IM_BRIDGE_PORT=8766 npm run build`; run the bridge with `--port 8766 --frontend-port 3001` and start Next.js on `127.0.0.1:3001`.

## Milestone M0: keys, group 14, RNG, crypto

What is here:

- `config/dh_group14.py` — RFC 3526 group 14 prime and generator 2
- `config/users.json` — Alice, Bob, Trudy: public-key path and a private endpoint pool
- `tools/genkeys.py` — offline 2048-bit RSA keys for Alice, Bob, Trudy and the server
- `common/rng.py` — one process RNG; every output is HMAC-wrapped
- `common/crypto.py` — sign, verify, DH, KDF, HMAC keystream
- `common/timers.py` — timeouts and limits for later milestones (no protocol logic yet)
- `tests/test_crypto.py`

Endpoint pools use `127.0.0.1` and ports in 6100–6307 so a later capture filter `tcp.port >= 6000 && tcp.port <= 6999` sees them. The server listens on port 5000. Those concrete addresses are a local demo choice; the report does not fix them. Private keys are not listed in `users.json`. A client loads `keys/<name>_priv.pem` (lowercase name).

## Run the M0 tests

From `secure-im/`:

```bash
python3.12 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python tools/genkeys.py
pytest tests/test_crypto.py -q
```

`genkeys.py` prints one line per identity. `pytest` should report every test passed. The DH tests reject 0, 1, p−1, p and p+5. A one-bit change in a transcript or a signature fails `verify`.

## Milestone M1: codec and record layer

`common/codec.py` length-prefixes every transcript field and assigns the protected message types. Chat plaintext is padded to 256 bytes, and a MSG longer than 200 bytes is rejected, so every chat frame is the same size. `common/record.py` seals and opens frames: header (version, 8-byte handle, direction, 8-byte sequence), HMAC keystream ciphertext, and a 32-byte HMAC tag. The tag is checked before decrypt. Each direction has its own keys and its own counter, starting so the first frame is sequence 1.

```bash
pytest tests/test_crypto.py tests/test_record.py -q
```

`test_record.py` flips every bit of a sealed frame, replays a frame, reflects a frame back to its sender, and opens a frame with another session's keys. Each of those returns no message and leaves the receiver's sequence number unchanged. The original frame still opens afterwards.

## Milestone M2: login and the server channel

The client sends HELLO (name, nonce, g^a). The server answers CHALLENGE (ChanID, nonce, g^s). The client signs that transcript with RSA-PSS and sends AUTH plus Fin_C. The server checks the signature and Fin_C, moves the user from OFFLINE to READY, and sends Fin_S as the first protected frame. A failure closes the socket and sends no error text. A second login while the first connection is still up is rejected. The source address is not used.

```bash
pytest tests/test_handshakes.py -q
```

Live demo, from `secure-im/` in two terminals:

```bash
python -m server.server_app --verbose
python -m client.handshake_login --name Alice
```

The server prints `AUTH ok: Alice`. A second Alice login prints `AUTH fail: duplicate login for Alice` and the client exits. Logging in as Alice with `keys/trudy_priv.pem` prints `AUTH fail: bad signature for Alice` and Alice stays OFFLINE.

## Milestone M3: discovery and chat setup

LIST returns the ids of other READY users and never an endpoint. CHAT_REQ reserves both users as PENDING and sends the target CHAT_NOTIFY. ACCEPT issues a fresh 16-byte S1 and sends each side CHAT_OK with the peer's endpoint and its role. A busy target gets CHAT_REFUSED. A PENDING request dies after 15 seconds. The sixth CHAT_REQ in a minute is throttled and produces no frame. Two pairs can be CHATTING at once. One user cannot be in two chats.

```bash
pytest tests/test_broker.py -q
```

## Milestone M4: peer handshake and chat

After CHAT_OK, Alice dials the endpoint Bob put in ACCEPT. Bob is already listening. M1 carries a setup handle and MAC1 derived from S1. Bob checks those, and whether S1 is expired, used, or already in progress, before any DH or RSA. M2 and M3 carry the signatures. Fin_B and the endpoint lists are protected frames. S1 is not on the wire. A failed attempt leaves S1 expected, so it can be tried again until it expires (30 seconds after CHAT_OK) or succeeds.

`/end` sends END, the peer answers END_ACK, both sides erase the chat keys, and both send SESSION_END. The server returns both users to READY. A later frame, or another M1 for that S1, is dropped.

```bash
pytest tests/test_p2p.py -q
```

Live demo, from `secure-im/` in three terminals:

```bash
python -m server.server_app --verbose
python -m client.client_app --name Bob
python -m client.client_app --name Alice
```

Bob and Alice each print `logged in`. Alice types `/list`, then `/chat Bob`. Bob types `/accept`. Both print `chat ready`. Lines typed after that are delivered both ways. Alice types `/end`. Both print `session ended` and the server shows both READY. A second `/chat Bob` needs another `/accept`.

## Milestone M5: migration

`/move` opens a new port and the peer dials it. The resume proof is an HMAC under the migration key, so the move does not do Diffie-Hellman or RSA. Sequence numbers continue. Chat typed during the move is queued and sent afterwards, and anything the peer missed is resent. The client that owns the exposed port also moves on a timer (120 seconds, plus or minus 20). If the connection is cut first, both sides meet on a port derived from that same migration key.

```bash
pytest tests/test_migration.py -q
```

Demo, once the two clients are already chatting. Start Bob with a shorter timer if you want a scheduled move during the stream:

```bash
python -m client.client_app --name Bob --schedule 20
```

Bob types `/spam 200`. Alice types `/move` while the numbers are arriving. When the stream finishes, Alice types `/check 200`. That check counts what she received. It reports every message once, in order, and both clients print `chat resumed on port ...`.

## Milestone M6: risk score

The client that owns the exposed port counts, once a second, new connections (c), invalid frames (i), and connections that send nothing useful within 2 seconds (u). A chat message that opens is not counted. Pressure p is the maximum of bounded application-queue fill, busy classifier-worker share, and oldest queued-task wait divided by 2 seconds (capped at 1). The two-second delay normalization is an implementation choice because the report does not specify a numeric mapping; it is not an exact reproduction of the report's processing-delay signal. Pressure is not the number of open stranger sockets. The score is R. Pressure can add at most 0.25, so workload alone does not move. R at or above 0.6 in 2 of the last 3 seconds asks for a move. The next risk move waits 15 seconds, and that wait doubles. At most 6 risk moves are allowed in 5 minutes. When a move is wanted and not allowed, the accept cap shrinks and the chat stays up. A new port starts its counters over. The cooldown does not.

```bash
pytest tests/test_scorer.py -q
```

Bob prints `watching 127.0.0.1:<port>` when the chat starts. From `secure-im/`, the local check opens sockets only on `127.0.0.1`:

```bash
python -m attack.flood conn --port <port>
```

Bob's log shows `RISK` lines climbing, then `MOVE reason=risk` and a new port. Messages typed during that still arrive. A second flood inside the cooldown prints `MOVE blocked: cooldown or budget`. `attack.flood` accepts only `127.0.0.1`, demo ports 6100–6307, at most 50 connections per second, and at most 10 seconds. Its `replay` mode sends one provided, length-prefixed captured frame to a new local connection:

```bash
python -m attack.flood replay --port <port> --frame-hex <length-prefixed-frame-hex>
```

The frame must come from this project's own demo. `conn`, `garbage`, and `replay` operate on loopback only.

## Milestone M7: demo scripts and design check

Run every command from `secure-im/` with the virtualenv active. The server is:

```bash
python -m server.server_app --verbose
```

Clients are `python -m client.client_app --name Alice` and `--name Bob`. The whole suite is:

```bash
pytest -q
```

The test suite checks the rows that have no separate program. A passing test is not a substitute for a live capture.

No `.pcapng` evidence is currently checked in. A loopback capture attempt in this environment failed because the process cannot open `/dev/bpf0`; capture privileges or a permitted Wireshark setup are required. Create `docs/captures/`, start Wireshark on the loopback interface (`lo0` on this Mac), use capture filter `tcp port 5000 or (tcp portrange 6100-6307)`, run the specific demo below, stop capture, and save it as `docs/captures/test-NN.pcapng`. Follow the TCP stream as a hex dump. Chat bytes stay unreadable, and chat frames share one length. For row 19, open Statistics, then Conversations, and compare the first frame of each new connection: the 8-byte handle changes, and the frame has no S1 and no name. Capture from the live demo; do not substitute generated or simulated packets.

The local relay is limited to one connection, one loopback client, the fixed local server `127.0.0.1:5000`, 30 seconds, and 256 KiB. Start it with `python -m attack.eve_proxy`; connect a client using `--host 127.0.0.1 --port 5001`. It forwards bytes without interpreting them. For the login replay check, run the server and then `python -m attack.replay_login --name Alice` from another terminal; it creates a valid local login, then replays its HELLO/AUTH exchange and expects rejection after the server's fresh challenge.

| # | File | What to show in the hex dump |
|---|---|---|
| 1 | `test-01-wrong-key.pcapng` | HELLO, CHALLENGE, AUTH, then the server closes. No error string. |
| 2 | `test-02-replayed-login.pcapng` | The second CHALLENGE differs from the first. The old AUTH is rejected. |
| 3 | `test-03-tampered-handshake.pcapng` | M1, M2, or M3 with one bit changed. The handshake stops. |
| 4 | `test-04-dh-range.pcapng` | A HELLO or M1 whose DH value is 1 or p−1. The peer closes. |
| 5 | `test-05-bit-flip.pcapng` | One MSG with a flipped bit, then the next real MSG. |
| 6 | `test-06-injected.pcapng` | A garbage frame on the chat connection, then a real MSG. |
| 7 | `test-07-replayed-frame.pcapng` | The same MSG bytes sent again. |
| 8 | `test-08-reflection.pcapng` | A frame from Bob delivered back to Bob. |
| 9 | `test-09-m1-replay.pcapng` | A second M1 after the handshake, and one after 30 seconds. |
| 10 | `test-10-chat-end.pcapng` | MSG both ways, END, END_ACK, SESSION_END. |
| 11 | `test-11-pending.pcapng` | Five CHAT_REQ frames, then a minute with no sixth, and the 15 second release. |
| 12 | `test-12-manual-move.pcapng` | MIGRATE_NOTICE, ACK, a 56-byte RESUME_REQ, RESUME_RESP, RESUME_DONE. |
| 13 | `test-13-scheduled.pcapng` | Two of those moves about 20 seconds apart. |
| 14 | `test-14-cut.pcapng` | The old stream ends, then a new port with RESUME_REQ. |
| 15 | `test-15-burst.pcapng` | A run of valid MSG frames and no new port. |
| 16 | `test-16-conn-flood.pcapng` | Many short connections on the watched port, then the chat on a new port. |
| 17 | `test-17-garbage-flood.pcapng` | The same, with a 4-byte payload on each connection. |
| 18 | `test-18-repeated.pcapng` | A flood, a move, and the next flood still hitting the old port. |
| 19 | `test-19-unlinkability.pcapng` | Two moves. Handles differ. No S1 and no name after setup. |

### 1. Wrong-key login

Trudy signs the name Alice with Trudy's key. The signature does not match Alice's preloaded public key, so the server closes the socket and leaves Alice OFFLINE.

```bash
python -m client.handshake_login --name Alice --key keys/trudy_priv.pem
```

Server line: `AUTH fail: bad signature for Alice`. The client gets no error text. The same check is `pytest tests/test_handshakes.py::test_wrong_key_is_rejected_and_alice_stays_offline -q`.

### 2. Replayed login

A recorded HELLO and AUTH are sent on a new connection. The server has already issued a new ChanID, nonce, and g^s, and those sit inside the signed transcript, so the old signature fails. The first Alice stays READY.

```bash
pytest tests/test_handshakes.py::test_replayed_login_is_rejected -q
```

Proof in the test: the fresh challenge differs from the recorded one, the log contains `AUTH fail: bad signature for Alice`, and Alice's state is still READY.

### 3. Tampered handshake

One bit in M1 fails MAC1 before any DH or RSA. A bad g^y fails the range check before the signature check. A bad signature stops before the shared secret is computed. A bad M3 leaves S1 expected, so a later honest handshake can still finish.

```bash
pytest tests/test_p2p.py::test_m1_rejects_are_cheap tests/test_p2p.py::test_m2_bad_dh_does_not_verify tests/test_p2p.py::test_m2_bad_signature_stops_before_the_shared_secret tests/test_p2p.py::test_bad_m3_does_not_consume_s1_and_a_replay_is_cheap -q
```

The reasons those tests require are `DROP M1: bad MAC1`, `DROP M2: bad DH value`, `DROP M2: bad signature`, and `DROP M3: bad signature`.

### 4. DH range check

A HELLO with g^a = 1 is rejected. M1 with y = 1 and y = p−1 is rejected, and S1 stays expected. No shared secret is computed.

```bash
pytest tests/test_handshakes.py::test_bad_dh_value_is_rejected tests/test_p2p.py::test_m1_rejects_are_cheap tests/test_crypto.py::test_dh_check_rejects_out_of_range -q
```

Server line: `DROP hello: bad DH value`. Alice stays OFFLINE. The crypto test rejects 0, 1, p−1, p, and p+5.

### 5. Bit flip in a chat frame

Every bit of a sealed MSG is flipped. `open` returns nothing and the receiver's sequence stays put. The original frame then opens, and the sequence becomes 1.

```bash
pytest tests/test_record.py::test_every_bit_flip_is_rejected_and_seq_stays -q
```

On a live client, a frame that fails the tag prints `DROP frame: bad tag`. The next honest message still prints as `Alice: ...` or `Bob: ...`.

### 6. Injected frame

A frame under another session's keys, or with another handle, does not open and does not advance the sequence. The real frame still opens. A stray socket that sends junk increments the invalid-frame count, and a chat socket beside it still delivers.

```bash
pytest tests/test_record.py::test_wrong_session_keys_are_rejected tests/test_record.py::test_wrong_handle_is_rejected_without_advancing_seq tests/test_scorer.py::test_stray_garbage_counts_and_a_chat_socket_still_works -q
```

### 7. Replayed frame

Sequence 2 before sequence 1 is dropped. After sequence 1 is accepted, sending sequence 1 again is dropped. The sequence counter moves only when the frame is exactly the next one.

```bash
pytest tests/test_record.py::test_replay_and_reorder_are_rejected -q
```

### 8. Reflection

A frame Alice sealed in the A-to-B direction is fed back to Alice. It does not open, and her receive counter stays where it was. Bob, who holds the A-to-B receive keys, still opens it.

```bash
pytest tests/test_record.py::test_reflected_frame_is_rejected -q
```

### 9. M1 replay

A flipped M1, an expired S1, a used S1, and an in-progress S1 are all rejected with `expensive == 0`, so no DH or RSA ran. After a finished handshake, replaying the captured M1 raises `DROP M1: S1 used` and the expensive-work counter does not move.

```bash
pytest tests/test_p2p.py::test_m1_rejects_are_cheap tests/test_p2p.py::test_bad_m3_does_not_consume_s1_and_a_replay_is_cheap -q
```

### 10. Normal chat and termination

Alice types `/list`, then `/chat Bob`. Bob types `/accept`. Both print `chat ready with <peer>`. Typed lines print on the other side as `<name>: <text>`. Alice types `/end`. Both print `session ended`. The server log shows both back at READY. A later frame for that session does not open.

```bash
pytest tests/test_p2p.py::test_both_directions_and_end_drop_later_frames tests/test_p2p.py::test_chat_end_returns_both_users_to_ready -q
```

### 11. PENDING abuse

Trudy's request to an offline Bob is refused, and the sixth CHAT_REQ inside a minute produces no frame. A PENDING pair returns to READY at 15 seconds, and no S1 is issued.

With the server and three clients up, Trudy types `/chat Bob` and Bob waits. At 15 seconds Bob is free to accept someone else. The automated form is:

```bash
pytest tests/test_broker.py::test_pending_expires_at_15_seconds_and_issues_no_s1 tests/test_broker.py::test_sixth_request_is_throttled_on_the_broker tests/test_broker.py::test_sixth_wire_request_gets_no_frame tests/test_broker.py::test_pending_timeout_on_the_server_releases_both -q
```

The broker log for the sixth request is `CHAT_REQ throttled: Trudy`.

### 12. Manual migration

Bob types `/spam 200`. Alice types `/move` while the numbers are arriving. Alice then types `/check 200`.

```text
MOVE reason=manual port=<port>
chat resumed on port <port>
check 200: every message once, in order
```

```bash
pytest tests/test_migration.py::test_manual_move_delivers_200_messages_in_order tests/test_migration.py::test_resume_request_is_56_bytes -q
```

The resume request on the new connection is 56 bytes: an 8-byte handle, a 16-byte nonce, and a 32-byte proof.

### 13. Scheduled migration

Start Bob with a short period, chat, and leave both clients alone.

```bash
python -m client.client_app --name Bob --schedule 20
```

Only the client that owns the exposed port moves. The delay for a 20 second period lands between 10 and 30 seconds. The default 120 second period lands between 100 and 140. Each move prints `MOVE reason=scheduled port=<port>` and `chat resumed on port <port>`.

```bash
pytest tests/test_migration.py::test_scheduled_delay_stays_inside_the_jitter -q
```

### 14. Cut fallback

The test closes both directions after `msg 2` has been sent and before it is read. Both sides compute the same successor from the migration key. The mover listens there, the peer dials, and `msg 2` is delivered, then `msg 3` still works.

```bash
pytest tests/test_migration.py::test_cut_resends_the_missed_message -q
```

There is no on-path relay in this tree. Closing the sockets in that test is the cut.

### 15. Risk: normal chat and a valid burst

Fifty frames that open are not counted. Three windows of pressure at 1.0 score R = 0.25, which is under 0.6, so nothing asks for a move.

```bash
pytest tests/test_scorer.py::test_normal_chat_and_a_valid_burst_do_not_move tests/test_scorer.py::test_pressure_alone_stays_under_the_line -q
```

Live, while only chat is flowing, Bob prints `RISK c=0 i=0 u=0 p=0.00 R=0.00` once a second.

### 16. Connection flood

Use the port from Bob's `watching 127.0.0.1:<port>` line.

```bash
python -m attack.flood conn --port <port>
```

The program opens sockets only on `127.0.0.1`, at most 50 per second, for at most 10 seconds. Bob prints `RISK` with c climbing and `R=1.00`, then `MOVE reason=risk R=1.00 windows=[...]` and a new port. Typed lines still arrive. The automated burst of 25 connections is:

```bash
pytest tests/test_scorer.py::test_connection_burst_on_loopback_asks_for_a_move -q
```

### 17. Garbage flood

Same command with `garbage`. Each connection sends the fixed bytes `00 00 00 04` followed by `junk`. Those count as invalid frames. A chat socket beside a junk socket still delivers its message.

```bash
python -m attack.flood garbage --port <port>
pytest tests/test_scorer.py::test_stray_garbage_counts_and_a_chat_socket_still_works tests/test_scorer.py::test_invalid_and_silent_caps -q
```

### 18. Repeated attacks

The first risk move waits 15 seconds before another is allowed. The wait then doubles. A sixth move inside 5 minutes is refused, and each refusal halves the accept cap. After 5 minutes with no move, the wait returns to 15 seconds and the cap returns to 20. A blocked attempt prints `MOVE blocked: cooldown or budget` and the chat stays up.

```bash
pytest tests/test_scorer.py::test_cooldown_doubles_and_the_budget_caps_at_six tests/test_scorer.py::test_warmup_hard_cap_moves_and_does_not_learn_the_flood -q
```

### 19. Unlinkability

Capture row 12 or 13 across two moves. After M1, the peer stream has no S1 and no user name. The notice is a protected frame padded to a multiple of 256 bytes. RESUME_REQ is 56 bytes. The handle in the record header changes when the epoch changes.

```bash
pytest tests/test_migration.py::test_resume_request_is_56_bytes tests/test_record.py::test_chat_frames_share_one_padded_length tests/test_record.py::test_rekey_keeps_sequence_numbers -q
```

Rekey keeps the sequence counters and replaces the handle.

### Rehearsal

Run this twice and time it. Terminal 1 is the server. Terminal 2 is Bob with `--schedule 20`. Terminal 3 is Alice. Alice runs `/list`, `/chat Bob`. Bob runs `/accept`. Both type a line. Bob runs `/spam 200` and Alice runs `/move`, then `/check 200`. Alice runs `python -m attack.flood conn --port <watched port>` against Bob's `watching` line, then types another line. Alice runs `/end`. Both print `session ended`.

### Where the code and the design report differ

The notes below identify implementation choices and known differences. They are not a claim of exact equivalence with every line of the report.

The report leaves these open. The code fills them as follows.

- Key labels are the strings in `common/crypto.py` and the handshake modules (`enc-A2B`, `mac-A2B`, `migrate`, `fin-C`, `fin-S`, `fin-A`, `fin-B`, and the epoch labels). Fin is HMAC(master, the fin label, SHA-256 of the transcript).
- The block counter inside the keystream is 4 bytes. Sequence numbers are 8 bytes. Protected plaintext is padded to a multiple of 256 bytes, and a chat line longer than 200 bytes is rejected. The header version is 1. Each TCP message has a 4-byte length.
- The server listens on `127.0.0.1:5000`. Alice's pool is 6100–6107, Bob's is 6200–6207, and Trudy's is 6300–6307. A login read waits 5 seconds. At most 32 handshakes run at once.
- Scheduled jitter is plus or minus 20 seconds, and only the exposed-endpoint owner acts on the timer. The fallback skips the last 3 endpoints. The cooldown returns to 15 seconds after 5 minutes with no move.
- The score uses a deviation floor of 1 and an EWMA weight of 0.1. The warm-up caps (c above 20, i above 10, u above 10) stay in force after warm-up. Pressure is the maximum of bounded application-queue fill, busy classifier-worker share, and oldest queued-task delay normalized over a chosen 2-second cap. Kernel accept-queue occupancy is not available in portable Python.
- The acknowledgment, the resume response, and RESUME_DONE each carry the sender's last received sequence. Frames the peer missed are resent before RESUME_DONE, under the new epoch keys, at their old sequence numbers. The epoch key is HMAC(master, `EPOCH`, the epoch, the mover's nonce, the dialer's nonce).
- A second login is rejected while the first connection is still up (`AUTH fail: duplicate login for Alice`).
- If a client's server socket closes, the server sends SESSION_END to the peer and returns both users to READY. That client process then stops.

### Intentional deviation from the report

- Section 11 asks for per-source caps on handshake floods. The implementation uses one global limit of 32 and never reads the source address. This is intentional and unavoidable under the project rule that no decision may depend on source IP or port.

### Resolved implementation gaps

- The new listener closes after 5 seconds if no ACK/resume completes, including when no ACK arrives. The old exposed listening socket closes during a move and is rebound to its previous endpoint if the move aborts.
- If resume fails before or after rekey, both peers restore the old record keys, handle, epoch, sequence counters, buffered messages, and queued chat; the old peer connection remains usable.
- Pressure now measures bounded queue fill, busy classifier workers, and normalized oldest-task delay, not open stranger sockets. The 2-second delay normalization is an explicit mapping choice because the report gives no numeric mapping; pressure alone remains below the move threshold.
- `attack/flood.py` supports connection, garbage, and bounded replay traffic. The new `attack/eve_proxy.py` is a one-client loopback relay to the local server; `attack/replay_login.py` replays only the local project's captured login exchange.
