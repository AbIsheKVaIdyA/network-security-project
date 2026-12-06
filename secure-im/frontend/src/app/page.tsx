"use client";

import { FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";

type RiskSample = {
  c: number;
  i: number;
  u: number;
  pressure: number;
  score: number;
};

type DemoUser = {
  name: string;
  phase: string;
  peer: string | null;
  incomingFrom: string | null;
  risk: RiskSample | null;
};

type DemoEvent = {
  id: number;
  at: string;
  type: string;
  user?: string;
  action?: string;
  peer?: string;
  sender?: string;
  text?: string;
  reason?: string;
  port?: number;
  epoch?: number;
  c?: number;
  i?: number;
  u?: number;
  p?: number;
  score?: number;
  demoId?: number;
  mode?: string;
  expected?: number;
  submitted?: number;
  received?: number;
  attempted?: number;
  opened?: number;
  cancelled?: boolean;
  direction?: "sent" | "received";
};

type DemoRun = {
  id: number;
  kind: "spam" | "flood";
  status: string;
  user: string | null;
  peer?: string;
  mode?: "conn" | "garbage";
  expected?: number;
  submitted?: number;
  received?: number;
  attempted?: number;
  opened?: number;
  cancelled?: boolean;
  reason?: string | null;
};

type BridgeState = {
  users: DemoUser[];
  lastEventId: number;
  events: DemoEvent[];
  demo: DemoRun | null;
};

const names = ["Alice", "Bob"] as const;
const phases: Record<string, string> = {
  offline: "Offline",
  connecting: "Connecting",
  ready: "Ready",
  requesting: "Request sent",
  incoming: "Incoming request",
  accepting: "Joining chat",
  chatting: "In chat",
  ending: "Ending chat",
};

function eventLabel(event: DemoEvent): string {
  switch (event.type) {
    case "connection_started":
      return `${event.user} started a local login`;
    case "connected":
      return `${event.user} authenticated with the Python server`;
    case "connection_failed":
      return `${event.user} could not connect`;
    case "disconnected":
      return `${event.user} disconnected`;
    case "request_sent":
      return `${event.user} requested a chat with ${event.peer}`;
    case "incoming_request":
      return `${event.user} received a request from ${event.peer}`;
    case "request_answered":
      return `${event.user} ${event.action} the request`;
    case "request_refused":
      return `${event.peer} is not available`;
    case "request_canceled":
      return `${event.user}'s request expired or was canceled`;
    case "chat_ready":
      return `${event.user} established a peer chat with ${event.peer}`;
    case "chat_failed":
      return `The peer setup with ${event.peer} did not complete`;
    case "ending":
      return `${event.user} sent the end-chat control`;
    case "chat_ended":
      return `${event.user}'s chat ended`;
    case "migration_started":
      return `${event.user} started a ${event.reason} move to local port ${event.port}`;
    case "migration_notice":
      return `${event.user} received an authenticated move notice`;
    case "migration_completed":
      return `${event.user} resumed on local port ${event.port} · epoch ${event.epoch}`;
    case "fallback_started":
      return `${event.user} detected a lost peer socket and started automatic fallback · epoch ${event.epoch}`;
    case "migration_aborted":
      return `${event.user}'s move was aborted; the prior session was retained`;
    case "migration_ignored":
      return `${event.user} ignored a competing move notice`;
    case "spam_demo_started":
      return `${event.user} started the 200-message numbered stream`;
    case "spam_demo_progress":
      return `The peer received ${event.received} of ${event.expected} numbered messages`;
    case "spam_demo_sending_finished":
      return `Python submitted ${event.submitted} messages; ${event.received} reached the peer`;
    case "spam_demo_completed":
      return `${event.received} of ${event.expected} numbered messages were received`;
    case "spam_demo_cancelled":
      return `The numbered stream stopped · ${event.received} of ${event.submitted} received`;
    case "spam_demo_incomplete":
      return `The numbered stream ended early · ${event.received} of ${event.submitted} received`;
    case "flood_demo_started":
      return `${event.user} started the local ${event.mode} flood demo`;
    case "flood_demo_finished":
      return `Local flood ${event.cancelled ? "stopped" : "finished"} · ${event.opened} of ${event.attempted} connections opened`;
    default:
      return "Live protocol event";
  }
}

function demoStatusText(demo: DemoRun | null): string {
  if (!demo) return "No demo has run in this session.";
  if (demo.kind === "spam") {
    const received = demo.received ?? 0;
    const submitted = demo.submitted ?? 0;
    if (demo.status === "completed") return `Complete · Python reports ${received}/${demo.expected} messages received by the peer.`;
    if (demo.status === "delivery_pending") return `Delivery pending · ${submitted} submitted, ${received} received so far.`;
    if (demo.status === "running" || demo.status === "queued") return `Running · ${submitted}/${demo.expected} submitted, ${received}/${demo.expected} received.`;
    if (demo.status === "cancelled") return `Stopped · ${submitted} submitted, ${received} received${demo.reason ? ` · ${demo.reason}` : ""}.`;
    if (demo.status === "incomplete") return `Incomplete · ${submitted} submitted, ${received} received${demo.reason ? ` · ${demo.reason}` : ""}.`;
    return demo.reason ?? "The stream did not start.";
  }
  if (demo.status === "running" || demo.status === "starting") {
    return `Running · ${demo.mode === "conn" ? "connection" : "garbage-frame"} traffic to the active local endpoint.`;
  }
  if (demo.status === "completed") {
    return `Finished · ${demo.opened} of ${demo.attempted} local connections opened.`;
  }
  if (demo.status === "cancelled") {
    return `Stopped · ${demo.opened} of ${demo.attempted} local connections opened${demo.reason ? ` · ${demo.reason}` : ""}.`;
  }
  return demo.reason ?? "The local flood demo did not start.";
}

function eventTime(value: string): string {
  return new Date(value).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

async function post(path: string, body: Record<string, string>): Promise<void> {
  const response = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    const result = (await response.json().catch(() => null)) as { error?: string } | null;
    throw new Error(result?.error ?? `Request failed (${response.status})`);
  }
}

export default function ShowcasePage() {
  const [users, setUsers] = useState<DemoUser[]>([]);
  const [events, setEvents] = useState<DemoEvent[]>([]);
  const [demo, setDemo] = useState<DemoRun | null>(null);
  const [selectedUser, setSelectedUser] = useState<string>("Alice");
  const [draft, setDraft] = useState("");
  const [loading, setLoading] = useState(true);
  const [online, setOnline] = useState(false);
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [account, setAccount] = useState<string | null>(null);
  const [loginChoice, setLoginChoice] = useState<(typeof names)[number]>("Alice");
  const [loggingIn, setLoggingIn] = useState(false);
  const [loginError, setLoginError] = useState("");
  const pendingLogin = useRef<string | null>(null);
  const loginAfterId = useRef(0);

  const refresh = useCallback(async () => {
    try {
      const response = await fetch("/api/state", { cache: "no-store" });
      if (!response.ok) throw new Error("Python bridge is not responding");
      const state = (await response.json()) as BridgeState;
      setUsers(state.users);
      setDemo(state.demo);
      setEvents((current) => {
        const byId = new Map(current.map((event) => [event.id, event]));
        for (const event of state.events) byId.set(event.id, event);
        return [...byId.values()].sort((left, right) => left.id - right.id).slice(-500);
      });
      setOnline(true);
    } catch {
      setOnline(false);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const interval = window.setInterval(() => void refresh(), 1500);
    const stream = new EventSource("/api/events");
    stream.onmessage = (message) => {
      try {
        const event = JSON.parse(message.data) as DemoEvent;
        setEvents((current) =>
          current.some((existing) => existing.id === event.id)
            ? current
            : [...current, event].slice(-500),
        );
        if (event.type !== "message" && event.type !== "risk_sample") void refresh();
      } catch {
        setError("A live event could not be decoded.");
      }
    };
    stream.onerror = () => setOnline(false);
    return () => {
      window.clearInterval(interval);
      stream.close();
    };
  }, [refresh]);

  useEffect(() => {
    const pending = pendingLogin.current;
    if (!pending || !loggingIn) return;
    const relevant = events.filter(
      (event) => event.user === pending && event.id > loginAfterId.current,
    );
    const connected = relevant.find((event) => event.type === "connected");
    const failed = relevant.find((event) => event.type === "connection_failed");
    if (connected && (!failed || connected.id > failed.id)) {
      pendingLogin.current = null;
      setSelectedUser(pending);
      setAccount(pending);
      setLoggingIn(false);
      return;
    }
    if (failed && (!connected || failed.id > connected.id)) {
      pendingLogin.current = null;
      setLoggingIn(false);
      setLoginError(failed.reason ?? "The action could not be completed.");
    }
  }, [events, loggingIn]);

  const byName = useMemo(
    () => Object.fromEntries(users.map((user) => [user.name, user])) as Record<string, DemoUser>,
    [users],
  );
  const activeUsers = users.filter((user) => user.phase === "chatting");
  const activeSelection = activeUsers.some((user) => user.name === selectedUser)
    ? selectedUser
    : activeUsers[0]?.name ?? selectedUser;
  const composerUser = byName[activeSelection];
  const transcript = events.filter((event) => event.type === "message" && event.direction === "received");
  const demoActive = demo !== null && ["queued", "starting", "running", "delivery_pending"].includes(demo.status);
  const spamActive = demo?.kind === "spam" && demoActive;
  const activity = [...events]
    .filter((event) => event.type !== "message" && event.type !== "risk_sample")
    .slice(-8)
    .reverse();

  async function logIn() {
    const choice = loginChoice;
    loginAfterId.current = events.reduce((max, event) => Math.max(max, event.id), 0);
    pendingLogin.current = choice;
    setLoggingIn(true);
    setLoginError("");
    try {
      await post("/api/connect", { user: choice });
      await refresh();
    } catch (reason) {
      pendingLogin.current = null;
      setLoggingIn(false);
      setLoginError(reason instanceof Error ? reason.message : "The action could not be completed.");
    }
  }

  async function logOut() {
    if (!account) return;
    setBusy("logout");
    setError("");
    try {
      await post("/api/disconnect", { user: account });
      await refresh();
      setAccount(null);
      setLoggingIn(false);
      setLoginError("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The action could not be completed.");
    } finally {
      setBusy(null);
    }
  }

  async function act(key: string, path: string, body: Record<string, string>) {
    setBusy(key);
    setError("");
    try {
      await post(path, body);
      await refresh();
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The action could not be completed.");
    } finally {
      setBusy(null);
    }
  }

  async function sendMessage(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const text = draft.trim();
    if (!text || !composerUser || composerUser.phase !== "chatting") return;
    const bytes = new TextEncoder().encode(text).length;
    if (bytes > 200) {
      setError("Messages must be 200 UTF-8 bytes or shorter.");
      return;
    }
    setBusy("send");
    setError("");
    try {
      await post("/api/send", { user: activeSelection, text });
      setDraft("");
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "The message could not be sent.");
    } finally {
      setBusy(null);
    }
  }

  function userCard(name: (typeof names)[number]) {
    const user = byName[name];
    const otherName = name === "Alice" ? "Bob" : "Alice";
    const other = byName[otherName];
    if (!user) return null;
    const isBusy = busy !== null;

    return (
      <article className="person-card" key={name}>
        <div className="person-topline">
          <div className={`avatar avatar-${name.toLowerCase()}`} aria-hidden="true">
            {name.slice(0, 1)}
          </div>
          <div className="person-meta">
            <h3>{name}</h3>
            <p>{user.peer ? `Peer · ${user.peer}` : "Local demo identity"}</p>
          </div>
          <span className={`status status-${user.phase}`}>
            <i />
            {phases[user.phase] ?? user.phase}
          </span>
        </div>

        {user.phase === "offline" && (
          <button
            className="button button-primary button-wide"
            disabled={isBusy || loading || !online}
            onClick={() => void act(`connect-${name}`, "/api/connect", { user: name })}
          >
            Connect {name}
          </button>
        )}
        {user.phase === "incoming" && (
          <div className="button-row">
            <button
              className="button button-primary"
              disabled={isBusy}
              onClick={() => void act(`accept-${name}`, "/api/accept", { user: name })}
            >
              Accept request
            </button>
            <button
              className="button button-secondary"
              disabled={isBusy}
              onClick={() => void act(`decline-${name}`, "/api/decline", { user: name })}
            >
              Decline
            </button>
          </div>
        )}
        {user.phase === "ready" && other?.phase === "ready" && (
          <button
            className="button button-primary button-wide"
            disabled={isBusy}
            onClick={() => void act(`request-${name}`, "/api/request", { user: name, peer: otherName })}
          >
            Request chat with {otherName}
          </button>
        )}
        {user.phase === "requesting" && (
          <p className="inline-note">Waiting for {user.peer} to respond…</p>
        )}
        {user.phase === "accepting" && (
          <p className="inline-note">The Python client is completing the peer handshake…</p>
        )}
        {user.phase === "ready" && other?.phase !== "ready" && (
          <p className="inline-note">Connect {otherName} to start a live chat.</p>
        )}
        {["ready", "requesting", "incoming"].includes(user.phase) && (
          <button
            className="button button-quiet button-wide"
            disabled={isBusy}
            onClick={() => void act(`disconnect-${name}`, "/api/disconnect", { user: name })}
          >
            Disconnect {name}
          </button>
        )}
      </article>
    );
  }

  if (!account) {
    return (
      <main className="shell">
        <header className="topbar">
          <a className="brand" href="#" aria-label="Secure IM showcase home">
            <span className="brand-mark" aria-hidden="true">
              <svg viewBox="0 0 24 24" fill="none">
                <path d="M12 3.2 19 6v5.5c0 4.5-2.9 7.7-7 9.3-4.1-1.6-7-4.8-7-9.3V6l7-2.8Z" />
                <path d="m9 12.1 2 2 4-4.3" />
              </svg>
            </span>
            <span>secure<span className="brand-light">/</span>im</span>
          </a>
          <div className="topbar-right">
            <span className={`local-badge ${online ? "is-live" : ""}`}>
              <span className="local-dot" />
              {online ? "Local bridge connected" : "Waiting for local bridge"}
            </span>
            <span className="local-only">127.0.0.1 only</span>
          </div>
        </header>
        <section className="login-wrap">
          <form
            className="panel login-panel"
            onSubmit={(event) => {
              event.preventDefault();
              if (!loggingIn) void logIn();
            }}
          >
            <p className="section-kicker">LOCAL IDENTITY</p>
            <h1>Log in</h1>
            <p className="intro-copy">Choose a demo profile. Login uses the existing local connect action.</p>
            <label className="control-label" htmlFor="login-user">Profile</label>
            <select
              id="login-user"
              className="control-select"
              value={loginChoice}
              disabled={loggingIn || loading}
              onChange={(event) => setLoginChoice(event.target.value as (typeof names)[number])}
            >
              {names.map((name) => (
                <option key={name} value={name}>{name}</option>
              ))}
            </select>
            {loggingIn ? (
              <p className="inline-note" role="status">Logging in...</p>
            ) : (
              <button
                className="button button-primary button-wide"
                type="submit"
                disabled={loading || !online}
              >
                Log in
              </button>
            )}
            {loginError && (
              <div className="error-banner" role="alert">
                <span>Login failed. {loginError}</span>
              </div>
            )}
            <p className="panel-footnote">127.0.0.1 only. No password is sent.</p>
          </form>
        </section>
      </main>
    );
  }

  return (
    <main className="shell">
      <header className="topbar">
        <a className="brand" href="#" aria-label="Secure IM showcase home">
          <span className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 24 24" fill="none">
              <path d="M12 3.2 19 6v5.5c0 4.5-2.9 7.7-7 9.3-4.1-1.6-7-4.8-7-9.3V6l7-2.8Z" />
              <path d="m9 12.1 2 2 4-4.3" />
            </svg>
          </span>
          <span>secure<span className="brand-light">/</span>im</span>
        </a>
        <div className="topbar-right">
          <span className={`local-badge ${online ? "is-live" : ""}`}>
            <span className="local-dot" />
            {online ? "Local bridge connected" : "Waiting for local bridge"}
          </span>
          <span className="local-only">127.0.0.1 only</span>
          <button
            className="button button-secondary"
            type="button"
            disabled={busy !== null}
            onClick={() => void logOut()}
          >
            Log out
          </button>
        </div>
      </header>

      <section className="intro">
        <div className="eyebrow"><span /> LIVE PROTOCOL SHOWCASE</div>
        <h1>Secure messaging,<br className="desktop-break" /> made observable.</h1>
        <p className="intro-copy">
          Drive the real Python clients from here. Chat and migration run locally; cryptographic
          material stays in the Python process.
        </p>
        <div className="trust-line">
          <span><b>01</b> Connect two demo identities</span>
          <span><b>02</b> Request and accept a peer chat</span>
          <span><b>03</b> Move the live session on demand</span>
        </div>
      </section>

      {error && (
        <div className="error-banner" role="alert">
          <span>{error}</span>
          <button aria-label="Dismiss error" onClick={() => setError("")}>×</button>
        </div>
      )}

      <section className="workspace">
        <div className="left-column">
          <section className="panel people-panel">
            <div className="panel-heading">
              <div>
                <p className="section-kicker">PARTICIPANTS</p>
                <h2>Local identities</h2>
              </div>
              <span className="count-label">{loading ? "Loading" : `${users.filter((user) => user.phase !== "offline").length} connected`}</span>
            </div>
            {loading ? (
              <div className="loading-line">Checking the Python bridge…</div>
            ) : (
              <div className="people-grid">{names.map((name) => userCard(name))}</div>
            )}
            <p className="panel-footnote">
              These buttons issue explicit operations to the existing Python clients.
            </p>
          </section>

          <section className="panel chat-panel">
            <div className="panel-heading chat-heading">
              <div>
                <p className="section-kicker">PEER CHANNEL</p>
                <h2>Conversation</h2>
              </div>
              {activeUsers.length > 0 ? (
                <span className="channel-state"><i /> Live session</span>
              ) : (
                <span className="channel-state is-idle">No active session</span>
              )}
            </div>
            <div className="chat-context">
              <span className="context-icon" aria-hidden="true">
                <svg viewBox="0 0 24 24" fill="none">
                  <rect x="4" y="10" width="16" height="11" rx="2" />
                  <path d="M8 10V7a4 4 0 0 1 8 0v3M12 14v3" />
                </svg>
              </span>
              <div>
                <strong>{activeUsers.length === 2 ? "Python peer session established" : "Waiting for both clients"}</strong>
                <span>Direct chat · message frames handled by the Python record layer</span>
              </div>
            </div>

            <div className="messages" aria-live="polite">
              {transcript.length === 0 ? (
                <div className="empty-chat">
                  <span className="empty-chat-icon" aria-hidden="true">
                    <svg viewBox="0 0 24 24" fill="none">
                      <path d="M20 11.5a7.5 7.5 0 0 1-7.5 7.5H6l-2 2v-6a7.5 7.5 0 1 1 16-3.5Z" />
                      <path d="M8 11h.01M12 11h.01M16 11h.01" />
                    </svg>
                  </span>
                  <strong>No messages in this view</strong>
                  <span>Connect Alice and Bob, then start a chat to send real messages.</span>
                </div>
              ) : (
                transcript.map((message) => (
                  <div className={`message-row ${message.sender === activeSelection ? "is-own" : ""}`} key={message.id}>
                    <span className={`message-avatar avatar-${message.sender?.toLowerCase() ?? "alice"}`}>
                      {message.sender?.slice(0, 1) ?? "?"}
                    </span>
                    <div className="message-content">
                      <div className="message-meta">
                        <strong>{message.sender}</strong>
                        <time>{eventTime(message.at)}</time>
                      </div>
                      <p>{message.text}</p>
                    </div>
                  </div>
                ))
              )}
            </div>

            <form className="composer" onSubmit={(event) => void sendMessage(event)}>
              <label className="composer-user" htmlFor="sender">
                <span>Sending as</span>
                <select
                  id="sender"
                  value={activeSelection}
                  disabled={activeUsers.length === 0 || busy !== null || spamActive}
                  onChange={(event) => setSelectedUser(event.target.value)}
                >
                  {activeUsers.map((user) => <option key={user.name} value={user.name}>{user.name}</option>)}
                </select>
              </label>
              <input
                aria-label="Chat message"
                maxLength={200}
                value={draft}
                onChange={(event) => setDraft(event.target.value)}
                placeholder={activeUsers.length ? "Write a message…" : "A live session is needed to chat"}
                disabled={activeUsers.length === 0 || busy !== null || spamActive}
              />
              <button
                className="send-button"
                type="submit"
                disabled={!draft.trim() || activeUsers.length === 0 || busy !== null || spamActive}
                aria-label="Send message"
              >
                <svg viewBox="0 0 24 24" fill="none" aria-hidden="true">
                  <path d="m21 3-7.2 18-3.8-7-7-3.8L21 3Z" />
                  <path d="M10 14 21 3" />
                </svg>
              </button>
            </form>
            <div className={`composer-caption ${new TextEncoder().encode(draft).length > 200 ? "is-over-limit" : ""}`}>
              {new TextEncoder().encode(draft).length} / 200 UTF-8 bytes · delivered through the active peer session
            </div>
          </section>
        </div>

        <aside className="right-column">
          <section className="panel controls-panel">
            <div className="panel-heading">
              <div>
                <p className="section-kicker">SESSION CONTROLS</p>
                <h2>Move or end</h2>
              </div>
              <span className="control-icon" aria-hidden="true">⌘</span>
            </div>
            {activeUsers.length ? (
              <>
                <label className="control-label" htmlFor="control-user">Control as</label>
                <select
                  id="control-user"
                  className="control-select"
                  value={activeSelection}
                  onChange={(event) => setSelectedUser(event.target.value)}
                  disabled={busy !== null}
                >
                  {activeUsers.map((user) => <option key={user.name} value={user.name}>{user.name}</option>)}
                </select>
                <button
                  className="button button-primary button-wide"
                  disabled={busy !== null}
                  onClick={() => void act("migrate", "/api/migrate", { user: activeSelection })}
                >
                  <span className="button-symbol" aria-hidden="true">↗</span>
                  Migrate session
                </button>
                <button
                  className="button button-danger button-wide"
                  disabled={busy !== null}
                  onClick={() => void act("end", "/api/end", { user: activeSelection })}
                >
                  End chat
                </button>
                <p className="control-note">
                  Migration asks the Python client to open a new local endpoint and resume the current session.
                </p>
              </>
            ) : (
              <div className="control-empty">
                <span className="empty-control-mark" aria-hidden="true">↗</span>
                <p>Migration and end controls become available after a peer session is established.</p>
              </div>
            )}
            <div className="demo-divider" />
            <div className="demo-controls">
              <p className="section-kicker">LIVE TRAFFIC DEMOS</p>
              <h3>Numbered message stream</h3>
              <p className="demo-copy">
                Send 200 real numbered messages through the selected Python client. Migration remains available while they are in flight.
              </p>
              <button
                className="button button-primary button-wide"
                disabled={activeUsers.length !== 2 || busy !== null || demoActive}
                onClick={() => void act("spam-demo", "/api/spam", { user: activeSelection })}
              >
                {spamActive ? "Sending numbered messages…" : "Send 200 numbered messages"}
              </button>
              <p className="demo-status" aria-live="polite">{demoStatusText(demo)}</p>

              <h3 className="demo-subheading">Bounded local flood demo</h3>
              <p className="demo-warning" role="note">
                Local attack demo only. Fixed short traffic targets the active exposed chat endpoint on this machine; no host or port can be entered.
              </p>
              <div className="button-row demo-actions">
                <button
                  className="button button-secondary"
                  disabled={activeUsers.length !== 2 || busy !== null || demoActive}
                  onClick={() => void act("flood-conn", "/api/flood", { mode: "conn" })}
                >
                  Connection traffic
                </button>
                <button
                  className="button button-secondary"
                  disabled={activeUsers.length !== 2 || busy !== null || demoActive}
                  onClick={() => void act("flood-garbage", "/api/flood", { mode: "garbage" })}
                >
                  Garbage frames
                </button>
              </div>
              <p className="demo-caption">Fixed 10 attempts/second for at most 3 seconds. Risk and migration results appear only when Python reports them.</p>
            </div>
          </section>

          <section className="panel risk-panel">
            <div className="panel-heading">
              <div>
                <p className="section-kicker">LIVE OBSERVABILITY</p>
                <h2>Risk signal</h2>
              </div>
              <span className="pulse-mark" aria-hidden="true" />
            </div>
            {composerUser?.risk ? (
              <>
                <div className="metric-grid">
                  <Metric label="New connections" value={composerUser.risk.c} />
                  <Metric label="Invalid frames" value={composerUser.risk.i} />
                  <Metric label="No first frame" value={composerUser.risk.u} />
                  <Metric label="Pressure" value={composerUser.risk.pressure.toFixed(2)} />
                </div>
                <div className="score-line">
                  <span>Latest risk score</span>
                  <strong>{composerUser.risk.score.toFixed(2)}</strong>
                </div>
                <p className="panel-footnote">Latest sample emitted by the active Python endpoint monitor.</p>
              </>
            ) : (
              <div className="no-sample">
                <span className="sample-line" />
                <p>No sample yet. The Python monitor reports while a client owns an exposed chat endpoint.</p>
              </div>
            )}
          </section>

          <section className="panel activity-panel">
            <div className="panel-heading">
              <div>
                <p className="section-kicker">EVENT STREAM</p>
                <h2>What happened</h2>
              </div>
              <span className="event-count">{activity.length.toString().padStart(2, "0")}</span>
            </div>
            {activity.length === 0 ? (
              <p className="activity-empty">No activity recorded. Events appear here when the local clients do real work.</p>
            ) : (
              <ol className="activity-list">
                {activity.map((event) => (
                  <li key={event.id}>
                    <span className={`activity-marker marker-${event.type.startsWith("migration") ? "move" : "base"}`} />
                    <div>
                      <p>{eventLabel(event)}</p>
                      <time>{eventTime(event.at)}</time>
                    </div>
                  </li>
                ))}
              </ol>
            )}
            <div className="event-footnote"><span /> Events are reported by Python, not simulated.</div>
          </section>
        </aside>
      </section>

      <footer className="footer">
        <span>Secure IM · local showcase</span>
        <span>Python owns protocol state and cryptographic operations</span>
      </footer>
    </main>
  );
}

function Metric({ label, value }: { label: string; value: number | string }) {
  return (
    <div className="metric">
      <span>{label}</span>
      <strong>{value}</strong>
    </div>
  );
}
