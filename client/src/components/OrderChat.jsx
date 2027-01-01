import { useCallback, useEffect, useRef, useState } from "react";
import { getOrderMessages, sendOrderMessage } from "../api/orders";
import { useSocketConnected, useSocketEvent } from "../realtime/socket";
import "./OrderChat.css";

const MAX = 500;
const errorText = (err, fallback) => err.response?.data?.message || fallback;
const shortTime = (d) =>
  new Date(d).toLocaleString("en-GB", { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" });

function Messages({ orderId, otherName }) {
  const [messages, setMessages] = useState(null);
  const [closed, setClosed] = useState(false);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const list = useRef(null);
  const live = useSocketConnected();

  const load = useCallback(
    () =>
      getOrderMessages(orderId)
        .then((d) => {
          setMessages(d.messages);
          setClosed(d.closed);
          setError("");
        })
        .catch((err) => setError(errorText(err, "Could not load the messages"))),
    [orderId]
  );

  // Also after the live connection comes back: something may have been missed
  useEffect(() => { load(); }, [load, live]);
  useSocketEvent("order:message", (m) => { if (m.orderId === orderId) load(); });
  useSocketEvent("order:updated", (o) => { if (o._id === orderId) load(); });

  useEffect(() => {
    if (list.current) list.current.scrollTop = list.current.scrollHeight;
  }, [messages]);

  const send = async () => {
    const body = text.trim();
    if (!body || busy) return;
    setBusy(true);
    setError("");
    try {
      await sendOrderMessage(orderId, body);
      setText("");
      await load();
    } catch (err) {
      setError(errorText(err, "Could not send your message"));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="kk-order-chat__panel">
      <div className="kk-order-chat__list" ref={list} role="log" aria-label={`Messages with ${otherName}`}>
        {!messages && !error && <p className="kk-order-chat__hint">Loading messages…</p>}
        {messages?.length === 0 && <p className="kk-order-chat__hint">No messages yet.</p>}
        {messages?.map((m) => (
          <div key={m.id} className={`kk-order-chat__msg${m.mine ? " kk-order-chat__msg--mine" : ""}`}>
            <p className="kk-order-chat__text">{m.text}</p>
            <span className="kk-order-chat__time">{m.mine ? "You" : otherName} · {shortTime(m.createdAt)}</span>
          </div>
        ))}
      </div>

      {error && <div className="kk-order-chat__error" role="alert">{error}</div>}

      {closed ? (
        <p className="kk-order-chat__hint">This chat is closed.</p>
      ) : (
        <div className="kk-order-chat__form">
          <input
            className="kk-input"
            placeholder={`Message ${otherName}…`}
            aria-label={`Message ${otherName}`}
            maxLength={MAX}
            value={text}
            onChange={(e) => setText(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && !e.nativeEvent.isComposing && send()}
          />
          <button className="kk-btn kk-btn--primary kk-btn--sm" onClick={send} disabled={busy || !text.trim()}>
            {busy ? "Sending…" : "Send"}
          </button>
        </div>
      )}
    </div>
  );
}

/**
 * Chat between a customer and the restaurant about one order. The messages
 * are only loaded when it is opened.
 */
export default function OrderChat({ orderId, otherName }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="kk-order-chat">
      <button className="kk-btn kk-btn--secondary kk-btn--sm" onClick={() => setOpen(!open)} aria-expanded={open}>
        {open ? "Close chat" : `💬 Chat with ${otherName}`}
      </button>
      {open && <Messages orderId={orderId} otherName={otherName} />}
    </div>
  );
}
