"use client";

import { useState, useRef, useEffect } from "react";
import Link from "next/link";
import MessageList from "./MessageList";
import ChatInput from "./ChatInput";
import ThemeToggle from "../ThemeToggle";
import ChatSidebar from "./ChatSidebar";

export type Message = {
  id: string;
  role: "user" | "assistant";
  content: string;
};

export type Conversation = {
  id: string;
  title: string;
  createdAt: number;
  updatedAt: number;
  messages: Message[];
};

const STORAGE_KEY = "codeguard-chats";

const FAKE_REPLIES = [
  "I am a mock reply. Once your backend is connected, I will respond with real AI.",
  "Got it. This is a placeholder response from the frontend.",
  "Working as expected - no backend yet, so I am improvising.",
  "Good question! Hook up /chat on your server to get real answers.",
  "Sure - once CodeGuard has a backend, I will be much smarter.",
];

function newConversation(): Conversation {
  const now = Date.now();
  return {
    id: crypto.randomUUID(),
    title: "New chat",
    createdAt: now,
    updatedAt: now,
    messages: [],
  };
}

export default function ChatBox() {
  const [conversations, setConversations] = useState<Conversation[]>([]);
  const [conversationId, setConversationId] = useState<string | null>(null);
  const [activeMsgId, setActiveMsgId] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const abortRef = useRef(false);

  // Load on mount
 useEffect(() => {
  /* eslint-disable react-hooks/set-state-in-effect */
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    const saved: Conversation[] = raw ? JSON.parse(raw) : [];
    if (saved.length > 0) {
      setConversations(saved);
      setConversationId(saved[0].id);
    } else {
      const fresh = newConversation();
      setConversations([fresh]);
      setConversationId(fresh.id);
    }
  } catch {
    const fresh = newConversation();
    setConversations([fresh]);
    setConversationId(fresh.id);
  }
  /* eslint-enable react-hooks/set-state-in-effect */
}, []);
  // Persist on change
  useEffect(() => {
    if (conversations.length === 0) return;
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(conversations));
    } catch {}
  }, [conversations]);

  const active = conversations.find((c) => c.id === conversationId) ?? null;

  function updateActive(mutate: (c: Conversation) => Conversation) {
    setConversations((prev) =>
      prev.map((c) => (c.id === conversationId ? mutate(c) : c))
    );
  }

  function newChat() {
    const fresh = newConversation();
    setConversations((prev) => [fresh, ...prev]);
    setConversationId(fresh.id);
    setActiveMsgId(null);
    setSidebarOpen(false);
  }

  function selectConversation(id: string) {
    setConversationId(id);
    setActiveMsgId(null);
    setSidebarOpen(false);
  }

  function deleteConversation(id: string) {
    setConversations((prev) => {
      const next = prev.filter((c) => c.id !== id);
      if (id === conversationId) {
        if (next.length > 0) setConversationId(next[0].id);
        else {
          const fresh = newConversation();
          next.push(fresh);
          setConversationId(fresh.id);
        }
      }
      return next;
    });
  }

  function jumpToMessage(id: string) {
    setActiveMsgId(id);
    const el = document.getElementById(`msg-${id}`);
    if (el) {
      el.scrollIntoView({ behavior: "smooth", block: "center" });
      setTimeout(() => setActiveMsgId(null), 1500);
    }
    setSidebarOpen(false);
  }

  async function send(text: string) {
    if (!text.trim() || loading || !active) return;

    const userMsg: Message = {
      id: crypto.randomUUID(),
      role: "user",
      content: text,
    };
    const assistantId = crypto.randomUUID();
    const assistantMsg: Message = {
      id: assistantId,
      role: "assistant",
      content: "",
    };

    updateActive((c) => ({
      ...c,
      title:
        c.messages.length === 0
          ? text.slice(0, 40) + (text.length > 40 ? "..." : "")
          : c.title,
      messages: [...c.messages, userMsg, assistantMsg],
      updatedAt: Date.now(),
    }));

    setLoading(true);
    abortRef.current = false;

    const reply = FAKE_REPLIES[Math.floor(Math.random() * FAKE_REPLIES.length)];
    const words = reply.split(" ");

    for (const w of words) {
      if (abortRef.current) break;
      await new Promise((r) => setTimeout(r, 70));
      updateActive((c) => ({
        ...c,
        messages: c.messages.map((m) =>
          m.id === assistantId ? { ...m, content: m.content + w + " " } : m
        ),
      }));
    }

    setLoading(false);
  }

  function stop() {
    abortRef.current = true;
    setLoading(false);
  }

  return (
    <div className="flex-1 flex w-full">
      <ChatSidebar
        conversations={conversations}
        activeConversationId={conversationId}
        onSelectConversation={selectConversation}
        onNewChat={newChat}
        onDeleteConversation={deleteConversation}
        messages={active?.messages ?? []}
        activeMessageId={activeMsgId}
        onJumpToMessage={jumpToMessage}
        open={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
      />

      <div className="flex-1 flex flex-col max-w-3xl mx-auto w-full">
        <header className="p-4 border-b border-zinc-200 dark:border-zinc-800 flex items-center justify-between">
          <div className="flex items-center gap-3">
            <button
              onClick={() => setSidebarOpen(true)}
              className="md:hidden text-sm px-3 py-2 rounded-lg border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800"
              aria-label="Open sidebar"
            >
              ☰
            </button>
            <Link
              href="/"
              className="text-sm text-zinc-500 hover:text-zinc-900 dark:hover:text-zinc-100"
            >
              Back
            </Link>
            <h1 className="text-lg font-semibold truncate max-w-[40ch]">
              {active?.title ?? "CodeGuard AI"}
            </h1>
          </div>
          <div className="flex items-center gap-2">
            <ThemeToggle />
          </div>
        </header>

        <MessageList
          messages={active?.messages ?? []}
          loading={loading}
          activeId={activeMsgId}
        />
        <ChatInput onSend={send} onStop={stop} loading={loading} />
      </div>
    </div>
  );
}