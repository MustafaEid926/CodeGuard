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

const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8001";
const PROVIDER = process.env.NEXT_PUBLIC_LLM_PROVIDER ?? "google";

async function streamChat(
  text: string,
  provider: string,
  model: string,
  onDelta: (chunk: string) => void,
  signal?: AbortSignal
): Promise<void> {
  const res = await fetch(`${API_URL}/api/v1/llm/stream`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      message: text,
      history: [],
      provider,
      model: model === "auto" ? undefined : model,
    }),
    signal,
  });

  if (!res.ok || !res.body) {
    throw new Error(`Backend ${res.status}`);
  }

  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let currentEvent = "data";

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const events = buffer.split("\n\n");
    buffer = events.pop() ?? "";
    for (const ev of events) {
      for (const line of ev.split("\n")) {
        if (line.startsWith("event: ")) {
          currentEvent = line.slice(7).trim();
        } else if (line.startsWith("data: ")) {
          const chunk = line.slice(6);
          const text = safeJsonParse(chunk, chunk);
          if (currentEvent === "notice") {
            onDelta(`\nℹ️ ${text}\n`);
          } else if (currentEvent === "error" || currentEvent === "all-failed") {
            onDelta(`\n⚠️ ${text}\n`);
          } else {
            onDelta(text);
          }
        }
      }
    }
    currentEvent = "data";
  }
}

function safeJsonParse(text: string, fallback: string): string {
  try {
    const value = JSON.parse(text);
    return typeof value === "string" ? value : text;
  } catch {
    return fallback;
  }
}

const FALLBACK_REPLIES = [
  "(Backend unreachable - showing a fallback reply. Start the FastAPI server on port 8001.)",
];

export type ModelOption = { provider: string; id: string; label: string };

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
  const [models, setModels] = useState<ModelOption[]>([
    { provider: "auto", id: "auto", label: "Auto (OmniRoute)" },
  ]);
  const [selectedModel, setSelectedModel] = useState<string>("auto");
  const [modelMenuOpen, setModelMenuOpen] = useState(false);
  const abortRef = useRef(false);
  const signalRef = useRef<AbortController | null>(null);
  const menuRef = useRef<HTMLDivElement | null>(null);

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

  // Load available models from backend
  useEffect(() => {
    fetch(`${API_URL}/api/v1/llm/models`)
      .then((r) => r.json())
      .then((json) => {
        if (json?.data?.length) setModels(json.data);
      })
      .catch(() => {});
  }, []);

  // Close model menu on outside click
  useEffect(() => {
    if (!modelMenuOpen) return;
    function onDocClick(e: MouseEvent) {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setModelMenuOpen(false);
      }
    }
    document.addEventListener("mousedown", onDocClick);
    return () => document.removeEventListener("mousedown", onDocClick);
  }, [modelMenuOpen]);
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

    // Real backend call (SSE stream), with fallback text if backend is down
    let failed = false;

    try {
      const controller = new AbortController();
      signalRef.current = controller;
      await streamChat(
        text,
        models.find((m) => m.id === selectedModel)?.provider ?? "auto",
        selectedModel,
        (chunk) => {
          updateActive((c) => ({
            ...c,
            messages: c.messages.map((m) =>
              m.id === assistantId ? { ...m, content: m.content + chunk } : m
            ),
          }));
        },
        controller.signal
      );
    } catch {
      failed = true;
    }

    if (failed || abortRef.current) {
      const reply = FALLBACK_REPLIES[0];
      const words = reply.split(" ");
      for (const w of words) {
        if (abortRef.current) break;
        await new Promise((r) => setTimeout(r, 40));
        updateActive((c) => ({
          ...c,
          messages: c.messages.map((m) =>
            m.id === assistantId ? { ...m, content: m.content + w + " " } : m
          ),
        }));
      }
    }

    setLoading(false);
  }

  function stop() {
    abortRef.current = true;
    signalRef.current?.abort();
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
            <div ref={menuRef} className="relative">
              <button
                onClick={() => setModelMenuOpen((o) => !o)}
                className="px-3 py-1.5 text-sm rounded-lg border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 flex items-center gap-1.5"
              >
                {models.find((m) => m.id === selectedModel)?.label ?? "Auto"}
                <span className="text-xs">▾</span>
              </button>
              {modelMenuOpen && (
                <div className="absolute right-0 mt-2 w-72 max-h-80 overflow-y-auto rounded-xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950 shadow-lg z-50">
                  {models.map((m) => (
                    <button
                      key={m.provider + m.id}
                      onClick={() => {
                        setSelectedModel(m.id);
                        setModelMenuOpen(false);
                      }}
                      className={`w-full text-left px-4 py-2 text-sm hover:bg-zinc-100 dark:hover:bg-zinc-800 ${
                        m.id === selectedModel
                          ? "text-blue-600 dark:text-blue-400"
                          : "text-zinc-700 dark:text-zinc-300"
                      }`}
                    >
                      {m.label}
                      <span className="block text-xs text-zinc-400">{m.provider}</span>
                    </button>
                  ))}
                </div>
              )}
            </div>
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