"use client";

import type { Conversation, Message } from "./ChatBox";

function bucketFor(ts: number): string {
  const now = new Date();
  const d = new Date(ts);
  const diffDays = Math.floor(
    (new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime() -
      new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()) /
      86400000
  );
  if (diffDays <= 0) return "Today";
  if (diffDays === 1) return "Yesterday";
  if (diffDays <= 7) return "Previous 7 Days";
  if (diffDays <= 30) return "Previous 30 Days";
  return "Older";
}

const ORDER = [
  "Today",
  "Yesterday",
  "Previous 7 Days",
  "Previous 30 Days",
  "Older",
];

export default function ChatSidebar({
  conversations,
  activeConversationId,
  onSelectConversation,
  onNewChat,
  onDeleteConversation,
  messages,
  activeMessageId,
  onJumpToMessage,
  open,
  onClose,
}: {
  conversations: Conversation[];
  activeConversationId: string | null;
  onSelectConversation: (id: string) => void;
  onNewChat: () => void;
  onDeleteConversation: (id: string) => void;
  messages: Message[];
  activeMessageId: string | null;
  onJumpToMessage: (id: string) => void;
  open: boolean;
  onClose: () => void;
}) {
  const grouped: Record<string, Conversation[]> = {};
  for (const c of conversations) {
    const b = bucketFor(c.updatedAt);
    (grouped[b] ||= []).push(c);
  }
  for (const b of Object.keys(grouped)) {
    grouped[b].sort((a, z) => z.updatedAt - a.updatedAt);
  }

  return (
    <>
      {open && (
        <div
          onClick={onClose}
          className="fixed inset-0 bg-black/40 z-30 md:hidden"
        />
      )}

      <aside
        className={`fixed top-0 left-0 h-full w-72 bg-zinc-50 dark:bg-zinc-950 border-r border-zinc-200 dark:border-zinc-800 z-40 transform transition-transform flex flex-col ${
          open ? "translate-x-0" : "-translate-x-full"
        } md:translate-x-0 md:static md:z-auto`}
      >
        {/* New chat button */}
        <div className="p-3 border-b border-zinc-200 dark:border-zinc-800 shrink-0">
          <button
            onClick={onNewChat}
            className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-xl bg-blue-600 text-white text-sm font-medium hover:bg-blue-700 transition"
          >
            <span className="text-lg leading-none">+</span>
            New chat
          </button>
        </div>

        {/* Conversation list */}
        <div className="flex-1 overflow-y-auto p-2">
          {conversations.length === 0 ? (
            <p className="p-4 text-xs text-zinc-500">No conversations yet.</p>
          ) : (
            ORDER.map((bucket) => {
              const items = grouped[bucket];
              if (!items || items.length === 0) return null;
              return (
                <div key={bucket} className="mb-4">
                  <h3 className="px-3 py-1 text-[10px] uppercase tracking-wider text-zinc-500 font-semibold">
                    {bucket}
                  </h3>
                  <ul className="space-y-0.5">
                    {items.map((c) => (
                      <li key={c.id} className="group relative">
                        <button
                          onClick={() => onSelectConversation(c.id)}
                          className={`w-full text-left px-3 py-2 rounded-lg text-sm truncate pr-8 transition ${
                            activeConversationId === c.id
                              ? "bg-zinc-200 dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100"
                              : "hover:bg-zinc-100 dark:hover:bg-zinc-900 text-zinc-700 dark:text-zinc-300"
                          }`}
                        >
                          {c.title}
                        </button>
                        <button
                          onClick={(e) => {
                            e.stopPropagation();
                            if (confirm("Delete this chat?"))
                              onDeleteConversation(c.id);
                          }}
                          aria-label="Delete chat"
                          className="absolute right-1 top-1/2 -translate-y-1/2 opacity-0 group-hover:opacity-100 text-zinc-400 hover:text-red-500 text-xs px-2 py-1"
                        >
                          ✕
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              );
            })
          )}
        </div>

        {/* Current conversation messages */}
        {messages.length > 0 && (
          <div className="border-t border-zinc-200 dark:border-zinc-800 max-h-[40%] overflow-y-auto shrink-0">
            <h3 className="px-3 py-2 text-[10px] uppercase tracking-wider text-zinc-500 font-semibold sticky top-0 bg-zinc-50 dark:bg-zinc-950">
              This conversation
            </h3>
            <ul className="p-2 space-y-1">
              {messages.map((m, i) => (
                <li key={m.id}>
                  <button
                    onClick={() => onJumpToMessage(m.id)}
                    className={`w-full text-left px-3 py-2 rounded-lg text-xs transition ${
                      activeMessageId === m.id
                        ? "bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300"
                        : "hover:bg-zinc-100 dark:hover:bg-zinc-800 text-zinc-700 dark:text-zinc-300"
                    }`}
                  >
                    <div className="flex items-center justify-between mb-1">
                      <span
                        className={`font-medium ${
                          m.role === "user"
                            ? "text-blue-600 dark:text-blue-400"
                            : "text-zinc-500"
                        }`}
                      >
                        {m.role === "user" ? "You" : "AI"}
                      </span>
                      <span className="text-[10px] text-zinc-400">
                        #{i + 1}
                      </span>
                    </div>
                    <p className="line-clamp-2 text-zinc-600 dark:text-zinc-400">
                      {m.content.slice(0, 80) || "(streaming...)"}
                    </p>
                  </button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </aside>
    </>
  );
}