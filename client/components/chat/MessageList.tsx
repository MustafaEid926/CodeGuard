"use client";

import { useEffect, useRef } from "react";
import MessageBubble from "./MessageBubble";
import type { Message } from "./ChatBox";

export default function MessageList({
  messages,
  loading,
  activeId,
}: {
  messages: Message[];
  loading: boolean;
  activeId: string | null;
}) {
  const bottomRef = useRef<HTMLDivElement>(null);
  const lastCount = useRef(0);

  useEffect(() => {
    if (messages.length > lastCount.current) {
      bottomRef.current?.scrollIntoView({ behavior: "smooth" });
    }
    lastCount.current = messages.length;
  }, [messages, loading]);

  return (
    <div className="flex-1 overflow-y-auto px-4 py-6 space-y-4">
      {messages.length === 0 && (
        <div className="text-center text-sm text-zinc-500 mt-20">
          Ask CodeGuard anything to get started.
        </div>
      )}
      {messages.map((m) => (
        <div key={m.id} id={`msg-${m.id}`}>
          <MessageBubble message={m} highlight={activeId === m.id} />
        </div>
      ))}
      <div ref={bottomRef} />
    </div>
  );
}