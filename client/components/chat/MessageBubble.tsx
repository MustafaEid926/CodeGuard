import type { Message } from "./ChatBox";

export default function MessageBubble({
  message,
  highlight = false,
}: {
  message: Message;
  highlight?: boolean;
}) {
  const isUser = message.role === "user";
  return (
    <div className={`flex ${isUser ? "justify-end" : "justify-start"}`}>
      <div
        className={`max-w-[80%] rounded-2xl px-4 py-2 text-sm whitespace-pre-wrap transition-all duration-300 ${
          isUser
            ? "bg-blue-600 text-white"
            : "bg-zinc-100 dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100"
        } ${
          highlight
            ? "ring-2 ring-yellow-400 ring-offset-2 ring-offset-white dark:ring-offset-black"
            : ""
        }`}
      >
        {message.content || (
          <span className="inline-block w-2 h-4 bg-zinc-400 animate-pulse" />
        )}
      </div>
    </div>
  );
}