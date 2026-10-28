import type { Message } from "./ChatBox";
import Markdown from "./Markdown";

export default function MessageBubble({
  message,
  highlight = false,
}: {
  message: Message;
  highlight?: boolean;
}) {
  const isUser = message.role === "user";
  const bubbleClass = isUser
    ? "bg-blue-600 text-white items-end"
    : "bg-zinc-100 dark:bg-zinc-800 text-zinc-900 dark:text-zinc-100 items-start";

  return (
    <div className={`flex ${isUser ? "justify-end" : "justify-start"}`}>
      <div
        className={`max-w-[90%] rounded-2xl px-4 py-2 text-sm transition-all duration-300 ${bubbleClass} ${
          highlight
            ? "ring-2 ring-yellow-400 ring-offset-2 ring-offset-white dark:ring-offset-black"
            : ""
        }`}
      >
        {isUser || !message.content ? (
          <div className="whitespace-pre-wrap">
            {message.content || (
              <span className="inline-block w-2 h-4 bg-zinc-400 animate-pulse" />
            )}
          </div>
        ) : (
          <Markdown content={message.content} />
        )}
      </div>
    </div>
  );
}
