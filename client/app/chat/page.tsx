import ChatBox from "@/components/chat/ChatBox";

export default function ChatPage() {
  return (
    <div className="h-screen flex flex-col bg-zinc-50 dark:bg-black text-zinc-900 dark:text-zinc-100">
      <ChatBox />
    </div>
  );
}
