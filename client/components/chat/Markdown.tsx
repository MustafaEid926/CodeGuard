"use client";

import { memo, useState, useCallback, isValidElement, useRef, useEffect } from "react";
import ReactMarkdown from "react-markdown";
import remarkGfm from "remark-gfm";
import rehypeHighlight from "rehype-highlight";
import "highlight.js/styles/github-dark.css";

function extractText(node: React.ReactNode): string {
  if (node === null || node === undefined || node === false || node === true) return "";
  if (typeof node === "string" || typeof node === "number") return String(node);
  if (Array.isArray(node)) return node.map(extractText).join("");
  if (isValidElement(node)) {
    return extractText((node.props as { children?: React.ReactNode }).children);
  }
  return "";
}

const CopyIcon = () => (
  <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden>
    <path d="M0 6.75C0 5.784.784 5 1.75 5h1.5a.75.75 0 0 1 0 1.5h-1.5a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-1.5a.75.75 0 0 1 1.5 0v1.5A1.75 1.75 0 0 1 9.25 16h-7.5A1.75 1.75 0 0 1 0 14.25Z M5 1.75C5 .784 5.784 0 6.75 0h7.5C15.216 0 16 .784 16 1.75v7.5A1.75 1.75 0 0 1 14.25 11h-7.5A1.75 1.75 0 0 1 5 9.25Zm1.75-.25a.25.25 0 0 0-.25.25v7.5c0 .138.112.25.25.25h7.5a.25.25 0 0 0 .25-.25v-7.5a.25.25 0 0 0-.25-.25Z" />
  </svg>
);

const DownloadIcon = () => (
  <svg width="14" height="14" viewBox="0 0 16 16" fill="currentColor" aria-hidden>
    <path d="M2.75 14A1.75 1.75 0 0 1 1 12.25v-2.5a.75.75 0 0 1 1.5 0v2.5c0 .138.112.25.25.25h10.5a.25.25 0 0 0 .25-.25v-2.5a.75.75 0 0 1 1.5 0v2.5A1.75 1.75 0 0 1 13.25 14Z M7.25 7.689V2a.75.75 0 0 1 1.5 0v5.689l1.97-1.969a.749.749 0 1 1 1.06 1.06l-3.25 3.25a.749.749 0 0 1-1.06 0L4.22 6.78a.749.749 0 1 1 1.06-1.06Z" />
  </svg>
);

const ChevronIcon = () => (
  <svg width="16" height="16" viewBox="0 0 16 16" fill="currentColor" aria-hidden>
    <path d="M12.78 5.22a.749.749 0 0 1 0 1.06l-4.25 4.25a.749.749 0 0 1-1.06 0L3.22 6.28a.749.749 0 1 1 1.06-1.06L8 8.939l3.72-3.719a.749.749 0 0 1 1.06 0Z" />
  </svg>
);

const EXT: Record<string, string> = {
  python: "py", javascript: "js", typescript: "ts", tsx: "tsx", jsx: "jsx",
  bash: "sh", shell: "sh", html: "html", css: "css", json: "json",
  sql: "sql", go: "go", rust: "rs", java: "java", cpp: "cpp", c: "c",
  csharp: "cs", php: "php", ruby: "rb", yaml: "yml", markdown: "md",
};

type CodeProps = {
  className?: string;
  children?: React.ReactNode;
  node?: unknown;
};

function CodeBlockImpl({ className, children }: Omit<CodeProps, "node">) {
  const [copied, setCopied] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);
  const atBottomRef = useRef(true);
  const raw = extractText(children);
  const lang = /language-(\S+)/.exec(className ?? "")?.[1] ?? "";

  useEffect(() => {
    // keep pinned to bottom while streaming (unless the user scrolled up)
    if (atBottomRef.current && scrollRef.current) {
      scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
    }
  });

  const onScroll = useCallback(() => {
    const el = scrollRef.current;
    if (!el) return;
    atBottomRef.current = el.scrollHeight - el.scrollTop - el.clientHeight < 40;
  }, []);

  const copy = useCallback(() => {
    navigator.clipboard?.writeText(raw).then(
      () => {
        setCopied(true);
        setTimeout(() => setCopied(false), 1500);
      },
      () => {}
    );
  }, [raw]);

  const download = useCallback(() => {
    const ext = EXT[lang] ?? "txt";
    const blob = new Blob([raw], { type: "text/plain;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `codeguard-snippet.${ext}`;
    a.click();
    URL.revokeObjectURL(url);
  }, [raw, lang]);

  return (
    <div className="relative my-3 rounded-xl overflow-hidden border border-zinc-700 bg-[#0d1117] text-left">
      <div className="flex items-center justify-between px-4 py-2 bg-[#161b22] border-b border-zinc-700">
        <span className="text-xs font-mono text-zinc-400">{lang || "code"}</span>
        <div className="flex items-center gap-4">
          <button
            onClick={copy}
            className="flex items-center gap-1.5 text-xs text-zinc-300 hover:text-white transition-colors"
            aria-label="Copy code"
          >
            {copied ? <span className="inline-flex items-center gap-1.5"><CopyIcon /> Copied!</span> : <span className="inline-flex items-center gap-1.5"><CopyIcon /> Copy</span>}
          </button>
          <button
            onClick={download}
            className="flex items-center gap-1.5 text-xs text-zinc-300 hover:text-white transition-colors"
            aria-label="Download code"
          >
            <DownloadIcon /> Download
          </button>
        </div>
      </div>

      <div
        ref={scrollRef}
        onScroll={onScroll}
        className="relative max-h-[26rem] overflow-y-auto"
      >
        <pre className="p-5 text-[13px] leading-[1.7] text-zinc-100">
          <code className="hljs font-mono bg-transparent">{children}</code>
        </pre>
        <button
          onClick={() => {
            const el = scrollRef.current;
            if (el) el.scrollTo({ top: el.scrollHeight, behavior: "smooth" });
          }}
          className="absolute bottom-3 right-3 w-8 h-8 rounded-full bg-zinc-700/80 text-zinc-200 hover:bg-zinc-600 flex items-center justify-center shadow-md"
          aria-label="Scroll to bottom"
        >
          <ChevronIcon />
        </button>
      </div>
    </div>
  );
}
const CodeBlock = memo(CodeBlockImpl);

function MarkdownImpl({ content }: { content: string }) {
  return (
    <ReactMarkdown
      remarkPlugins={[remarkGfm]}
      rehypePlugins={[[rehypeHighlight, { detect: true, ignoreMissing: true }]]}
      components={{
        code({ className, children }: CodeProps) {
          if (!className && !extractText(children).includes("\n")) {
            // inline code
            return (
              <code className="px-1.5 py-0.5 rounded-md bg-zinc-200/70 dark:bg-zinc-700 text-[0.85em] font-mono">
                {children}
              </code>
            );
          }
          if (className?.includes("language-")) {
            return <CodeBlock className={className}>{children}</CodeBlock>;
          }
          // multi-line code without a language tag
          return <CodeBlock>{children}</CodeBlock>;
        },
        ul: (props) => (
          <ul className="list-disc pl-5 my-2 space-y-1" {...props} />
        ),
        ol: (props) => (
          <ol className="list-decimal pl-5 my-2 space-y-1" {...props} />
        ),
        h1: (props) => (
          <h1 className="text-lg font-bold mt-4 mb-2" {...props} />
        ),
        h2: (props) => (
          <h2 className="text-base font-bold mt-4 mb-2" {...props} />
        ),
        h3: (props) => (
          <h3 className="text-sm font-semibold mt-3 mb-1.5" {...props} />
        ),
        blockquote: (props) => (
          <blockquote
            className="border-l-4 border-zinc-400 dark:border-zinc-600 pl-3 my-2 text-zinc-600 dark:text-zinc-400"
            {...props}
          />
        ),
        table: (props) => (
          <div className="overflow-x-auto my-2">
            <table
              className="text-xs border-collapse border border-zinc-300 dark:border-zinc-700"
              {...props}
            />
          </div>
        ),
        th: (props) => (
          <th
            className="border border-zinc-300 dark:border-zinc-700 px-2 py-1 bg-zinc-100 dark:bg-zinc-800 font-semibold"
            {...props}
          />
        ),
        td: (props) => (
          <td
            className="border border-zinc-300 dark:border-zinc-700 px-2 py-1"
            {...props}
          />
        ),
      }}
    >
      {content}
    </ReactMarkdown>
  );
}
const Markdown = memo(MarkdownImpl);
export default Markdown;
