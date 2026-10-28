import Link from "next/link";
import { Suspense } from "react";
import { SignInButton, SignUpButton, Show, UserButton } from "@clerk/nextjs";
import ThemeToggle from "@/components/ThemeToggle";

const YEAR = new Date().getFullYear();

export default function HomePage() {
  return (
    <main className="min-h-screen bg-white dark:bg-black text-zinc-900 dark:text-zinc-100">
      {/* Nav */}
      <nav className="flex items-center justify-between px-6 py-4 max-w-6xl mx-auto">
        <Link href="/" className="text-xl font-bold tracking-tight">
          CodeGuard
        </Link>
        <div className="flex items-center gap-3">
          <ThemeToggle />
          <Suspense>
            <Show when="signed-out">
              <SignInButton>
                <button className="text-sm font-medium text-zinc-700 dark:text-zinc-300 hover:text-blue-600 transition">
                  Log in
                </button>
              </SignInButton>
              <SignUpButton>
                <button className="px-4 py-2 rounded-lg bg-blue-600 text-white text-sm font-medium hover:bg-blue-700 transition">
                  Sign up
                </button>
              </SignUpButton>
            </Show>
            <Show when="signed-in">
              <UserButton afterSignOutUrl="/" />
            </Show>
          </Suspense>
        </div>
      </nav>

      {/* Hero */}
      <section className="px-6 pt-16 pb-24 max-w-4xl mx-auto text-center">
        <span className="inline-block text-xs font-medium px-3 py-1 rounded-full bg-blue-50 dark:bg-blue-950/50 text-blue-700 dark:text-blue-300 mb-6">
          AI-powered code security
        </span>

        <h1 className="text-5xl md:text-6xl font-bold tracking-tight mb-6">
          Ship secure code.
          <br />
          <span className="text-blue-600">Without the busywork.</span>
        </h1>

        <p className="text-lg text-zinc-600 dark:text-zinc-400 mb-10 max-w-2xl mx-auto">
          CodeGuard finds vulnerabilities in your code before they hit
          production. Ask questions in plain English, get fixes in seconds.
        </p>

        {/* Two buttons */}
        {/* Two buttons — hide sign-up/sign-in when signed in, link to chat instead */}
        <Suspense>
          <Show when="signed-out">
            <div className="flex flex-wrap items-center justify-center gap-3">
              <SignUpButton>
                <button className="px-6 py-3 rounded-lg bg-blue-600 text-white font-medium hover:bg-blue-700 transition">
                  Get started
                </button>
              </SignUpButton>
              <SignInButton>
                <button className="px-6 py-3 rounded-lg border border-zinc-300 dark:border-zinc-700 hover:bg-zinc-100 dark:hover:bg-zinc-800 transition">
                  Log in
                </button>
              </SignInButton>
            </div>
          </Show>
          <Show when="signed-in">
            <div className="flex flex-wrap items-center justify-center gap-3">
              <Link
                href="/chat"
                className="px-6 py-3 rounded-lg bg-blue-600 text-white font-medium hover:bg-blue-700 transition"
              >
                Open CodeGuard
              </Link>
            </div>
          </Show>
        </Suspense>
      </section>

      {/* Features */}
      <section className="px-6 pb-24 max-w-6xl mx-auto grid md:grid-cols-3 gap-6">
        {[
          {
            title: "Real-time scanning",
            desc: "Detect SQL injection, XSS, secrets, and more as you type.",
          },
          {
            title: "AI explanations",
            desc: "Ask why something is risky and get a fix in plain English.",
          },
          {
            title: "Team ready",
            desc: "Share findings, track fixes, and keep everyone in sync.",
          },
        ].map((f) => (
          <div
            key={f.title}
            className="p-6 rounded-2xl border border-zinc-200 dark:border-zinc-800 bg-white dark:bg-zinc-950"
          >
            <h3 className="font-semibold mb-2">{f.title}</h3>
            <p className="text-sm text-zinc-600 dark:text-zinc-400">
              {f.desc}
            </p>
          </div>
        ))}
      </section>

      {/* Footer */}
      <footer className="px-6 py-8 border-t border-zinc-200 dark:border-zinc-800 text-center text-sm text-zinc-500">
        © {YEAR} CodeGuard
      </footer>
    </main>
  );
}