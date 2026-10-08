"use client";

import { useState, useRef, useEffect } from "react";
import { useRouter, useSearchParams } from "next/navigation";
import Link from "next/link";

const OTP_LENGTH = 6;

export default function VerifyForm() {
  const router = useRouter();
  const searchParams = useSearchParams();
  const email = searchParams.get("email") || "";
  const mode = searchParams.get("mode") || "register"; // "register" | "reset"

  const [otp, setOtp] = useState<string[]>(Array(OTP_LENGTH).fill(""));
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState(false);
  const [countdown, setCountdown] = useState(60);

  const canResend = countdown === 0;
  const inputsRef = useRef<(HTMLInputElement | null)[]>([]);

  // Countdown timer
  useEffect(() => {
    if (countdown === 0) return;
    const t = setTimeout(() => setCountdown((c) => c - 1), 1000);
    return () => clearTimeout(t);
  }, [countdown]);

  // Focus first box on mount
  useEffect(() => {
    inputsRef.current[0]?.focus();
  }, []);

  function handleChange(index: number, value: string) {
    if (!/^\d*$/.test(value)) return; // digits only

    const next = [...otp];
    next[index] = value.slice(-1);
    setOtp(next);
    setError(null);

    if (value && index < OTP_LENGTH - 1) {
      inputsRef.current[index + 1]?.focus();
    }
  }

  function handleKeyDown(index: number, e: React.KeyboardEvent) {
    if (e.key === "Backspace" && !otp[index] && index > 0) {
      inputsRef.current[index - 1]?.focus();
    }
  }

  function handlePaste(e: React.ClipboardEvent) {
    e.preventDefault();
    const pasted = e.clipboardData
      .getData("text")
      .replace(/\D/g, "")
      .slice(0, OTP_LENGTH);
    if (!pasted) return;
    const next = Array(OTP_LENGTH).fill("");
    for (let i = 0; i < pasted.length; i++) next[i] = pasted[i];
    setOtp(next);
    inputsRef.current[Math.min(pasted.length, OTP_LENGTH - 1)]?.focus();
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);

    const code = otp.join("");
    if (code.length !== OTP_LENGTH) {
      setError("Please enter all 6 digits");
      return;
    }

    setLoading(true);
    try {
      // TODO: replace with real API call when backend is ready
      await new Promise((r) => setTimeout(r, 600));

      // Mock: accept any code, but log it
      console.log(`[MOCK] Verifying ${email} with code ${code}`);
      // Demo rule so you can see the error state: reject "000000"
      if (code === "000000") {
        throw new Error("Invalid or expired code");
      }

      setSuccess(true);
      setTimeout(() => {
        if (mode === "reset") {
          router.push(`/reset-password?email=${encodeURIComponent(email)}`);
        } else {
          router.push("/login");
        }
      }, 1500);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setLoading(false);
    }
  }

  async function handleResend() {
    setCountdown(60);
    setError(null);
    try {
      // TODO: replace with real API call
      await new Promise((r) => setTimeout(r, 400));
      console.log(`[MOCK] Resent OTP to ${email}`);
    } catch {
      setError("Failed to resend code. Try again.");
    }
  }

  // No email in URL
  if (!email) {
    return (
      <div className="w-full max-w-md">
        <div className="bg-white dark:bg-zinc-900 rounded-2xl shadow-lg p-8 border border-zinc-200 dark:border-zinc-800 text-center">
          <p className="text-sm text-zinc-500 mb-4">
            No email provided. Please register first.
          </p>
          <Link
            href="/register"
            className="text-blue-600 hover:underline text-sm"
          >
            Go to Register
          </Link>
        </div>
      </div>
    );
  }

  // Success screen
  if (success) {
    return (
      <div className="w-full max-w-md">
        <div className="bg-white dark:bg-zinc-900 rounded-2xl shadow-lg p-8 border border-zinc-200 dark:border-zinc-800 text-center">
          <div className="text-4xl mb-4">OK</div>
          <h1 className="text-xl font-bold mb-2">
            {mode === "reset" ? "Code confirmed!" : "Email Verified!"}
          </h1>
          <p className="text-sm text-zinc-500">
            {mode === "reset"
              ? "Redirecting to reset password..."
              : "Redirecting to login..."}
          </p>
        </div>
      </div>
    );
  }

  return (
    <div className="w-full max-w-md">
      <div className="bg-white dark:bg-zinc-900 rounded-2xl shadow-lg p-8 border border-zinc-200 dark:border-zinc-800">
        <h1 className="text-2xl font-bold text-center mb-2">
          {mode === "reset" ? "Reset your password" : "Verify your email"}
        </h1>
        <p className="text-sm text-zinc-500 text-center mb-2">
          We sent a 6-digit code to
        </p>
        <p className="text-sm font-medium text-center mb-6 text-blue-600">
          {email}
        </p>

        {error && (
          <div className="mb-4 p-3 rounded-lg bg-red-50 dark:bg-red-950/50 text-red-700 dark:text-red-300 text-sm">
            {error}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-6">
          <div className="flex justify-center gap-2" onPaste={handlePaste}>
            {otp.map((digit, i) => (
              <input
                key={i}
                ref={(el) => {
                  inputsRef.current[i] = el;
                }}
                type="text"
                inputMode="numeric"
                maxLength={1}
                value={digit}
                onChange={(e) => handleChange(i, e.target.value)}
                onKeyDown={(e) => handleKeyDown(i, e)}
                className="w-12 h-14 text-center text-xl font-bold rounded-lg border-2 border-zinc-300 dark:border-zinc-700 bg-white dark:bg-zinc-950 focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-blue-500 transition"
              />
            ))}
          </div>

          <button
            type="submit"
            disabled={loading || otp.join("").length !== OTP_LENGTH}
            className="w-full py-2.5 rounded-lg bg-blue-600 text-white font-medium hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition"
          >
            {loading ? "Verifying..." : "Verify email"}
          </button>
        </form>

        <div className="mt-6 text-center text-sm">
          {canResend ? (
            <button
              onClick={handleResend}
              className="text-blue-600 hover:underline"
            >
              Resend code
            </button>
          ) : (
            <span className="text-zinc-500">Resend code in {countdown}s</span>
          )}
        </div>

        <p className="mt-4 text-sm text-center text-zinc-500">
          Wrong email?{" "}
          <Link href="/register" className="text-blue-600 hover:underline">
            Go back
          </Link>
        </p>
      </div>
    </div>
  );
}