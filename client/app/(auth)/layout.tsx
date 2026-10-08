import Link from "next/link";
import ThemeToggle from "@/components/ThemeToggle";

export default function AuthLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <div className="relative min-h-screen flex flex-col items-center justify-center bg-zinc-50 dark:bg-black px-4 py-12">
      <div className="absolute top-4 right-4 z-50">
        <ThemeToggle />
      </div>

      <Link href="/" className="mb-8 text-2xl font-bold tracking-tight">
        CodeGuard
      </Link>
      {children}
    </div>
  );
}