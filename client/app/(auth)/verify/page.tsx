import { Suspense } from "react";
import VerifyForm from "@/components/auth/VerifyForm";

export default function VerifyPage() {
  return (
    <Suspense fallback={<div className="text-sm text-zinc-500">Loading...</div>}>
      <VerifyForm />
    </Suspense>
  );
}
