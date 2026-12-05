import { redirect } from "next/navigation";
import { Suspense } from "react";
import { connection } from "next/server";
import { getCurrentSession } from "@/lib/auth";
import { LoginView } from "@/components/LoginView";

async function LoginGuard() {
  await connection();
  const session = await getCurrentSession();
  if (session) {
    redirect("/");
  }
  return <LoginView />;
}

export default function LoginPage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen flex items-center justify-center bg-[#050811] text-cyan-400 font-mono text-sm">
          Loading Cyber Proxy Auth...
        </div>
      }
    >
      <LoginGuard />
    </Suspense>
  );
}
