import { redirect } from "next/navigation";
import { Suspense } from "react";
import { connection } from "next/server";
import { getCurrentSession } from "@/lib/auth";
import { getUserScopedDashboard } from "@/lib/store";
import { CyberProxyDashboard } from "@/components/CyberProxyDashboard";

async function DashboardLoader() {
  await connection();
  const session = await getCurrentSession();
  if (!session) {
    redirect("/login");
  }
  const dashboard = getUserScopedDashboard(session);
  return <CyberProxyDashboard initialData={dashboard} />;
}

export default function HomePage() {
  return (
    <Suspense
      fallback={
        <div className="min-h-screen flex items-center justify-center bg-[#050811] text-cyan-400 font-mono text-sm">
          Loading Cyber Proxy Control Plane...
        </div>
      }
    >
      <DashboardLoader />
    </Suspense>
  );
}
