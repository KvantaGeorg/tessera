import Link from "next/link";
import type { ReactNode } from "react";

import { DashboardNav } from "@/ui/shell/Nav";
import { buttonClass } from "@/ui/kit";
import type { SessionUser } from "@/core/session";

const sectionNames: Record<string, string> = {
  "/overview": "Overview",
  "/apps": "Apps",
  "/checks": "Checks",
  "/runs": "AI agent",
  "/settings": "Settings",
};

/* Signed-in frame: white rail, white top bar, readable content column. */
export function DashboardShell({
  user,
  active,
  children,
}: {
  user: SessionUser;
  active?: string;
  children: ReactNode;
}) {
  const section = (active && sectionNames[active]) || "Workspace";

  return (
    <div className="dash-shell min-h-screen">
      <DashboardNav user={user} active={active} />

      <div className="min-w-0 lg:pl-[264px]">
        <div className="dash-topbar sticky top-0 z-30 hidden h-[72px] items-center justify-between px-10 lg:flex">
          <p className="text-[15px] font-semibold tracking-[-0.01em]">{section}</p>
          <Link href="/apps" className={buttonClass("outline", "sm")}>
            {user.local ? "Check a folder" : "Manage apps"}
          </Link>
        </div>

        <main className="mx-auto min-w-0 max-w-[1168px] overflow-x-hidden px-4 pt-8 pb-24 sm:px-6 lg:px-10 lg:pt-10">
          {children}
        </main>
      </div>
    </div>
  );
}
