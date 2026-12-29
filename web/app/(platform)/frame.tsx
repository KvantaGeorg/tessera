import type { ReactNode } from "react";

import { requireSession } from "@/core/session";
import { DashboardShell } from "@/ui/shell/Shell";

export type Section = "/overview" | "/apps" | "/checks" | "/runs" | "/settings";

/**
 * Wraps a signed-in screen in the dashboard frame with one section of the
 * navigation highlighted. Visitors without a session are sent to /login.
 */
export async function PlatformPage({
  section,
  children,
}: {
  section: Section;
  children: ReactNode;
}) {
  const viewer = await requireSession();
  return (
    <DashboardShell active={section} user={viewer}>
      {children}
    </DashboardShell>
  );
}
