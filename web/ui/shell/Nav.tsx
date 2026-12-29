import {
  Bot,
  Boxes,
  House,
  LayoutDashboard,
  LogOut,
  Menu,
  ScanLine,
  Settings2,
  X,
} from "lucide-react";
import Link from "next/link";

import { Mark } from "@/ui/brand/Mark";
import type { SessionUser } from "@/core/session";

const links = [
  { href: "/overview", label: "Overview", icon: LayoutDashboard },
  { href: "/apps", label: "Apps", icon: Boxes },
  { href: "/checks", label: "Checks", icon: ScanLine },
  // The agent run log belongs to the hosted agent gateway; local mode has no such runs.
  { href: "/runs", label: "AI agent", icon: Bot, hostedOnly: true },
  { href: "/settings", label: "Settings", icon: Settings2 },
];

function Wordmark() {
  return (
    <Link href="/overview" aria-label="Tessera dashboard" className="flex items-center gap-2.5 whitespace-nowrap">
      <Mark />
      <span className="text-[18px] font-semibold tracking-[-0.02em]">Tessera</span>
    </Link>
  );
}

function UserBadge({ user }: { user: SessionUser }) {
  const title = user.name ?? user.login;
  return (
    <div className="flex min-w-0 items-center gap-3">
      {user.avatarUrl ? (
        // GitHub avatar URLs are remote and intentionally rendered without next/image.
        // eslint-disable-next-line @next/next/no-img-element
        <img src={user.avatarUrl} alt="" className="h-10 w-10 shrink-0 rounded-full border border-border" />
      ) : (
        <span className="flex h-10 w-10 shrink-0 items-center justify-center rounded-full bg-[var(--tg-blush)] text-[15px] font-semibold text-[var(--tg-pink)]">
          {title.charAt(0).toUpperCase()}
        </span>
      )}
      <span className="min-w-0">
        <span className="block truncate text-[15px] font-semibold">{title}</span>
        <span className="block truncate text-[13px] text-muted-foreground">
          {user.local ? "Runs on this machine" : `@${user.login}`}
        </span>
      </span>
    </div>
  );
}

function SignOut() {
  return (
    <a
      href="/api/auth/logout"
      className="mt-3 flex h-10 items-center justify-center gap-2 rounded-full border border-foreground/20 text-[14px] font-medium transition-colors hover:border-foreground"
    >
      <LogOut className="h-4 w-4" />
      Sign out
    </a>
  );
}

function NavLinks({ active, local }: { active?: string; local?: boolean }) {
  return (
    <nav className="space-y-1" aria-label="Dashboard">
      {links.filter((link) => !(local && link.hostedOnly)).map(({ href, label, icon: Icon }) => {
        const current = active === href;
        return (
          <Link key={href} href={href} aria-current={current ? "page" : undefined} className="dash-link">
            <Icon className="h-[18px] w-[18px] shrink-0" strokeWidth={current ? 2.2 : 1.8} />
            <span className="truncate">{label}</span>
          </Link>
        );
      })}
      <div className="!mt-4 border-t border-border pt-4">
        <Link href="/" className="dash-link">
          <House className="h-[18px] w-[18px] shrink-0" strokeWidth={1.8} />
          <span className="truncate">Home page</span>
        </Link>
      </div>
    </nav>
  );
}

export function DashboardNav({ user, active }: { user: SessionUser; active?: string }) {
  return (
    <>
      <aside className="dash-rail fixed inset-y-0 left-0 z-40 hidden w-[264px] flex-col lg:flex">
        <div className="flex h-[72px] items-center px-6">
          <Wordmark />
        </div>

        <div className="flex-1 overflow-y-auto px-3 py-4">
          <NavLinks active={active} local={user.local} />
        </div>

        <div className="border-t border-border p-4">
          <UserBadge user={user} />
          {user.local ? null : <SignOut />}
        </div>
      </aside>

      <header className="dash-topbar sticky top-0 z-40 lg:hidden">
        <div className="flex h-16 items-center justify-between px-4">
          <Wordmark />

          <details className="group">
            <summary
              aria-label="Open dashboard menu"
              className="inline-flex h-10 w-10 cursor-pointer list-none items-center justify-center rounded-full border border-foreground/20 [&::-webkit-details-marker]:hidden"
            >
              <Menu className="h-4 w-4 group-open:hidden" />
              <X className="hidden h-4 w-4 group-open:block" />
            </summary>

            <div className="absolute inset-x-0 top-16 z-40 h-[calc(100dvh-4rem)] overflow-y-auto bg-background p-4">
              <NavLinks active={active} local={user.local} />
              <div className="mt-6 border-t border-border pt-4">
                <UserBadge user={user} />
                {user.local ? null : <SignOut />}
              </div>
            </div>
          </details>
        </div>
      </header>
    </>
  );
}
