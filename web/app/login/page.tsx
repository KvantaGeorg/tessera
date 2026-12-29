import Link from "next/link";
import { redirect } from "next/navigation";

import { Mark } from "@/ui/brand/Mark";
import { buttonClass, Notice } from "@/ui/kit";
import { demoLoginEnabled, githubLoginConfigured, localModeEnabled } from "@/core/session";

type LoginPageProps = {
  searchParams: Promise<{ error?: string }>;
};

const errors: Record<string, string> = {
  oauth_not_configured:
    "GitHub sign-in is not set up on this deployment. Add GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET to the dashboard environment.",
  state_mismatch: "The GitHub sign-in state did not match. Try again.",
  token_exchange_failed: "GitHub rejected the sign-in exchange. Check the OAuth app credentials.",
  user_fetch_failed: "GitHub did not return the signed-in user. Try again.",
};

function GitHubMark() {
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" className="h-[18px] w-[18px]" fill="currentColor">
      <path d="M12 .5a11.5 11.5 0 0 0-3.64 22.41c.58.1.79-.25.79-.56v-2c-3.2.7-3.88-1.36-3.88-1.36-.52-1.33-1.28-1.69-1.28-1.69-1.05-.71.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.69 0-1.26.45-2.29 1.19-3.1-.12-.29-.52-1.46.11-3.05 0 0 .97-.31 3.17 1.18a11 11 0 0 1 5.78 0c2.2-1.49 3.17-1.18 3.17-1.18.63 1.59.23 2.76.11 3.05.74.81 1.19 1.84 1.19 3.1 0 4.42-2.7 5.39-5.26 5.68.41.36.78 1.06.78 2.14v3.17c0 .31.21.67.8.56A11.5 11.5 0 0 0 12 .5Z" />
    </svg>
  );
}

export default async function LoginPage({ searchParams }: LoginPageProps) {
  // Local mode has no accounts: go straight to the workspace.
  if (localModeEnabled()) {
    redirect("/apps");
  }
  const { error } = await searchParams;
  const github = githubLoginConfigured();
  const demo = demoLoginEnabled();

  return (
    <main className="flex min-h-screen flex-col bg-background text-foreground">
      <header className="mx-auto flex h-[72px] w-full max-w-[1168px] items-center px-6">
        <Link href="/" aria-label="Tessera home" className="flex items-center gap-2.5">
          <Mark />
          <span className="text-[18px] font-semibold tracking-[-0.02em]">Tessera</span>
        </Link>
      </header>

      <div className="mx-auto grid w-full max-w-[1168px] flex-1 items-center gap-12 px-6 pb-20 md:grid-cols-[1fr_1fr]">
        <section className="w-full max-w-[440px]">
          <h1 className="text-[40px] leading-[1.08] font-semibold tracking-[-0.03em] sm:text-[48px]">Sign in</h1>
          <p className="mt-4 text-[17px] leading-[1.55] text-muted-foreground">
            See your checks, the proof behind every finding, and how to fix it.
          </p>

          {error ? (
            <div className="mt-6">
              <Notice tone="warning">{errors[error] ?? "Sign-in could not be completed. Try again."}</Notice>
            </div>
          ) : null}

          <div className="mt-8 flex flex-col gap-3">
            {github ? (
              <a href="/api/auth/login" className={buttonClass("primary", "lg", "w-full")}>
                <GitHubMark />
                Continue with GitHub
              </a>
            ) : null}

            {demo ? (
              <form action="/api/auth/demo" method="post">
                <button type="submit" className={buttonClass(github ? "outline" : "primary", "lg", "w-full")}>
                  Open the demo workspace
                </button>
              </form>
            ) : null}

            {!github && !demo ? (
              <Notice tone="warning">
                Sign-in is not set up. To use Tessera on your own machine without an account, start it with
                bin/local.sh. For a hosted install, add GitHub OAuth credentials.
              </Notice>
            ) : null}
          </div>

          <Link href="/" className="mt-8 inline-block text-[15px] font-medium text-foreground/70 hover:text-foreground">
            Back to home
          </Link>
        </section>

        <div className="hidden justify-center md:flex" aria-hidden="true">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/brand/mascot-chubs.svg" alt="" className="tg-mascot tg-bob w-[300px]" />
        </div>
      </div>
    </main>
  );
}
