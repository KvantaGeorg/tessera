import Link from "next/link";

import { Mark } from "@/ui/brand/Mark";
import { Reveal } from "@/ui/site/Reveal";
import { Mascot } from "@/ui/brand/Mascot";

const TRY_HREF = "/apps";

const navLinks = [
  { label: "How it works", href: "#how-it-works" },
  { label: "What it finds", href: "#what-it-finds" },
];

function Wordmark() {
  return (
    <Link href="/" aria-label="Tessera home" className="flex shrink-0 items-center gap-2.5 whitespace-nowrap">
      <Mark />
      <span className="text-[18px] font-semibold tracking-[-0.02em]">Tessera</span>
    </Link>
  );
}

export function Nav() {
  return (
    <header className="tg-nav sticky top-0 z-50">
      <div className="tg-wrap flex h-[72px] items-center justify-between">
        <Wordmark />
        <nav aria-label="Sections" className="hidden items-center gap-9 md:flex">
          {navLinks.map((l) => (
            <a key={l.href} href={l.href} className="tg-link">
              {l.label}
            </a>
          ))}
        </nav>
        <Link href={TRY_HREF} className="tg-btn tg-btn-pink tg-btn-sm">
          Try it
        </Link>
      </div>
    </header>
  );
}

export function Hero() {
  return (
    <section className="tg-wrap grid items-center gap-12 pt-20 pb-24 md:grid-cols-[1.25fr_1fr] md:pt-32 md:pb-40">
      <Reveal>
        <h1 className="tg-h1">
          Find security holes on <span className="tg-mark">your machine</span>.
        </h1>
        <p className="tg-lead mt-7 max-w-[26em]">
          Pick any folder. Get a plain list of what to fix. Your code is not uploaded.
        </p>
        <div className="mt-10 flex flex-wrap gap-3">
          <Link href={TRY_HREF} className="tg-btn tg-btn-pink">
            Try it
          </Link>
          <a href="#how-it-works" className="tg-btn tg-btn-line">
            See how it works
          </a>
        </div>
      </Reveal>
      <Reveal delay={0.1} className="flex justify-center md:justify-end">
        <Mascot
          size={300}
          bob
          bubble="top"
          lines={[
            "Show me a folder. I will look inside.",
            "Leaked keys are my favourite thing to find.",
            "Your code stays on this computer.",
            "No account needed. Just press Try it.",
          ]}
        >
          Hi! Poke me.
        </Mascot>
      </Reveal>
    </section>
  );
}

const problems = [
  { h: "Not everything is a repository", p: "Client work, prototypes and AI-generated projects often live in a plain folder. Most tools cannot see them." },
  { h: "Code should stay home", p: "Uploading private code to one more service is a risk of its own. Here your files are read where they are." },
  { h: "Alerts nobody can read", p: "Scanners print hundreds of codes and rule names. You need to know what is wrong and what to do." },
];

export function Problem() {
  return (
    <section id="problem" className="tg-section tg-wrap">
      <Reveal>
        <h2 className="tg-h2 max-w-[16em]">Security checks should not need a cloud account.</h2>
      </Reveal>
      <div className="mt-16 grid gap-12 md:grid-cols-3 md:gap-10">
        {problems.map((x, i) => (
          <Reveal key={x.h} delay={i * 0.08}>
            <h3 className="tg-h3">{x.h}</h3>
            <p className="tg-body mt-3">{x.p}</p>
          </Reveal>
        ))}
      </div>
    </section>
  );
}

const steps = [
  { n: "1", h: "Pick a folder", p: "Any folder with code in it. It does not have to be a git repository.", c: "var(--tg-blue)" },
  { n: "2", h: "Scan", p: "Open-source scanners run on your machine and read the files in place.", c: "var(--tg-pink)" },
  { n: "3", h: "Fix", p: "You get a short list in plain words, with the file, the line and what to change.", c: "var(--tg-lime)" },
];

export function HowItWorks() {
  return (
    <section id="how-it-works" className="tg-section tg-wrap">
      <Reveal className="flex items-end justify-between gap-8">
        <div>
          <h2 className="tg-h2">From folder to fix list.</h2>
          <p className="tg-lead mt-5 max-w-[28em]">Three steps. A small project takes well under a minute.</p>
        </div>
        <Mascot size={120} bubble="none" className="hidden md:flex" />
      </Reveal>
      <ol className="mt-16 grid gap-6 md:grid-cols-3">
        {steps.map((s, i) => (
          <Reveal key={s.h} delay={i * 0.08}>
            <li className="tg-card h-full list-none p-8">
              <span
                className="flex h-10 w-10 items-center justify-center rounded-full text-[15px] font-semibold"
                style={{ background: s.c, color: s.n === "3" ? "var(--tg-ink)" : "#fff" }}
              >
                {s.n}
              </span>
              <h3 className="tg-h3 mt-8">{s.h}</h3>
              <p className="tg-body mt-3">{s.p}</p>
            </li>
          </Reveal>
        ))}
      </ol>
    </section>
  );
}

const finds = [
  "Leaked secrets and keys",
  "Vulnerable packages",
  "Injection and unsafe input handling",
  "Dangerous shell and file calls",
  "Cross-site scripting",
  "Risky Docker and config files",
];

export function WhatItFinds() {
  return (
    <section id="what-it-finds" className="tg-section tg-wrap">
      <Reveal>
        <h2 className="tg-h2 max-w-[14em]">The things that reach production.</h2>
      </Reveal>
      <ul className="mt-16 grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {finds.map((f, i) => (
          <Reveal key={f} delay={(i % 3) * 0.06}>
            <li className="tg-card flex h-full list-none items-center gap-4 px-7 py-6">
              <span aria-hidden="true" className="h-3 w-3 shrink-0" style={{ background: ["var(--tg-pink)", "var(--tg-blue)", "var(--tg-lime)"][i % 3] }} />
              <span className="text-[18px] font-medium tracking-[-0.01em]">{f}</span>
            </li>
          </Reveal>
        ))}
      </ul>
    </section>
  );
}

export function Proof() {
  return (
    <section id="proof" className="tg-section tg-wrap grid items-center gap-14 md:grid-cols-2">
      <Reveal>
        <h2 className="tg-h2">Every finding says where it is and how to fix it.</h2>
        <p className="tg-lead mt-6 max-w-[26em]">
          The file, the line, why it matters and the change that closes it. You can copy the whole list as a prompt
          for your coding agent.
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <article className="tg-card p-7 sm:p-9" aria-label="Example finding">
          <div className="flex items-center justify-between gap-4">
            <h3 className="text-[18px] font-semibold tracking-[-0.01em]">Payment key saved in the code</h3>
            <span className="tg-tag" style={{ background: "var(--tg-pink)", color: "#fff" }}>
              High
            </span>
          </div>
          <dl className="mt-7 space-y-5 text-[15px]">
            <div>
              <dt className="tg-dt">Where</dt>
              <dd className="tg-code">src/pay.py, line 4</dd>
            </div>
            <div>
              <dt className="tg-dt">Why it matters</dt>
              <dd className="tg-body !text-[15px]">Anyone who sees this file can charge cards from your account.</dd>
            </div>
            <div>
              <dt className="tg-dt">Fix</dt>
              <dd className="tg-body !text-[15px]">Create a new key, keep it in an environment variable and remove it from the file.</dd>
            </div>
          </dl>
          <p className="mt-7 flex items-center gap-2 text-[14px] font-medium">
            <span className="tg-tag" style={{ background: "var(--tg-lime)" }}>
              Example
            </span>
            <span className="tg-muted">what a finding looks like</span>
          </p>
        </article>
      </Reveal>
    </section>
  );
}

export function Local() {
  return (
    <section id="local" className="tg-section tg-wrap grid items-center gap-14 md:grid-cols-2">
      <Reveal>
        <h2 className="tg-h2">
          Open source, and the AI is <span className="tg-mark">yours too</span>.
        </h2>
        <p className="tg-lead mt-6 max-w-[26em]">
          The checks are done by well-known open-source scanners. If you want explanations and fixes written for
          you, point Tessera at a model on your computer. It costs nothing to run.
        </p>
      </Reveal>
      <Reveal delay={0.1}>
        <ul className="tg-card divide-y divide-[var(--tg-line)]">
          {[
            ["Open-source scanners", "gitleaks, semgrep and trivy. Tessera uses the ones you have installed."],
            ["Local model, optional", "Ollama, LM Studio or any OpenAI-compatible server. Choose it in Settings."],
            ["Works without AI", "Findings come from the scanners. The model only explains them."],
            ["GitHub checks", "A check on every push and pull request, with the result posted in the pull request.", "Coming soon"],
          ].map(([h, p, tag]) => (
            <li key={h} className="list-none px-7 py-6">
              <h3 className="flex flex-wrap items-center gap-2.5 text-[18px] font-semibold tracking-[-0.01em]">
                {h}
                {tag && <span className="tg-tag bg-[var(--tg-lime)]">{tag}</span>}
              </h3>
              <p className="tg-body mt-1.5">{p}</p>
            </li>
          ))}
        </ul>
      </Reveal>
    </section>
  );
}

export function Cta() {
  return (
    <section className="tg-wrap pb-24 md:pb-36">
      <Reveal>
        <div className="tg-steps flex flex-col items-center gap-8 px-8 py-20 text-center md:py-28">
          <Mascot size={140} bubble="top" lines={["Go on, press it.", "I am ready when you are."]}>
            Which folder first?
          </Mascot>
          <h2 className="tg-h2">Try it on your own code.</h2>
          <Link href={TRY_HREF} className="tg-btn tg-btn-pink">
            Try it
          </Link>
        </div>
      </Reveal>
    </section>
  );
}

export function Footer() {
  return (
    <footer className="border-t border-[var(--tg-line)]">
      <div className="tg-wrap flex flex-col items-start justify-between gap-6 py-10 md:flex-row md:items-center">
        <Wordmark />
        <div className="flex flex-wrap items-center gap-x-8 gap-y-3">
          {navLinks.map((l) => (
            <a key={l.href} href={l.href} className="tg-link">
              {l.label}
            </a>
          ))}
          <span className="tg-muted text-[14px]">© 2026 Tessera</span>
        </div>
      </div>
    </footer>
  );
}
