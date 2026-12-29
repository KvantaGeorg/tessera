import type { ReactNode } from "react";

import { cn } from "@/core/cn";

/**
 * The dashboard's building blocks. They follow the landing page: fully round
 * buttons, cards with large corners, dark ink text and one pink main action.
 */

type Slot = { children: ReactNode };
type Styled = Slot & { className?: string };

/* ---- buttons -------------------------------------------------------- */

const BUTTON_LOOKS = {
  primary: "bg-primary text-primary-foreground hover:bg-[#f02c7a]",
  accent: "bg-foreground text-background hover:bg-foreground/85",
  outline: "border border-foreground/20 bg-background text-foreground hover:border-foreground",
  ghost: "text-foreground hover:bg-foreground/[0.06]",
  danger: "bg-danger-text text-white hover:bg-danger-text/90",
} as const;

const BUTTON_HEIGHTS = {
  sm: "h-9 px-4 text-[14px]",
  md: "h-10 px-5 text-[15px]",
  lg: "h-[52px] px-7 text-[16px]",
} as const;

const BUTTON_SHAPE = cn(
  "inline-flex items-center justify-center gap-2 rounded-full font-medium whitespace-nowrap",
  "transition-colors duration-150",
  "focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:outline-none",
  "disabled:pointer-events-none disabled:opacity-50",
);

/** Class list for anything that should look like a button (links included). */
export function buttonClass(
  variant: keyof typeof BUTTON_LOOKS = "primary",
  size: keyof typeof BUTTON_HEIGHTS = "md",
  className?: string,
): string {
  return cn(BUTTON_SHAPE, BUTTON_LOOKS[variant], BUTTON_HEIGHTS[size], className);
}

/** Text inputs and selects share this look. */
export const fieldClass = [
  "h-11 rounded-xl border border-input bg-background px-3 text-sm text-foreground",
  "transition-colors duration-150",
  "focus:outline-none focus-visible:border-primary focus-visible:ring-2 focus-visible:ring-primary/25",
].join(" ");

/* ---- surfaces and text ---------------------------------------------- */

export const Card = ({ className, children }: Styled) => (
  <div className={cn("bg-card border border-border rounded-3xl", className)}>{children}</div>
);

export const MicroLabel = ({ className, children }: Styled) => (
  <p className={cn("micro-label", className)}>{children}</p>
);

type PageHeaderProps = {
  title: ReactNode;
  description?: ReactNode;
  /** Shown on the right on wide screens, usually the page's main action. */
  aside?: ReactNode;
};

export function PageHeader({ title, description, aside }: PageHeaderProps) {
  const heading = (
    <h1 className="text-[40px] leading-[1.08] font-semibold tracking-[-0.03em]">{title}</h1>
  );
  const lead = description && (
    <p className="mt-3 text-[17px] leading-[1.5] text-muted-foreground">{description}</p>
  );
  return (
    <div className="flex flex-col gap-5 md:flex-row md:justify-between md:items-end">
      <div>
        {heading}
        {lead || null}
      </div>
      {aside ? <div className="self-start shrink-0 md:self-auto">{aside}</div> : null}
    </div>
  );
}

const NOTICE_COLORS = {
  danger: "bg-danger-soft text-danger-text border-danger-text/20",
  warning: "bg-warning-soft text-warning-text border-warning-text/20",
  success: "bg-success-soft text-success-text border-success-border/40",
};

/** A one-paragraph message box; red unless another tone is asked for. */
export function Notice({
  tone = "danger",
  children,
}: Slot & { tone?: keyof typeof NOTICE_COLORS }) {
  const box = cn("border rounded-2xl px-5 py-3.5 text-[15px] leading-6", NOTICE_COLORS[tone]);
  return <p className={box}>{children}</p>;
}

type EmptyStateProps = Slot & { label: string; action?: ReactNode };

export function EmptyState({ label, action, children }: EmptyStateProps) {
  return (
    <div className="flex flex-col items-center px-6 py-14 text-center bg-background border border-dashed border-border rounded-3xl">
      <MicroLabel>{label}</MicroLabel>
      <p className="max-w-md mt-3 text-[15px] text-muted-foreground">{children}</p>
      {action ? <div className="mt-6">{action}</div> : null}
    </div>
  );
}

/** Grey line with a pulsing dot, shown while data is on its way. */
export function LoadingLine({ children }: Slot) {
  const dot = <span className="w-1.5 h-1.5 rounded-full bg-muted-foreground animate-pulse" />;
  return (
    <p className="flex gap-2 items-center text-sm text-muted-foreground">
      {dot}
      {children}
    </p>
  );
}

/* ---- segmented control ---------------------------------------------- */

type PillToggleProps<T extends string> = {
  options: readonly T[];
  value: T;
  onChange: (value: T) => void;
  /** Read out by screen readers as the name of the group. */
  label: string;
};

const PILL = "px-3.5 py-1.5 rounded-full text-[13px] font-medium whitespace-nowrap transition-colors duration-150";

/** Row of pills where exactly one is chosen; the chosen one turns black. */
export function PillToggle<T extends string>({ options, value, onChange, label }: PillToggleProps<T>) {
  const pills = options.map((name) => {
    const chosen = name === value;
    const colors = chosen ? "bg-foreground text-background" : "text-foreground hover:bg-foreground/[0.06]";
    return (
      <button
        key={name}
        type="button"
        role="radio"
        aria-checked={chosen}
        className={cn(PILL, colors)}
        onClick={() => onChange(name)}
      >
        {name}
      </button>
    );
  });
  return (
    <div
      aria-label={label}
      role="radiogroup"
      className="inline-flex flex-wrap items-center p-0.5 bg-background border border-border rounded-full"
    >
      {pills}
    </div>
  );
}
