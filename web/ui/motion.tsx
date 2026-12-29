"use client";

import { motion, useReducedMotion } from "framer-motion";
import type { ReactNode } from "react";

const SMOOTH = [0.22, 1, 0.36, 1] as const;

/* Motion helper for dashboard cards. */

export function FadeUp({
  children,
  className,
  delay = 0,
}: {
  children: ReactNode;
  className?: string;
  delay?: number;
}) {
  const still = useReducedMotion() ?? false;
  return (
    <motion.div
      className={className}
      initial={still ? false : { opacity: 0, y: 24, filter: "blur(4px)" }}
      whileInView={{ opacity: 1, y: 0, filter: "blur(0px)" }}
      viewport={{ once: true, margin: "-60px" }}
      transition={{ duration: 0.9, delay, ease: SMOOTH }}
    >
      {children}
    </motion.div>
  );
}
