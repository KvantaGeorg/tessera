import clsx from "clsx";
import type { ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/** Joins conditional class lists and lets later Tailwind utilities win. */
export const cn = (...parts: ClassValue[]): string => twMerge(clsx(...parts));
