import { GeistMono } from "geist/font/mono";
import { GeistSans } from "geist/font/sans";
import type { Metadata } from "next";
import type { ReactNode } from "react";

import "./globals.css";

export const metadata: Metadata = {
  description: "Security checks for any project folder, on your own machine.",
  title: "Tessera",
};

/** Both Geist families are exposed as CSS variables that globals.css reads. */
const fontVariables = [GeistSans.variable, GeistMono.variable].join(" ");

type Props = { children: ReactNode };

export default function RootLayout(props: Props) {
  return (
    <html className={fontVariables} lang="en">
      <body>{props.children}</body>
    </html>
  );
}
