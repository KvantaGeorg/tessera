import type { Metadata } from "next";

import { Cta, Footer, Hero, HowItWorks, Local, Nav, Problem, Proof, WhatItFinds } from "@/ui/site/Landing";

export const metadata: Metadata = {
  title: "Tessera · Find security holes on your machine",
  description:
    "Pick a folder and get a plain list of leaked keys, unsafe code and vulnerable packages. Runs locally with open-source scanners. No account, no upload.",
};

export default function Home() {
  return (
    <div className="tg">
      <Nav />
      <main>
        <Hero />
        <Problem />
        <HowItWorks />
        <WhatItFinds />
        <Proof />
        <Local />
        <Cta />
      </main>
      <Footer />
    </div>
  );
}
