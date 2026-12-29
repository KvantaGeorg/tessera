import type { NextConfig } from "next";

// "standalone" makes `next build` emit a self-contained server, which is what
// web/Dockerfile copies into the final image.
const config: NextConfig = { output: "standalone" };

export default config;
