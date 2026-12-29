import type { ReactNode } from "react";

import { PlatformPage } from "../frame";

/** Everything under /settings sits inside the signed-in frame. */
export default function SettingsLayout({ children }: { children: ReactNode }) {
  return <PlatformPage section="/settings">{children}</PlatformPage>;
}
