import { localModeEnabled } from "@/core/session";

import { PlatformPage } from "../frame";
import AppsView from "./AppsView";

/** /apps: the projects under watch. */
export default function AppsPage() {
  const local = localModeEnabled();
  return (
    <PlatformPage section="/apps">
      <AppsView localMode={local} />
    </PlatformPage>
  );
}
