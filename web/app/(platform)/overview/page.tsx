import { localModeEnabled } from "@/core/session";

import { PlatformPage } from "../frame";
import OverviewView from "./OverviewView";

/** /overview: the state of every app at a glance. */
export default function OverviewPage() {
  const local = localModeEnabled();
  return (
    <PlatformPage section="/overview">
      <OverviewView localMode={local} />
    </PlatformPage>
  );
}
