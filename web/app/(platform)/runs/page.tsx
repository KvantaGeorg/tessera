import { PlatformPage } from "../frame";
import RunsView from "./RunsView";

/** /runs: what the AI agent has been doing. */
export default function RunsPage() {
  return (
    <PlatformPage section="/runs">
      <RunsView />
    </PlatformPage>
  );
}
