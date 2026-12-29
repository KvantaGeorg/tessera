import { PlatformPage } from "../frame";
import ChecksView from "./ChecksView";

/** /checks: every check that has run or is waiting. */
export default function ChecksPage() {
  return (
    <PlatformPage section="/checks">
      <ChecksView />
    </PlatformPage>
  );
}
