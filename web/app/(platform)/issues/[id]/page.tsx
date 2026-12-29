import { Notice } from "@/ui/kit";

import { PlatformPage } from "../../frame";
import IssueView from "./IssueView";

type Props = { params: Promise<{ id: string }> };

/** /issues/<number>: one finding in detail, shown under the Checks section. */
export default async function IssuePage({ params }: Props) {
  const findingId = Number((await params).id);
  const valid = Number.isFinite(findingId);
  return (
    <PlatformPage section="/checks">
      {valid ? <IssueView findingId={findingId} /> : <Notice>Invalid finding id.</Notice>}
    </PlatformPage>
  );
}
