import { Notice } from "@/ui/kit";

import { PlatformPage } from "../../frame";
import CheckView from "./CheckView";

type Props = { params: Promise<{ id: string }> };

/** /checks/<number>: one check in detail. */
export default async function CheckPage({ params }: Props) {
  const scanId = Number((await params).id);
  const valid = Number.isFinite(scanId);
  return (
    <PlatformPage section="/checks">
      {valid ? <CheckView scanId={scanId} /> : <Notice>Invalid scan id.</Notice>}
    </PlatformPage>
  );
}
