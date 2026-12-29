import { localModeEnabled } from "@/core/session";

import SettingsView from "./SettingsView";

export default function SettingsPage() {
  return <SettingsView localMode={localModeEnabled()} />;
}
