import { Button } from "../../shared/ui/Button";
import { Modal } from "../../shared/ui/Modal";
import { driftStore, useDriftStore } from "../../shared/store/driftStore";
import { ProtocolDriftDetails } from "./ProtocolDriftCard";

export function ProtocolDriftDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { busy, inspecting } = useDriftStore();
  return <Modal
    id="protocol-drift-drawer"
    open={open}
    title={t("协议兼容状态")}
    wide
    closeLabel={t("关闭")}
    onClose={onClose}
    secondaryAction={<>
      <Button disabled={inspecting} onClick={() => void driftStore.inspect()}>
        {inspecting ? t("巡检中…") : t("立即巡检")}
      </Button>
      <Button disabled={busy} onClick={() => void driftStore.clear()}>{t("清除告警")}</Button>
    </>}
  >
    <ProtocolDriftDetails />
  </Modal>;
}
