import { useEffect, useState } from "react";
import { Button } from "../../shared/ui/Button";
import { driftStore, useDriftStore } from "../../shared/store/driftStore";
import { ProtocolDriftDrawer } from "./ProtocolDriftDrawer";
import styles from "./ProtocolDrift.module.scss";

export function ProtocolDriftBanner() {
  const { data, busy, inspecting } = useDriftStore();
  const [open, setOpen] = useState(false);
  useEffect(() => driftStore.startPolling(), []);
  const snapshot = data;
  if (!snapshot || snapshot.status === "ok") return null;
  const latest = snapshot.kinds.find((kind) => !kind.acknowledged && kind.severity === "fail_open")
    ?? snapshot.kinds[0];
  const inspectSummary = snapshot.inspect?.rpc.missing[0]
    ?? snapshot.inspect?.fields.changed[0]?.field
    ?? snapshot.inspect?.status
    ?? "";
  const message = snapshot.status === "fail_open"
    ? t("协议 Fail-Open ×{count}：{endpoint}。官方模型请求已透传。请核对 protocols/ 或运行巡检。", {
      count: snapshot.fail_open_count,
      endpoint: latest?.endpoint ?? t("未知端点"),
    })
    : t("巡检发现协议不兼容：{summary}", { summary: inspectSummary || t("字段或 RPC 与服务端基线不一致") });
  return <>
    <div className={styles.banner} role="alert">
      <div className={styles.bannerBody}>{message}</div>
      <div className={styles.bannerActions}>
        <Button size="small" onClick={() => setOpen(true)}>{t("详情")}</Button>
        <Button size="small" disabled={inspecting} onClick={() => void driftStore.inspect()}>
          {inspecting ? t("巡检中…") : t("立即巡检")}
        </Button>
        <Button size="small" disabled={busy} onClick={() => void driftStore.ack()}>{t("已读")}</Button>
        <Button size="small" disabled={busy} onClick={() => void driftStore.clear()}>{t("清除告警")}</Button>
      </div>
    </div>
    <ProtocolDriftDrawer open={open} onClose={() => setOpen(false)} />
  </>;
}
