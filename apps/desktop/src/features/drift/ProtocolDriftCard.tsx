import { useState } from "react";
import { Button } from "../../shared/ui/Button";
import { TitledCard } from "../../shared/ui/TitledCard";
import { api, type ProtocolDriftKind, type ProtocolDriftSnapshot } from "../../shared/api";
import { driftStore, useDriftStore } from "../../shared/store/driftStore";
import styles from "./ProtocolDrift.module.scss";

const EXTRACT_COMMAND = "support/cursor-protocol-extractor/scripts/inspect.sh";
const APPLY_COMMAND = "support/cursor-protocol-extractor/scripts/extract.sh \"$CURSOR_ROOT\" protocols/cursor";

export function ProtocolDriftCard() {
  const { data, inspecting } = useDriftStore();
  return <TitledCard
    title={t("协议健康")}
    action={<Button size="small" disabled={inspecting} onClick={() => void driftStore.inspect()}>
      {inspecting ? t("巡检中…") : t("立即巡检")}
    </Button>}
  >
    <div className={styles.cardBody}>
      <ProtocolDriftDetails snapshot={data} />
    </div>
  </TitledCard>;
}

export function ProtocolDriftDetails({ snapshot }: { snapshot?: ProtocolDriftSnapshot | null }) {
  const store = useDriftStore();
  const data = snapshot ?? store.data;
  if (!data) {
    return <p className={styles.meta}>{t("正在获取协议兼容状态…")}</p>;
  }
  if (data.status === "ok" && data.fail_open_count === 0 && !data.inspect) {
    return <p className={styles.healthy}>{t("未发现协议漂移")}</p>;
  }
  return <>
    {data.kinds.length > 0 && <section className={styles.drawerSection}>
      <h3>{t("受影响的 RPC")}</h3>
      <KindTable kinds={data.kinds} />
    </section>}
    {data.recent.length > 0 && <section className={styles.drawerSection}>
      <h3>{t("最近事件")}</h3>
      <table className={styles.table}>
        <thead>
          <tr>
            <th>{t("类型")}</th>
            <th>{t("端点")}</th>
            <th>{t("详情说明")}</th>
          </tr>
        </thead>
        <tbody>
          {data.recent.map((event) => <tr key={event.id}>
            <td>{event.kind}</td>
            <td>{event.endpoint}</td>
            <td>{event.detail}</td>
          </tr>)}
        </tbody>
      </table>
    </section>}
    <InspectSummary data={data} />
    <RepairCommands command={data.inspect?.repair_command} />
  </>;
}

function KindTable({ kinds }: { kinds: ProtocolDriftKind[] }) {
  return <table className={styles.table}>
    <thead>
      <tr>
        <th>{t("类型")}</th>
        <th>{t("端点")}</th>
        <th>{t("次数")}</th>
        <th>{t("最近时间")}</th>
        <th>{t("详情说明")}</th>
      </tr>
    </thead>
    <tbody>
      {kinds.map((kind) => <tr key={`${kind.kind}:${kind.endpoint}:${kind.detail}`}>
        <td>{kind.kind}</td>
        <td>{kind.endpoint}</td>
        <td>{kind.count}</td>
        <td>{kind.last_ts_ms ? new Date(kind.last_ts_ms).toLocaleString() : "—"}</td>
        <td>{kind.detail}</td>
      </tr>)}
    </tbody>
  </table>;
}

function InspectSummary({ data }: { data: ProtocolDriftSnapshot }) {
  const inspect = data.inspect;
  if (!inspect) return null;
  if (inspect.status === "unavailable") {
    return <section className={styles.drawerSection}>
      <h3>{t("巡检报告")}</h3>
      <p>{t("客户端产物不可用")}</p>
      <p className={styles.repair}>{t("请挂载 ~/.cursor-server 后重试")}</p>
      {inspect.repair_command && <CopyableCommand command={inspect.repair_command} />}
    </section>;
  }
  return <section className={styles.drawerSection}>
    <h3>{t("巡检报告")}</h3>
    <p className={styles.meta}>
      {inspect.status === "ok" ? t("协议正常") : t("巡检发现协议不兼容：{summary}", {
        summary: inspect.rpc.missing[0] ?? inspect.fields.changed[0]?.field ?? inspect.status,
      })}
      {inspect.client?.version ? ` · ${t("版本")} ${inspect.client.version}` : ""}
      {inspect.client?.commit ? ` · ${t("提交")} ${inspect.client.commit.slice(0, 10)}` : ""}
    </p>
    {inspect.rpc.missing.length > 0 && <p>{t("缺失 RPC")}：{inspect.rpc.missing.join(", ")}</p>}
    {inspect.fields.changed.length > 0 && <p>{t("字段变化")}：{inspect.fields.changed.map((item) => `${item.message}.${item.field}`).join(", ")}</p>}
  </section>;
}

function RepairCommands({ command }: { command: string | null | undefined }) {
  return <section className={styles.drawerSection}>
    <h3>{t("修复指引")}</h3>
    <p className={styles.repair}>{t("重新从本机 Cursor 提取 proto：")}</p>
    <CopyableCommand command={EXTRACT_COMMAND} />
    <p className={styles.repair}>{t("用提取结果覆盖仓库协议后重编 server：")}</p>
    <CopyableCommand command={APPLY_COMMAND} />
    {command && command !== EXTRACT_COMMAND && <>
      <p className={styles.repair}>{t("当前巡检返回的挂载/扫描命令：")}</p>
      <CopyableCommand command={command} />
    </>}
  </section>;
}

function CopyableCommand({ command }: { command: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(command);
      } else {
        await api.copyCursorText(command);
      }
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setCopied(false);
    }
  };
  return <div>
    <pre className={styles.command}><code>{command}</code></pre>
    <div className={styles.actions}>
      <Button size="small" onClick={() => void copy()}>{copied ? t("已复制") : t("复制修复命令")}</Button>
    </div>
  </div>;
}
