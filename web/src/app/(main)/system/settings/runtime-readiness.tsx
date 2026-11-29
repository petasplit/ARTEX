"use client";

import * as React from "react";

import { AlertCircle, CheckCircle2, CircleHelp, RefreshCw } from "lucide-react";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api, type ReadinessComponent, type ReadinessInventory } from "@/lib/api";

function statusClass(state: string) {
  if (["ready", "running", "available", "isolated"].includes(state)) {
    return "text-emerald-600 dark:text-emerald-400";
  }
  if (["needs_attention", "unavailable", "degraded", "stopped", "platform_check_required"].includes(state)) {
    return "text-destructive";
  }
  return "text-muted-foreground";
}

function ComponentRow({ label, item, detail }: {
  label: string;
  item: ReadinessComponent;
  detail?: React.ReactNode;
}) {
  const isGood = ["ready", "running", "available", "isolated"].includes(item.state);
  const needsAttention = ["needs_attention", "unavailable", "degraded", "stopped", "platform_check_required"].includes(item.state);
  const Icon = isGood ? CheckCircle2 : needsAttention ? AlertCircle : CircleHelp;
  return (
    <div className="flex min-w-0 items-start justify-between gap-3 border-b py-2 last:border-0">
      <div className="flex min-w-0 items-start gap-2">
        <Icon className={`mt-0.5 size-4 shrink-0 ${statusClass(item.state)}`} />
        <div className="min-w-0">
          <div className="text-sm font-medium">{label}</div>
          {detail && <div className="text-xs text-muted-foreground">{detail}</div>}
        </div>
      </div>
      <span className={`shrink-0 text-xs font-medium ${statusClass(item.state)}`}>{item.state.replaceAll("_", " ")}</span>
    </div>
  );
}

export function RuntimeReadiness() {
  const [snapshot, setSnapshot] = React.useState<ReadinessInventory | null>(null);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(false);

  const refresh = React.useCallback(() => {
    setLoading(true);
    setError("");
    api.readinessInventory()
      .then(setSnapshot)
      .catch(() => setError(t("Readiness information is unavailable")))
      .finally(() => setLoading(false));
  }, []);

  React.useEffect(() => { refresh(); }, [refresh]);

  const mcpDetail = snapshot
    ? t("{enabled} enabled of {configured}; last result: {ok} succeeded, {failed} failed, {unchecked} unchecked; {tools} have cached tools", {
        enabled: snapshot.mcp.enabled_count,
        configured: snapshot.mcp.count ?? 0,
        ok: snapshot.mcp.last_connected_ok,
        failed: snapshot.mcp.last_connected_failed,
        unchecked: snapshot.mcp.never_checked,
        tools: snapshot.mcp.enabled_with_cached_tools,
      })
    : undefined;

  return (
    <Card>
      <CardHeader className="flex flex-row items-start justify-between gap-3 space-y-0">
        <div className="space-y-1.5">
          <CardTitle className="text-base">{t("Runtime readiness")}</CardTitle>
          <CardDescription>
            {t("Shows configuration and recent observations. It does not probe model endpoints or launch MCP commands.")}
          </CardDescription>
        </div>
        <Button variant="outline" size="sm" onClick={refresh} disabled={loading} aria-label={t("Refresh readiness")}>
          <RefreshCw className={`mr-2 size-3.5 ${loading ? "animate-spin" : ""}`} />
          {t("Refresh")}
        </Button>
      </CardHeader>
      <CardContent>
        {error && <p role="alert" className="mb-3 text-sm text-destructive">{error}</p>}
        {!snapshot && !error && <p className="text-sm text-muted-foreground">{t("Loading readiness information…")}</p>}
        {snapshot && (
          <>
            <div className="grid gap-x-8 md:grid-cols-2">
              <div>
                <ComponentRow label={t("Backend service")} item={snapshot.service} />
                <ComponentRow label={t("PostgreSQL")} item={snapshot.database} detail={t("Verified with a bounded database ping")} />
                <ComponentRow label={t("Global model provider")} item={snapshot.llm} detail={t("Configuration only; provider connectivity is not probed")} />
                <ComponentRow label={t("Skills")} item={snapshot.skills} detail={t("{count} safely loaded", { count: snapshot.skills.count ?? 0 })} />
              </div>
              <div>
                <ComponentRow label={t("MCP tools")} item={snapshot.mcp} detail={mcpDetail} />
                <ComponentRow label={t("Traffic capture")} item={snapshot.traffic_capture} detail={t("Configured state; no target traffic is generated")} />
                <ComponentRow label={t("Shared browser")} item={snapshot.shared_browser} detail={t("ARTEX managed Chromium process")} />
                <ComponentRow label={t("Agent isolation")} item={snapshot.agent_isolation} detail={t("Startup self-test status")} />
              </div>
            </div>
            <p className="mt-3 text-[11px] text-muted-foreground">
              {t("Checked {time}. MCP results are the last stored connection outcomes, not live sessions.", {
                time: new Date(snapshot.checked_at).toLocaleTimeString(),
              })}
            </p>
          </>
        )}
      </CardContent>
    </Card>
  );
}
