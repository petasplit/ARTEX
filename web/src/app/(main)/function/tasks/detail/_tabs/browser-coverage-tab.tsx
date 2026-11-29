"use client";

import * as React from "react";
import Link from "next/link";

import { AlertTriangleIcon, CheckCircle2Icon, Globe2Icon, LockKeyholeIcon, RefreshCwIcon } from "lucide-react";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";

type Summary = Awaited<ReturnType<typeof api.taskBrowserCoverage>>;
type SharedState = Awaited<ReturnType<typeof api.browserStatus>>;

const STAGES: Record<string, string> = {
  run_started: "Initializing browser",
  role_started: "Starting test role",
  login_verified: "Authenticated",
  session_restored: "Session restored",
  session_expired: "Session expired; earlier visits need rechecking",
  session_reauth_started: "Renewing authenticated session",
  session_reauthenticated: "Session renewed; rechecking route coverage",
  role_blocked: "Authentication blocked",
  route_visited: "Exploring authenticated routes",
  role_completed: "Role exploration completed",
  run_finished: "Browser run finished",
  run_interrupted: "Browser run interrupted; resume requires new authentication verification",
  not_started: "No progress evidence",
};

export function BrowserCoverageTab({ taskId }: { taskId: string }) {
  const [snapshot, setSnapshot] = React.useState<Summary | null>(null);
  const [sharedBrowser, setSharedBrowser] = React.useState<SharedState | null>(null);
  const [error, setError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(true);

  React.useEffect(() => {
    let alive = true;
    setSnapshot(null);
    setSharedBrowser(null);
    setError(null);
    setLoading(true);
    const refresh = () => {
      return api.taskBrowserCoverage(taskId)
        .then((result) => {
          if (!alive) return;
          setSnapshot(result);
          setError(null);
        })
        .catch((err: unknown) => {
          if (alive) setError(err instanceof Error ? err.message : "Browser evidence unavailable");
        })
        .finally(() => {
          if (alive) setLoading(false);
        });
    };
    const refreshSharedBrowser = () => {
      return api.browserStatus().then((result) => {
        if (alive) setSharedBrowser(result);
      }).catch(() => {
        if (alive) setSharedBrowser(null);
      });
    };
    const initial = Promise.all([refresh(), refreshSharedBrowser()]);
    const stop = setVisibleInterval(async () => {
      await initial;
      if (!alive) return;
      await Promise.all([refresh(), refreshSharedBrowser()]);
    }, 5000);
    return () => {
      alive = false;
      stop();
    };
  }, [taskId]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <Globe2Icon className="size-4" />
            Authenticated browser coverage
          </h2>
          <p className="mt-1 text-sm text-muted-foreground">
            Read-only progress from operator-authorized Playwright test accounts. Browser visits are not proof of a security flaw or its absence.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <Button asChild size="sm" variant="outline">
            <Link href="/function/browser">
              <Globe2Icon className="size-3.5" />
              Open ARTEX shared browser
            </Link>
          </Button>
          <Button size="sm" variant="outline" onClick={() => window.location.reload()}>
            <RefreshCwIcon className="size-3.5" />
            Refresh
          </Button>
        </div>
      </div>

      {sharedBrowser?.enabled && (
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">ARTEX shared browser — live status</CardTitle>
            <CardDescription>
              Server-managed Chromium with task-specific profile isolation and operator takeover. This status is advisory;
              it does not grant browser access or establish authenticated route coverage.
            </CardDescription>
          </CardHeader>
          <CardContent className="flex flex-wrap items-center gap-x-5 gap-y-2 text-sm">
            <span>Browser: <strong>{sharedBrowser.running ? "Running" : "Not running"}</strong></span>
            <span>Control: <strong>{sharedBrowser.operator ? "Human operator" : sharedBrowser.agent ? "Agent lease" : "Idle"}</strong></span>
            <span>Profile: <strong>{sharedBrowser.profile_scope === `task-${taskId}` ? "This task" : "Another task/session or no profile"}</strong></span>
            {sharedBrowser.captcha && (
              <p className="w-full text-xs text-amber-700 dark:text-amber-400">
                Human verification detected. Use the ARTEX shared-browser page to complete it manually,
                then hand control back to the agent.
              </p>
            )}
            {snapshot?.native_browser && snapshot.native_browser.limit > 0 &&
              snapshot.native_browser.calls >= snapshot.native_browser.limit && (
              <p className="w-full text-xs text-amber-700 dark:text-amber-400">
                The native browser tool-call limit has been reached. Further browser MCP calls are refused
                until an operator reviews the budget policy.
              </p>
            )}
          </CardContent>
        </Card>
      )}

      {error && (
        <p className="rounded-md border border-destructive/50 p-3 text-sm text-destructive" role="alert">
          Unable to read browser status: {error}
        </p>
      )}
      {loading && <p className="text-sm text-muted-foreground">Loading browser progress…</p>}
      {!loading && snapshot && !snapshot.available && (
        <Card>
          <CardHeader>
            <CardTitle className="text-sm">No browser checkpoint yet</CardTitle>
            <CardDescription>
              Start an authorized browser intent with a validated browser plan. Its sanitized progress will appear here.
            </CardDescription>
          </CardHeader>
        </Card>
      )}

      {snapshot?.available && (
        <>
          {snapshot.native_browser && (
            <Card>
              <CardHeader>
                <CardTitle className="text-sm">ARTEX native shared-browser MCP</CardTitle>
                <CardDescription>
                  Server-managed browser tool calls across this task’s workers, governed by the existing operator/lease controls.
                  Tool-call limits are distinct from HTTP request limits.
                </CardDescription>
              </CardHeader>
              <CardContent className="grid gap-2 text-sm sm:grid-cols-4">
                <div><span className="text-muted-foreground">Browser tool calls:</span> {snapshot.native_browser.calls}</div>
                <div><span className="text-muted-foreground">Denied / gated:</span> {snapshot.native_browser.denied}</div>
                <div><span className="text-muted-foreground">Call limit:</span> {snapshot.native_browser.limit > 0 ? snapshot.native_browser.limit : "Not configured"}</div>
                <div><span className="text-muted-foreground">Last action:</span> {snapshot.native_browser.last_action} ({snapshot.native_browser.last_state})</div>
                <p className="text-xs text-muted-foreground sm:col-span-4">
                  This counter tracks native browser MCP tool invocations, not individual network requests or verified vulnerability tests.
                </p>
              </CardContent>
            </Card>
          )}
          <div className="grid gap-3 md:grid-cols-3">
            <Card className="gap-2">
              <CardHeader>
                <CardDescription>Browser requests observed</CardDescription>
                <CardTitle className="text-2xl tabular-nums">{snapshot.total_requests}</CardTitle>
              </CardHeader>
            </Card>
            <Card className="gap-2">
              <CardHeader>
                <CardDescription>Outstanding coverage gaps</CardDescription>
                <CardTitle className="text-2xl tabular-nums">{snapshot.outstanding_gaps}</CardTitle>
              </CardHeader>
            </Card>
            <Card className="gap-2">
              <CardHeader>
                <CardDescription>Complete browser intents</CardDescription>
                <CardTitle className="text-2xl tabular-nums">{snapshot.complete_intents} / {snapshot.intents.length}</CardTitle>
              </CardHeader>
            </Card>
          </div>

          <div className="space-y-3">
            {snapshot.intents.map((intent) => (
              <Card key={intent.intent_id} className="gap-2">
                <CardHeader>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <CardTitle className="text-sm">
                      Browser intent #{intent.intent_id}
                    </CardTitle>
                    <span className="flex items-center gap-1 text-xs text-muted-foreground">
                      {intent.coverage_complete
                        ? <CheckCircle2Icon className="size-4 text-emerald-600" />
                        : <AlertTriangleIcon className="size-4 text-amber-600" />}
                      {intent.coverage_complete ? "Route visits complete" : "Incomplete or unverified"}
                    </span>
                  </div>
                  <CardDescription>
                    {STAGES[intent.stage] ?? "Reviewing browser activity"} · {intent.state}
                  </CardDescription>
                </CardHeader>
                <CardContent className="grid gap-2 text-sm sm:grid-cols-4">
                  <div><span className="text-muted-foreground">Discovered routes:</span> {intent.routes_discovered}</div>
                  <div><span className="text-muted-foreground">Visited routes:</span> {intent.routes_visited}</div>
                  <div className="flex items-center gap-1">
                    <LockKeyholeIcon className="size-3.5 text-muted-foreground" />
                    Roles verified: {intent.authenticated_roles}/{intent.expected_roles}
                  </div>
                  <div><span className="text-muted-foreground">Gaps:</span> {intent.outstanding_gaps}</div>
                  {!intent.fresh && intent.expected_roles > 0 && (
                    <p className="sm:col-span-4 text-xs text-amber-700 dark:text-amber-400">
                      This coverage checkpoint is stale or missing a trustworthy timestamp; it cannot close a current authenticated-coverage goal.
                    </p>
                  )}
                </CardContent>
              </Card>
            ))}
          </div>
        </>
      )}
    </div>
  );
}
