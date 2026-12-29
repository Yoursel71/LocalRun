import { useMemo, useState } from "react";
import {
  FolderOpen,
  FileCode2,
  Globe2,
  Network,
  ShieldAlert,
  TerminalSquare,
} from "lucide-react";
import type {
  Event,
  Finding,
  ProcessProfileSummary,
} from "../types";
import {
  CopyButton,
  SeverityBadge,
  VerdictBadge,
  formatTime,
  pathBadge,
} from "../ui";

/* ------------------------------------------------------------------ */
/* Suspicious view: the actual bad chain, process-first.               */
/* ------------------------------------------------------------------ */

export function SuspiciousProcesses({
  profiles,
  findings,
  onSelect,
}: {
  profiles: ProcessProfileSummary[];
  findings: Finding[];
  onSelect: (pid: number) => void;
}) {
  const suspicious = useMemo(
    () =>
      profiles
        .filter(
          (item) => item.verdict === "suspicious" || item.verdict === "malicious",
        )
        .sort((a, b) => b.score - a.score),
    [profiles],
  );
  const findingsByPid = useMemo(() => {
    const map = new Map<number, Finding[]>();
    findings.forEach((item) => {
      if (item.process_pid)
        map.set(item.process_pid, [...(map.get(item.process_pid) || []), item]);
    });
    return map;
  }, [findings]);

  return (
    <div className="panel finding-panel">
      <div className="panel-title">
        <div>
          <ShieldAlert size={16} />
          <strong>Suspicious processes</strong>
          <span>{suspicious.length}</span>
        </div>
      </div>
      {suspicious.map((profile) => {
        const related = (findingsByPid.get(profile.pid) || [])
          .sort((a, b) => b.score - a.score)
          .slice(0, 4);
        const counters = profile.counters || {};
        return (
          <article className="suspect-card" key={profile.pid}>
            <div className="suspect-head">
              <VerdictBadge verdict={profile.verdict} score={profile.score} />
              <button className="suspect-name" onClick={() => onSelect(profile.pid)}>
                {profile.name || `PID ${profile.pid}`}
                <small>
                  PID {profile.pid}
                  {profile.parent_name
                    ? ` · launched by ${profile.parent_name}`
                    : ""}
                </small>
              </button>
            </div>
            <div className="suspect-cmd">
              <code>{profile.command_line || profile.image_path || "No command line"}</code>
              {profile.command_line && (
                <CopyButton value={profile.command_line} label="command line" />
              )}
            </div>
            {!!profile.tags.length && (
              <span className="tag-strip">
                {profile.tags.map((tag) => (
                  <b key={tag}>{tag}</b>
                ))}
              </span>
            )}
            <div className="suspect-facts">
              {(counters.files_created || 0) > 0 && (
                <b>{counters.files_created} file(s) created</b>
              )}
              {(counters.files_executed || 0) > 0 && (
                <b className="hot">dropped file executed</b>
              )}
              {(counters.persistence_events || 0) > 0 && (
                <b className="hot">{counters.persistence_events} persistence</b>
              )}
              {(counters.services_created || 0) > 0 && (
                <b className="hot">service created</b>
              )}
              {(counters.scheduled_tasks_created || 0) > 0 && (
                <b className="hot">scheduled task</b>
              )}
              {(counters.network_connections || 0) > 0 && (
                <b>{counters.network_connections} connection(s)</b>
              )}
              {(counters.dns_queries || 0) > 0 && (
                <b>{counters.dns_queries} DNS quer{(counters.dns_queries || 0) > 1 ? "ies" : "y"}</b>
              )}
            </div>
            {!!related.length && (
              <div className="suspect-findings">
                {related.map((item) => (
                  <div key={item.id}>
                    <SeverityBadge severity={item.severity} score={item.score} />
                    <span>{item.title}</span>
                  </div>
                ))}
              </div>
            )}
          </article>
        );
      })}
      {!suspicious.length && (
        <div className="empty">
          No process currently scores as suspicious. Review findings and raw
          telemetry before concluding the sample is safe.
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Commands view: every command line executed, chronological.          */
/* ------------------------------------------------------------------ */

const INTERESTING_CLASSES = new Set(["sample", "suspicious", "active"]);

export function CommandExecutionsPanel({
  profiles,
  onSelect,
}: {
  profiles: ProcessProfileSummary[];
  onSelect: (pid: number) => void;
}) {
  const [showAll, setShowAll] = useState(false);
  const [filter, setFilter] = useState("");

  const byPid = useMemo(
    () => new Map(profiles.map((item) => [item.pid, item])),
    [profiles],
  );
  const rows = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return profiles
      .filter((item) => item.command_line)
      .filter((item) => {
        if (!showAll) {
          const parent = item.ppid ? byPid.get(item.ppid) : undefined;
          const interesting =
            INTERESTING_CLASSES.has(item.display_class) ||
            item.windows_normal || // present only after "Show"
            item.sample_tree ||
            item.tags.length > 0 ||
            item.interpreter ||
            !!parent?.interpreter;
          if (!interesting) return false;
        }
        if (!needle) return true;
        return `${item.name || ""} ${item.command_line || ""} ${item.parent_name || ""}`
          .toLowerCase()
          .includes(needle);
      })
      .sort((a, b) => {
        const left = a.start_time || a.first_activity || "";
        const right = b.start_time || b.first_activity || "";
        if (left && right) return left.localeCompare(right);
        return left ? -1 : right ? 1 : a.pid - b.pid;
      });
  }, [profiles, byPid, showAll, filter]);
  const hidden = profiles.filter((item) => item.command_line).length - rows.length;

  return (
    <div className="panel finding-panel">
      <div className="panel-title">
        <div>
          <TerminalSquare size={16} />
          <strong>Command executions</strong>
          <span>{rows.length}</span>
        </div>
        <div className="panel-actions">
          <input
            className="cmd-filter"
            placeholder="Filter commands…"
            value={filter}
            onChange={(event) => setFilter(event.target.value)}
          />
          <button className="ghost-btn" onClick={() => setShowAll((value) => !value)}>
            {showAll
              ? "Hide OS background"
              : `Show all${!filter && hidden > 0 ? ` (+${hidden})` : ""}`}
          </button>
        </div>
      </div>
      {rows.map((profile) => (
        <article className="suspect-card" key={profile.pid}>
          <div className="suspect-head">
            {(profile.verdict !== "none" && profile.verdict !== "clean") ||
            profile.score >= 20 ? (
              <VerdictBadge verdict={profile.verdict} score={profile.score} />
            ) : null}
            <button className="suspect-name" onClick={() => onSelect(profile.pid)}>
              {profile.name || `PID ${profile.pid}`}
              <small>
                PID {profile.pid}
                {profile.parent_name ? ` · launched by ${profile.parent_name}` : ""}
                {profile.start_time ? ` · ${formatTime(profile.start_time)}` : ""}
              </small>
            </button>
          </div>
          <div className="suspect-cmd">
            <code>{profile.command_line}</code>
            <CopyButton value={profile.command_line || ""} label="command line" />
          </div>
          {!!profile.tags.length && (
            <span className="tag-strip">
              {profile.tags.map((tag) => (
                <b key={tag}>{tag}</b>
              ))}
            </span>
          )}
        </article>
      ))}
      {!rows.length && (
        <div className="empty">
          {filter
            ? "No command line matches the filter."
            : "No command executions recorded in the sample tree yet. Use “Show all” to include OS background processes."}
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Grouped activity panels, built from the visible raw-event window.   */
/* ------------------------------------------------------------------ */

interface FileGroup {
  pid: number | null;
  process: string;
  path: string;
  created: number;
  modified: number;
  deleted: number;
  renamed: number;
  sha256: string | null;
  first: string;
  last: string;
}

export function GroupedFilePanel({
  events,
  profileMap,
  onSelect,
}: {
  events: Event[];
  profileMap: Map<number, ProcessProfileSummary>;
  onSelect: (pid: number) => void;
}) {
  const groups = useMemo(() => {
    const map = new Map<string, FileGroup>();
    events.forEach((event) => {
      if (event.category !== "file" || !event.target) return;
      const key = `${event.process_pid}|${event.target.toLowerCase()}`;
      let row = map.get(key);
      if (!row) {
        row = {
          pid: event.process_pid,
          process: event.process_name || "system",
          path: event.target,
          created: 0,
          modified: 0,
          deleted: 0,
          renamed: 0,
          sha256: null,
          first: event.timestamp,
          last: event.timestamp,
        };
        map.set(key, row);
      }
      const action = event.action.toLowerCase();
      if (action === "create") row.created += 1;
      else if (action === "write" || action === "modify") row.modified += 1;
      else if (action === "delete") row.deleted += 1;
      else if (action === "rename") row.renamed += 1;
      if (event.sha256) row.sha256 = row.sha256 || event.sha256;
      if (event.timestamp < row.first) row.first = event.timestamp;
      if (event.timestamp > row.last) row.last = event.timestamp;
    });
    return [...map.values()].sort((a, b) => {
      const hotA = pathBadge(a.path) && pathBadge(a.path) !== "Windows" ? 1 : 0;
      const hotB = pathBadge(b.path) && pathBadge(b.path) !== "Windows" ? 1 : 0;
      return hotB - hotA || a.first.localeCompare(b.first);
    });
  }, [events]);

  return (
    <div className="panel">
      <div className="panel-title">
        <div>
          <FolderOpen size={16} />
          <strong>File activity by process and path</strong>
          <span>{groups.length}</span>
        </div>
      </div>
      <div className="pd-table grouped-table">
        {groups.slice(0, 400).map((row) => {
          const profile = row.pid ? profileMap.get(row.pid) : undefined;
          return (
            <div className="pd-row" key={`${row.pid}-${row.path}`}>
              <span className="pd-ops">
                {row.created > 0 && <b className="op-create">created ×{row.created}</b>}
                {row.modified > 0 && <b className="op-modify">written ×{row.modified}</b>}
                {row.renamed > 0 && <b className="op-modify">renamed ×{row.renamed}</b>}
                {row.deleted > 0 && <b className="op-delete">deleted ×{row.deleted}</b>}
              </span>
              <div className="pd-row-main">
                <code title={row.path}>
                  {pathBadge(row.path) && (
                    <b
                      className={`path-badge ${pathBadge(row.path) !== "Windows" ? "hot" : ""}`}
                    >
                      {pathBadge(row.path)}
                    </b>
                  )}
                  {row.path}
                </code>
                <small>
                  <button
                    className="pivot-pid"
                    onClick={() => row.pid && onSelect(row.pid)}
                    disabled={!row.pid}
                  >
                    {row.process}
                    {row.pid ? ` (${row.pid})` : ""}
                  </button>
                  {profile && (profile.verdict === "suspicious" || profile.verdict === "malicious") && (
                    <VerdictBadge verdict={profile.verdict} />
                  )}
                  {" · "}
                  {formatTime(row.first)}
                  {row.sha256 ? ` · SHA-256 ${row.sha256.slice(0, 12)}…` : ""}
                </small>
              </div>
              <CopyButton value={row.path} label="path" />
            </div>
          );
        })}
        {!groups.length && (
          <div className="empty">No file events in the current window.</div>
        )}
      </div>
    </div>
  );
}

interface RegistryGroup {
  pid: number | null;
  process: string;
  key: string;
  valueName: string | null;
  operation: string;
  count: number;
  first: string;
}

function parseValueName(detail: string | null): string | null {
  if (!detail) return null;
  try {
    const parsed = JSON.parse(detail);
    const value = parsed?.value_name ?? parsed?.ValueName;
    return value ? String(value) : null;
  } catch {
    return null;
  }
}

function normalizeRegistryOperation(action: string, valueName: string | null) {
  const lowered = action.toLowerCase();
  if (lowered === "modify" || lowered === "set") return "SetValue";
  if (lowered === "create") return valueName ? "SetValue" : "CreateKey";
  if (lowered === "delete") return valueName ? "DeleteValue" : "DeleteKey";
  return action;
}

export function GroupedRegistryPanel({
  events,
  onSelect,
}: {
  events: Event[];
  onSelect: (pid: number) => void;
}) {
  const groups = useMemo(() => {
    const map = new Map<string, RegistryGroup>();
    events.forEach((event) => {
      if (event.category !== "registry" || !event.target) return;
      const valueName = parseValueName(event.detail);
      const operation = normalizeRegistryOperation(event.action, valueName);
      const key = `${event.process_pid}|${event.target.toLowerCase()}|${valueName || ""}|${operation}`;
      const row = map.get(key);
      if (row) {
        row.count += 1;
        return;
      }
      map.set(key, {
        pid: event.process_pid,
        process: event.process_name || "system",
        key: event.target,
        valueName,
        operation,
        count: 1,
        first: event.timestamp,
      });
    });
    return [...map.values()].sort((a, b) => a.first.localeCompare(b.first));
  }, [events]);

  return (
    <div className="panel">
      <div className="panel-title">
        <div>
          <FileCode2 size={16} />
          <strong>Normalized registry operations</strong>
          <span>{groups.length}</span>
        </div>
      </div>
      <div className="pd-table grouped-table">
        {groups.slice(0, 400).map((row, index) => (
          <div className="pd-row" key={index}>
            <span className="pd-ops">
              <b
                className={`op-${row.operation.toLowerCase().includes("delete") ? "delete" : row.operation === "CreateKey" ? "create" : "modify"}`}
              >
                {row.operation}
                {row.count > 1 ? ` ×${row.count}` : ""}
              </b>
            </span>
            <div className="pd-row-main">
              <code title={row.key}>
                {row.key}
                {row.valueName ? ` → ${row.valueName}` : ""}
              </code>
              <small>
                <button
                  className="pivot-pid"
                  onClick={() => row.pid && onSelect(row.pid)}
                  disabled={!row.pid}
                >
                  {row.process}
                  {row.pid ? ` (${row.pid})` : ""}
                </button>
                {" · "}
                {formatTime(row.first)}
              </small>
            </div>
            <CopyButton value={row.key} label="registry key" />
          </div>
        ))}
        {!groups.length && (
          <div className="empty">No registry events in the current window.</div>
        )}
      </div>
    </div>
  );
}

export function NetworkByProcessPanel({
  profiles,
  kind,
  onSelect,
}: {
  profiles: ProcessProfileSummary[];
  kind: "network" | "dns";
  onSelect: (pid: number) => void;
}) {
  const rows = useMemo(
    () =>
      profiles
        .filter((item) =>
          kind === "dns"
            ? (item.counters?.dns_queries || 0) > 0
            : (item.counters?.network_connections || 0) +
                (item.counters?.network_traffic || 0) >
              0,
        )
        .sort((a, b) => b.score - a.score),
    [profiles, kind],
  );
  return (
    <div className="panel">
      <div className="panel-title">
        <div>
          {kind === "dns" ? <Globe2 size={16} /> : <Network size={16} />}
          <strong>
            {kind === "dns" ? "DNS activity" : "Network activity"} by process
          </strong>
          <span>{rows.length}</span>
        </div>
      </div>
      <div className="pd-table grouped-table">
        {rows.slice(0, 200).map((profile) => (
          <button
            className="pd-row pd-row-click"
            key={profile.pid}
            onClick={() => onSelect(profile.pid)}
          >
            <span className="pd-ops">
              {(profile.verdict !== "none" || profile.score >= 20) ? (
                <VerdictBadge verdict={profile.verdict} score={profile.score} />
              ) : (
                <b className="op-net">
                  {kind === "dns"
                    ? `${profile.counters?.dns_queries || 0} queries`
                    : `${profile.counters?.network_connections || 0} conn`}
                </b>
              )}
            </span>
            <div className="pd-row-main">
              <code>
                {profile.name || `PID ${profile.pid}`} ({profile.pid})
              </code>
              <small>
                {kind === "dns"
                  ? `${profile.counters?.dns_queries || 0} DNS queries`
                  : `${profile.counters?.network_connections || 0} connections · ${profile.counters?.network_traffic || 0} traffic events`}
                {profile.display_class === "trusted"
                  ? " · trusted context"
                  : ""}
              </small>
            </div>
          </button>
        ))}
        {!rows.length && (
          <div className="empty">
            No {kind === "dns" ? "DNS" : "network"} activity attributed to a
            process yet.
          </div>
        )}
      </div>
    </div>
  );
}
