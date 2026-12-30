import { useEffect, useMemo, useState } from "react";
import {
  ChevronDown,
  ChevronRight,
  Cpu,
  GitBranch,
  TerminalSquare,
} from "lucide-react";
import type {
  Process,
  ProcessProfileSummary,
  RootProcess,
} from "../types";
import { VerdictBadge, WindowsHiddenRow, baseName } from "../ui";

interface TreeProps {
  profiles: ProcessProfileSummary[];
  fallback: Process[];
  rootProcess: RootProcess | null;
  selectedPid: number | null;
  onSelect: (pid: number | null) => void;
  onMarkSample: (pid: number) => void;
  showWindows: boolean;
  onToggleWindows: () => void;
  variant?: "full" | "compact";
}

function synthesize(process: Process): ProcessProfileSummary {
  return {
    pid: process.pid,
    ppid: process.ppid,
    name: process.name,
    image_path: process.path,
    command_line: process.command_line,
    username: null,
    start_time: process.timestamp,
    end_time: null,
    state: "unknown",
    parent_name: null,
    children: [],
    counters: {},
    score: 0,
    severity: "info",
    verdict: "none",
    trust_score: 50,
    signed: null,
    signature_valid: "unknown",
    publisher: null,
    signer_subject: null,
    sha256: null,
    sample_tree: false,
    is_root: false,
    interpreter: false,
    tags: [],
    signatures: [],
    yara: [],
    relevant: true,
    relevance_reasons: ["awaiting first analysis pass"],
    display_class: "active",
    windows_normal: false,
    windows_basis: null,
    finding_count: 0,
    background_finding_count: 0,
    first_activity: process.timestamp,
    last_activity: null,
  };
}

const RELEVANT_CLASSES = new Set(["sample", "suspicious", "active"]);

export default function ProcessTreePanel({
  profiles,
  fallback,
  rootProcess,
  selectedPid,
  onSelect,
  onMarkSample,
  showWindows,
  onToggleWindows,
  variant = "full",
}: TreeProps) {
  const [showTrusted, setShowTrusted] = useState(false);
  const [showBackground, setShowBackground] = useState(false);
  const [collapsed, setCollapsed] = useState<Set<number>>(new Set());
  const [autoCollapsedFor, setAutoCollapsedFor] = useState<string>("");

  const merged = useMemo(() => {
    if (!profiles.length) return fallback.map(synthesize);
    const known = new Set(profiles.map((profile) => profile.pid));
    return [
      ...profiles,
      ...fallback
        .filter((process) => process.pid && !known.has(process.pid)) // 0 is idle time, not a program
        .map(synthesize),
    ];
  }, [profiles, fallback]);

  const byPid = useMemo(
    () => new Map(merged.map((profile) => [profile.pid, profile])),
    [merged],
  );

  const childrenOf = useMemo(() => {
    const map = new Map<number, ProcessProfileSummary[]>();
    merged.forEach((profile) => {
      if (
        profile.ppid &&
        profile.ppid !== profile.pid &&
        byPid.has(profile.ppid)
      ) {
        map.set(profile.ppid, [...(map.get(profile.ppid) || []), profile]);
      }
    });
    return map;
  }, [merged, byPid]);

  // Which processes pass the current visibility filters.
  const visiblePids = useMemo(() => {
    const keep = new Set<number>();
    merged.forEach((profile) => {
      const cls = profile.display_class;
      if (profile.windows_normal) {
        if (showWindows) keep.add(profile.pid);
      } else if (
        RELEVANT_CLASSES.has(cls) ||
        (cls === "trusted" && showTrusted) ||
        (cls === "background" && showBackground)
      )
        keep.add(profile.pid);
    });
    // Ancestors of visible nodes stay as connective context.
    [...keep].forEach((pid) => {
      let parent = byPid.get(pid)?.ppid;
      const guard = new Set<number>();
      while (parent && byPid.has(parent) && !guard.has(parent)) {
        guard.add(parent);
        const node = byPid.get(parent)!;
        if (showWindows || !node.windows_normal) keep.add(parent);
        parent = node.ppid;
      }
    });
    return keep;
  }, [merged, byPid, showTrusted, showBackground, showWindows]);

  // Auto-collapse branches whose entire subtree is trusted/background noise.
  useEffect(() => {
    const signature = `${merged.length}:${merged.filter((item) => item.display_class === "suspicious").length}`;
    if (signature === autoCollapsedFor) return;
    const noisy = new Set<number>();
    const subtreeInteresting = (pid: number, seen: Set<number>): boolean => {
      if (seen.has(pid)) return false;
      seen.add(pid);
      const profile = byPid.get(pid);
      if (!profile) return false;
      if (RELEVANT_CLASSES.has(profile.display_class)) return true;
      return (childrenOf.get(pid) || []).some((child) =>
        subtreeInteresting(child.pid, seen),
      );
    };
    merged.forEach((profile) => {
      if (
        (childrenOf.get(profile.pid) || []).length &&
        !subtreeInteresting(profile.pid, new Set())
      )
        noisy.add(profile.pid);
    });
    setCollapsed(noisy);
    setAutoCollapsedFor(signature);
  }, [merged, byPid, childrenOf, autoCollapsedFor]);

  const rows = useMemo(() => {
    const visible = merged.filter((profile) => visiblePids.has(profile.pid));
    const known = new Set(visible.map((profile) => profile.pid));
    const roots = visible.filter(
      (profile) =>
        !profile.ppid ||
        !known.has(profile.ppid) ||
        profile.ppid === profile.pid,
    );
    const result: {
      profile: ProcessProfileSummary;
      depth: number;
      hasChildren: boolean;
    }[] = [];
    const visited = new Set<number>();
    const visit = (profile: ProcessProfileSummary, depth: number) => {
      if (visited.has(profile.pid)) return;
      visited.add(profile.pid);
      const kids = (childrenOf.get(profile.pid) || []).filter((child) =>
        known.has(child.pid),
      );
      result.push({ profile, depth, hasChildren: !!kids.length });
      if (!collapsed.has(profile.pid))
        kids.forEach((child) => visit(child, depth + 1));
    };
    roots.forEach((profile) => visit(profile, 0));
    visible.forEach((profile) => visit(profile, 0));
    return result;
  }, [merged, visiblePids, childrenOf, collapsed]);

  const hiddenCount = merged.length - visiblePids.size;
  const trustedCount = merged.filter(
    (item) => item.display_class === "trusted" && !item.windows_normal,
  ).length;
  const windowsCount = merged.filter((item) => item.windows_normal).length;
  const backgroundCount = merged.filter(
    (item) => item.display_class === "background",
  ).length;
  const renderedRows = rows.slice(0, variant === "compact" ? 400 : 1500);

  return (
    <div className={`panel process-panel ${variant === "full" ? "process-panel-full" : ""}`}>
      <div className="panel-title">
        <div>
          <GitBranch size={16} />
          <strong>Process tree</strong>
          <span>
            {visiblePids.size} shown
            {hiddenCount > 0 ? ` · ${hiddenCount} hidden` : ""}
          </span>
        </div>
      </div>
      <div className="tree-filters">
        <button
          className={showTrusted ? "active" : ""}
          onClick={() => setShowTrusted((value) => !value)}
          title="Show other contextually trusted processes, such as browser helpers"
        >
          Trusted ({trustedCount})
        </button>
        <button
          className={showBackground ? "active" : ""}
          onClick={() => setShowBackground((value) => !value)}
          title="Show processes without recorded activity"
        >
          Background ({backgroundCount})
        </button>
        <button
          className={showTrusted && showBackground && showWindows ? "active" : ""}
          onClick={() => {
            const all = !(showTrusted && showBackground && showWindows);
            if (all !== showWindows) onToggleWindows();
            setShowTrusted(all);
            setShowBackground(all);
          }}
          title="Show every raw process; telemetry is never deleted"
        >
          All raw
        </button>
      </div>
      <div className="tree">
        {renderedRows.map(({ profile, depth, hasChildren }) => {
          const counters = profile.counters || {};
          const fileCount =
            (counters.files_created || 0) +
            (counters.files_modified || 0) +
            (counters.files_deleted || 0);
          const registryCount =
            (counters.registry_set || 0) +
            (counters.registry_created || 0) +
            (counters.registry_deleted || 0);
          const networkCount =
            (counters.network_connections || 0) + (counters.dns_queries || 0);
          const persistenceCount = counters.persistence_events || 0;
          const dim = !(
            RELEVANT_CLASSES.has(profile.display_class) ||
            (profile.windows_normal && showWindows) ||
            (profile.display_class === "trusted" && showTrusted) ||
            (profile.display_class === "background" && showBackground)
          );
          return (
            <div
              className={`tree-row risk-tree-row node-${profile.display_class} ${selectedPid === profile.pid ? "selected" : ""} ${dim ? "dim" : ""}`}
              style={{ paddingLeft: 7 + depth * 15 }}
              key={profile.pid}
            >
              <button
                className="tree-toggle"
                disabled={!hasChildren}
                onClick={() =>
                  setCollapsed((current) => {
                    const next = new Set(current);
                    next.has(profile.pid)
                      ? next.delete(profile.pid)
                      : next.add(profile.pid);
                    return next;
                  })
                }
              >
                {hasChildren ? (
                  collapsed.has(profile.pid) ? (
                    <ChevronRight size={11} />
                  ) : (
                    <ChevronDown size={11} />
                  )
                ) : null}
              </button>
              <button
                className="process-select"
                onClick={() =>
                  onSelect(selectedPid === profile.pid ? null : profile.pid)
                }
                title={`${profile.command_line || ""}\n${profile.image_path || ""}`}
              >
                <div className={`proc-icon proc-icon-${profile.display_class}`}>
                  {profile.interpreter ? (
                    <TerminalSquare size={13} />
                  ) : (
                    <Cpu size={13} />
                  )}
                </div>
                <div>
                  <strong>
                    <i
                      className={`state-dot state-${profile.state}`}
                      title={profile.state}
                    />
                    {profile.name || baseName(profile.image_path) || `PID ${profile.pid}`}
                    <small className="pid-inline"> {profile.pid}</small>
                    {profile.is_root && (
                      <em className="root-flag">
                        sample root{rootProcess?.inferred ? " (inferred)" : ""}
                      </em>
                    )}
                  </strong>
                  <em className="cmdline-preview">
                    {profile.command_line ||
                      profile.image_path ||
                      "No command line recorded"}
                  </em>
                  {variant === "full" && !!profile.tags.length && (
                    <span className="tag-strip">
                      {profile.tags.slice(0, 3).map((tag) => (
                        <b key={tag}>{tag}</b>
                      ))}
                    </span>
                  )}
                  <span className="counter-strip">
                    {fileCount > 0 && <b className="c-file">{fileCount} file</b>}
                    {registryCount > 0 && (
                      <b className="c-registry">{registryCount} reg</b>
                    )}
                    {networkCount > 0 && (
                      <b className="c-network">{networkCount} net</b>
                    )}
                    {persistenceCount > 0 && (
                      <b className="c-persistence">
                        {persistenceCount} persistence
                      </b>
                    )}
                    {profile.finding_count > 0 && (
                      <b className="c-finding">
                        {profile.finding_count} finding
                        {profile.finding_count > 1 ? "s" : ""}
                      </b>
                    )}
                  </span>
                </div>
                {(profile.verdict !== "none" || profile.score >= 20) && (
                  <VerdictBadge verdict={profile.verdict} score={profile.score} />
                )}
              </button>
              {variant === "full" && profile.pid !== rootProcess?.pid && (
                <button
                  className="mark-sample"
                  onClick={() => onMarkSample(profile.pid)}
                  title="Prioritize this process and its descendants as the sample"
                >
                  Mark sample
                </button>
              )}
            </div>
          );
        })}
        {!merged.length && (
          <div className="empty small">No process telemetry yet.</div>
        )}
        {!!merged.length && !rows.length && (
          <div className="empty small">
            All processes are currently filtered. Enable Trusted or Background
            to see contextually suppressed activity.
          </div>
        )}
      </div>
      <WindowsHiddenRow
        count={windowsCount}
        showing={showWindows}
        onToggle={onToggleWindows}
      />
    </div>
  );
}
