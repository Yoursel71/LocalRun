import { useMemo, useState } from "react";
import {
  Activity,
  Radar,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type {
  Event,
  IOC,
  ProcessProfileSummary,
  Severity,
  YaraMatch,
  YaraStatus,
} from "../types";
import {
  CopyButton,
  SeverityBadge,
  VerdictBadge,
  baseName,
  formatTime,
  severityOrder,
  tones,
} from "../ui";

/* ------------------------------------------------------------------ */
/* Attack timeline — process swimlanes with behavior markers.          */
/* ------------------------------------------------------------------ */

const MARKER_CATEGORIES = [
  "process",
  "file",
  "registry",
  "persistence",
  "network",
  "dns",
  "image",
] as const;

export function AttackTimeline({
  events,
  profiles,
  onSelect,
}: {
  events: Event[];
  profiles: ProcessProfileSummary[];
  onSelect: (pid: number) => void;
}) {
  const profileByPid = useMemo(
    () => new Map(profiles.map((p) => [p.pid, p])),
    [profiles],
  );

  const { lanes, min, span } = useMemo(() => {
    const withPid = events.filter((e) => e.process_pid);
    const times = withPid.map((e) => new Date(e.timestamp).getTime());
    const min = times.length ? Math.min(...times) : 0;
    const max = times.length ? Math.max(...times) : 1;
    const span = Math.max(1, max - min);
    const byPid = new Map<number, Event[]>();
    withPid.forEach((e) => {
      byPid.set(e.process_pid!, [...(byPid.get(e.process_pid!) || []), e]);
    });
    // Only lanes for relevant processes, or any pid with events if profiles absent.
    const lanes = [...byPid.entries()]
      .map(([pid, evs]) => ({ pid, events: evs, profile: profileByPid.get(pid) }))
      .filter(
        ({ profile }) =>
          !profile ||
          profile.windows_normal || // present only after "Show"
          ["sample", "suspicious", "active"].includes(profile.display_class),
      )
      .sort((a, b) => {
        const rank = (p?: ProcessProfileSummary) =>
          p?.verdict === "malicious"
            ? 0
            : p?.verdict === "suspicious"
              ? 1
              : p?.display_class === "sample"
                ? 2
                : 3;
        const ra = rank(a.profile);
        const rb = rank(b.profile);
        if (ra !== rb) return ra - rb;
        return (
          new Date(a.events[0].timestamp).getTime() -
          new Date(b.events[0].timestamp).getTime()
        );
      })
      .slice(0, 40);
    return { lanes, min, span };
  }, [events, profileByPid]);

  const [hover, setHover] = useState<{
    label: string;
    x: number;
    y: number;
  } | null>(null);

  return (
    <div className="panel">
      <div className="panel-title">
        <div>
          <Activity size={16} />
          <strong>Attack timeline</strong>
          <span>{lanes.length} processes</span>
        </div>
        <div className="lane-legend">
          {MARKER_CATEGORIES.map((cat) => (
            <span key={cat}>
              <i style={{ background: tones[cat] }} />
              {cat}
            </span>
          ))}
        </div>
      </div>
      {!lanes.length ? (
        <div className="empty">
          No process-attributed events in the current window.
        </div>
      ) : (
        <div className="swimlanes">
          {lanes.map(({ pid, events: evs, profile }) => (
            <div className="swimlane" key={pid}>
              <button
                className="lane-head"
                onClick={() => onSelect(pid)}
                title={profile?.command_line || profile?.image_path || ""}
              >
                <span className={`lane-dot node-${profile?.display_class || "active"}`} />
                <strong>{profile?.name || baseName(evs[0].process_path) || `PID ${pid}`}</strong>
                <small>{pid}</small>
                {profile && (profile.verdict === "suspicious" || profile.verdict === "malicious") && (
                  <VerdictBadge verdict={profile.verdict} />
                )}
              </button>
              <div className="lane-track">
                {evs.slice(0, 400).map((e) => {
                  const left = ((new Date(e.timestamp).getTime() - min) / span) * 100;
                  return (
                    <i
                      key={e.id}
                      className="lane-marker"
                      style={{
                        left: `${left}%`,
                        background: tones[e.category] || "#7c8794",
                      }}
                      onMouseEnter={(ev) =>
                        setHover({
                          label: `${formatTime(e.timestamp)} · ${e.category}/${e.action} · ${e.target || e.domain || e.dst_ip || ""}`,
                          x: ev.clientX,
                          y: ev.clientY,
                        })
                      }
                      onMouseLeave={() => setHover(null)}
                    />
                  );
                })}
              </div>
            </div>
          ))}
        </div>
      )}
      {hover && (
        <div
          className="lane-tooltip"
          style={{ left: hover.x + 12, top: hover.y + 12 }}
        >
          {hover.label}
        </div>
      )}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* IOC explorer — filters, pivots, YARA, defanged copy.                */
/* ------------------------------------------------------------------ */

const IOC_TYPES = [
  "all",
  "sha256",
  "domain",
  "ip",
  "port",
  "executable_path",
  "registry_key",
] as const;

function defang(type: string, value: string) {
  if (type === "domain" || type === "ip")
    return value.replace(/\./g, "[.]").replace(/^https?:\/\//i, (m) => m.replace(":", "[:]"));
  return value;
}

export function IocExplorer({
  iocs,
  onSelect,
}: {
  iocs: IOC[];
  onSelect: (pid: number) => void;
}) {
  const [type, setType] = useState<(typeof IOC_TYPES)[number]>("all");
  const [minRisk, setMinRisk] = useState<Severity | "all">("all");
  const [search, setSearch] = useState("");
  const [sampleOnly, setSampleOnly] = useState(false);

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return iocs.filter(
      (item) =>
        (type === "all" || item.type === type) &&
        (minRisk === "all" || severityOrder[item.risk_level] >= severityOrder[minRisk]) &&
        (!sampleOnly || item.sample_tree) &&
        (!needle || item.value.toLowerCase().includes(needle)),
    );
  }, [iocs, type, minRisk, search, sampleOnly]);

  const counts = useMemo(() => {
    const map: Record<string, number> = {};
    iocs.forEach((item) => (map[item.type] = (map[item.type] || 0) + 1));
    return map;
  }, [iocs]);

  return (
    <div className="panel ioc-explorer">
      <div className="panel-title">
        <div>
          <Radar size={16} />
          <strong>Indicators and investigation pivots</strong>
          <span>
            {filtered.length}
            {filtered.length !== iocs.length ? ` of ${iocs.length}` : ""}
          </span>
        </div>
      </div>
      <div className="ioc-controls">
        <div className="ioc-types">
          {IOC_TYPES.map((value) => (
            <button
              key={value}
              className={type === value ? "active" : ""}
              onClick={() => setType(value)}
            >
              {value === "all" ? "All" : value.replace("_", " ")}
              {value !== "all" && counts[value] ? <b>{counts[value]}</b> : null}
            </button>
          ))}
        </div>
        <div className="ioc-filters">
          <label>
            Min risk
            <select
              value={minRisk}
              onChange={(e) => setMinRisk(e.target.value as Severity | "all")}
            >
              <option value="all">any</option>
              {(["low", "medium", "high", "critical"] as Severity[]).map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
          </label>
          <button
            className={sampleOnly ? "active" : ""}
            onClick={() => setSampleOnly((v) => !v)}
          >
            Sample tree only
          </button>
          <input
            placeholder="Filter value…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
      </div>
      <div className="ioc-explorer-head">
        <span>RISK</span>
        <span>TYPE</span>
        <span>INDICATOR</span>
        <span>PROCESSES</span>
        <span>SEEN</span>
      </div>
      <div className="ioc-explorer-body">
        {filtered.slice(0, 600).map((item) => (
          <div className="ioc-explorer-row" key={`${item.type}-${item.value}`}>
            <SeverityBadge severity={item.risk_level} />
            <b>{item.type.replace("_", " ")}</b>
            <div className="ioc-value">
              <code title={item.value}>{defang(item.type, item.value)}</code>
              <CopyButton value={item.value} label="indicator" />
              {item.sample_tree && <span className="sample-flag">sample</span>}
              {!!item.yara_matches?.length && (
                <span className="yara-flag">YARA {item.yara_matches.length}</span>
              )}
            </div>
            <div className="ioc-procs">
              {item.processes.slice(0, 3).map((p) => (
                <button
                  key={p.pid}
                  className="pivot-pid"
                  onClick={() => onSelect(p.pid)}
                >
                  {p.name || "process"} ({p.pid})
                </button>
              ))}
              {!item.processes.length && <em>unattributed</em>}
              {item.finding_count > 0 && (
                <small>{item.finding_count} finding(s)</small>
              )}
            </div>
            <small className="ioc-seen">
              {formatTime(item.first_seen)}
              {item.connection_count > 0 ? ` · ${item.connection_count}×` : ""}
            </small>
          </div>
        ))}
        {!filtered.length && (
          <div className="empty">No indicators match the current filters.</div>
        )}
      </div>
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Signature & YARA enrichment view.                                   */
/* ------------------------------------------------------------------ */

export function SignaturePanel({
  profiles,
  matches,
  status,
  onSelect,
}: {
  profiles: ProcessProfileSummary[];
  matches: YaraMatch[];
  status: YaraStatus | null;
  onSelect: (pid: number) => void;
}) {
  const signatureRows = useMemo(
    () =>
      profiles
        .filter((p) => p.image_path && (p.relevant || p.signed === false))
        .sort((a, b) => {
          const rank = (s: boolean | null) => (s === false ? 0 : s === null ? 1 : 2);
          return rank(a.signed) - rank(b.signed) || b.score - a.score;
        })
        .slice(0, 200),
    [profiles],
  );

  return (
    <>
      <div className="panel finding-panel">
        <div className="panel-title">
          <div>
            <ShieldCheck size={16} />
            <strong>Defensive YARA matches</strong>
            <span>{matches.length}</span>
          </div>
        </div>
        <p className="panel-note">
          Rules loaded: {status?.rules_loaded ?? 0} · Compilation errors:{" "}
          {status?.compilation_errors.length ?? 0} ·{" "}
          {status?.available
            ? "scanner available"
            : "install localrun[yara] to enable scanning"}
        </p>
        <div className="finding-list">
          {matches.map((match) => (
            <article
              className="finding-card"
              key={`${match.sha256}-${match.namespace}-${match.rule}`}
            >
              <SeverityBadge severity={match.severity} score={match.score} />
              <div>
                <h3>{match.rule}</h3>
                <p>
                  {String(
                    match.meta.description ||
                      "Defensive YARA rule matched the artifact.",
                  )}
                </p>
                {!!match.meta.mitre && (
                  <div className="tag-strip">
                    {String(match.meta.mitre)
                      .split(",")
                      .map((technique) => technique.trim())
                      .filter(Boolean)
                      .map((technique) => (
                        <a
                          key={technique}
                          className="mitre-chip"
                          href={`https://attack.mitre.org/techniques/${technique.replace(".", "/")}/`}
                          target="_blank"
                          rel="noreferrer"
                        >
                          {technique}
                        </a>
                      ))}
                  </div>
                )}
                <div className="finding-context">
                  {match.process_pid ? (
                    <button
                      className="pivot-pid"
                      onClick={() => onSelect(match.process_pid!)}
                    >
                      PID {match.process_pid}
                    </button>
                  ) : (
                    <b>unattributed</b>
                  )}
                  <code>{match.file}</code>
                </div>
                <small className="mono-small">SHA-256 {match.sha256}</small>
              </div>
            </article>
          ))}
          {!matches.length && (
            <div className="empty">
              No YARA matches. Files are never executed by this scanner. Guest-only
              paths remain hash-associated until evidence is copied to the backend.
            </div>
          )}
        </div>
      </div>

      <div className="panel">
        <div className="panel-title">
          <div>
            <ShieldX size={16} />
            <strong>Signature &amp; trust enrichment</strong>
            <span>{signatureRows.length}</span>
          </div>
        </div>
        <div className="pd-table">
          {signatureRows.map((p) => (
            <button
              className="pd-row pd-row-click"
              key={p.pid}
              onClick={() => onSelect(p.pid)}
            >
              <span className="pd-ops">
                <b
                  className={
                    p.signed === false
                      ? "op-exec"
                      : p.signed === null
                        ? "op-modify"
                        : "op-net"
                  }
                >
                  {p.signed === false
                    ? "unsigned"
                    : p.signed === null
                      ? "unknown"
                      : p.signature_valid === "true"
                        ? "signed·valid"
                        : "signed"}
                </b>
              </span>
              <div className="pd-row-main">
                <code>
                  {p.name || `PID ${p.pid}`} ({p.pid})
                  {p.publisher ? ` · ${p.publisher}` : ""}
                </code>
                <small>
                  trust {p.trust_score}/100 · {p.image_path}
                  {p.yara.length ? ` · YARA ${p.yara.length}` : ""}
                </small>
              </div>
              {(p.verdict !== "none" || p.score >= 20) && (
                <VerdictBadge verdict={p.verdict} score={p.score} />
              )}
            </button>
          ))}
          {!signatureRows.length && (
            <div className="empty">No signable process images observed.</div>
          )}
        </div>
      </div>
    </>
  );
}
