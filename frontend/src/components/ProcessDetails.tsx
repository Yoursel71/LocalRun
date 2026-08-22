import { useEffect, useMemo, useState, type CSSProperties } from "react";
import {
  Activity,
  Cpu,
  RefreshCw,
  TerminalSquare,
  X,
} from "lucide-react";
import type {
  Finding,
  ProcessProfileDetail,
  ProcessProfileSummary,
} from "../types";
import {
  CopyButton,
  SeverityBadge,
  VerdictBadge,
  baseName,
  fetchJSON,
  formatDate,
  formatTime,
  pathBadge,
  tones,
} from "../ui";

const RING_COLORS: Record<string, string> = {
  malicious: "#e1584b",
  suspicious: "#e5a94f",
  clean: "#3bc89b",
  none: "#42a6f5",
};

function ScoreGauge({
  score,
  verdict,
}: {
  score: number;
  verdict: string;
}) {
  const color = RING_COLORS[verdict] || RING_COLORS.none;
  return (
    <div
      className="pd-gauge"
      style={
        {
          "--score": `${Math.min(100, Math.max(0, score)) * 3.6}deg`,
          "--ring": color,
        } as CSSProperties
      }
      title={`Process score ${score} / 100`}
    >
      <strong>{score}</strong>
      <span>OUT OF 100</span>
    </div>
  );
}

const SIGNATURE_BUCKETS: {
  key: string;
  label: string;
  severities: Set<string>;
}[] = [
  { key: "danger", label: "Danger", severities: new Set(["critical", "high"]) },
  { key: "warning", label: "Warning", severities: new Set(["medium", "low"]) },
  { key: "info", label: "Info", severities: new Set(["info"]) },
];

function SignatureSections({ profile }: { profile: ProcessProfileSummary }) {
  if (!profile.signatures?.length) return null;
  return (
    <div className="pd-signatures">
      {SIGNATURE_BUCKETS.map((bucket) => {
        const rows = profile.signatures.filter((item) =>
          bucket.severities.has(item.severity),
        );
        if (!rows.length) return null;
        return (
          <section key={bucket.key} className={`sig-section sig-${bucket.key}`}>
            <header>
              <strong>{bucket.label}</strong>
              <span>{rows.length}</span>
            </header>
            {rows.map((item) => (
              <div className="sig-row" key={item.tag}>
                <a
                  className="mitre-chip"
                  href={`https://attack.mitre.org/techniques/${item.mitre.replace(".", "/")}/`}
                  target="_blank"
                  rel="noreferrer"
                  title={`MITRE ATT&CK ${item.mitre_name}`}
                >
                  {item.mitre}
                </a>
                <div>
                  <b>{item.tag}</b>
                  <small>{item.description}</small>
                </div>
              </div>
            ))}
          </section>
        );
      })}
    </div>
  );
}

const TABS = [
  "Summary",
  "Files",
  "Registry",
  "Persistence",
  "Network",
  "Commands",
  "Modules",
  "Findings",
  "Timeline",
] as const;
type Tab = (typeof TABS)[number];

interface DetailsProps {
  analysisId: number;
  profile: ProcessProfileSummary;
  profileMap: Map<number, ProcessProfileSummary>;
  findings: Finding[];
  onSelectPid: (pid: number | null) => void;
  onClose: () => void;
}

function Field({
  label,
  value,
  copy,
}: {
  label: string;
  value: string | null | undefined;
  copy?: boolean;
}) {
  if (!value) return null;
  return (
    <div className="pd-field">
      <label>{label}</label>
      <div>
        <code>{value}</code>
        {copy && <CopyButton value={value} label={label} />}
      </div>
    </div>
  );
}

export default function ProcessDetailsPanel({
  analysisId,
  profile,
  profileMap,
  findings,
  onSelectPid,
  onClose,
}: DetailsProps) {
  const [tab, setTab] = useState<Tab>("Summary");
  const [detail, setDetail] = useState<ProcessProfileDetail | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    setTab("Summary");
  }, [profile.pid]);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError("");
    fetchJSON<ProcessProfileDetail>(
      `/api/analyses/${analysisId}/process-profiles/${profile.pid}`,
    )
      .then((data) => {
        if (!cancelled) setDetail(data);
      })
      .catch((e) => {
        if (!cancelled) {
          setDetail(null);
          setError(e instanceof Error ? e.message : String(e));
        }
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [analysisId, profile.pid]);

  const processFindings = useMemo(
    () =>
      findings
        .filter((item) => item.process_pid === profile.pid)
        .sort((a, b) => b.score - a.score),
    [findings, profile.pid],
  );

  const data = detail && detail.pid === profile.pid ? detail : null;
  const parent = profile.ppid ? profileMap.get(profile.ppid) : undefined;
  const counts: Record<Tab, number | null> = {
    Summary: null,
    Files: data ? data.files.length : null,
    Registry: data ? data.registry.length : null,
    Persistence: data ? data.persistence.length : null,
    Network: data ? data.dns.length + data.connections.length : null,
    Commands: profile.children.length,
    Modules: data ? data.modules.length : null,
    Findings: processFindings.length,
    Timeline: data ? data.timeline.length : null,
  };

  const signature =
    profile.signed === true
      ? `Signed${profile.signature_valid === "true" ? " · valid" : ""}${profile.publisher ? ` · ${profile.publisher}` : ""}`
      : profile.signed === false
        ? "Unsigned"
        : "Signature unknown";

  return (
    <div className="panel process-details">
      <div className="pd-head">
        <div className={`proc-icon proc-icon-${profile.display_class}`}>
          {profile.interpreter ? <TerminalSquare size={15} /> : <Cpu size={15} />}
        </div>
        <div className="pd-title">
          <strong>
            {profile.name || baseName(profile.image_path) || `PID ${profile.pid}`}
          </strong>
          <small>
            PID {profile.pid}
            {profile.ppid ? ` · PPID ${profile.ppid}` : ""}
            {profile.username ? ` · ${profile.username}` : ""} ·{" "}
            <i className={`state-text state-${profile.state}`}>{profile.state}</i>
          </small>
        </div>
        <VerdictBadge verdict={profile.verdict} score={profile.score} />
        <ScoreGauge score={profile.score} verdict={profile.verdict} />
        <button className="pd-close" onClick={onClose} title="Close details">
          <X size={14} />
        </button>
      </div>

      <div className="pd-cmdline">
        <label>COMMAND LINE</label>
        <div>
          <code>{profile.command_line || "No command line recorded"}</code>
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
        {!!profile.yara.length && (
          <span className="tag-strip yara-strip">
            {profile.yara.map((hit) => (
              <b key={hit.rule} title={hit.description}>
                YARA: {hit.rule}
              </b>
            ))}
          </span>
        )}
      </div>

      <SignatureSections profile={profile} />

      <div className="pd-tabs">
        {TABS.map((item) => (
          <button
            key={item}
            className={tab === item ? "active" : ""}
            onClick={() => setTab(item)}
          >
            {item}
            {counts[item] !== null && counts[item] !== 0 ? (
              <b>{counts[item]}</b>
            ) : null}
          </button>
        ))}
      </div>

      {error && <div className="pd-error">{error}</div>}
      {loading && !data && (
        <div className="pd-loading">
          <RefreshCw className="spin" size={13} /> Loading process profile…
        </div>
      )}

      <div className="pd-body">
        {tab === "Summary" && (
          <div className="pd-summary">
            <div className="pd-fields">
              <Field label="Image path" value={profile.image_path} copy />
              <Field
                label="Parent"
                value={
                  profile.ppid
                    ? `${parent?.name || profile.parent_name || "unknown"} (PID ${profile.ppid})`
                    : null
                }
              />
              <Field label="Started" value={profile.start_time ? formatDate(profile.start_time) : null} />
              <Field
                label="Ended"
                value={
                  profile.end_time
                    ? formatDate(profile.end_time)
                    : profile.state === "running"
                      ? "Still running at end of capture window"
                      : null
                }
              />
              <Field label="Signature" value={signature} />
              <Field label="Signer" value={profile.signer_subject} />
              <Field label="SHA-256" value={profile.sha256} copy />
              <Field label="Trust score" value={`${profile.trust_score}/100`} />
            </div>
            <div className="pd-counters">
              {Object.entries(profile.counters || {})
                .filter(([key, value]) => value > 0 && key !== "total_events")
                .map(([key, value]) => (
                  <div key={key}>
                    <b>{value.toLocaleString()}</b>
                    <span>{key.replaceAll("_", " ")}</span>
                  </div>
                ))}
              {!Object.values(profile.counters || {}).some(
                (value, index) =>
                  value > 0 &&
                  Object.keys(profile.counters)[index] !== "total_events",
              ) && (
                <div className="empty small">
                  No aggregated behavior recorded for this process.
                </div>
              )}
            </div>
            {!!profile.relevance_reasons.length && (
              <div className="pd-reasons">
                <label>WHY THIS PROCESS IS SHOWN</label>
                <span>
                  {profile.relevance_reasons.map((reason) => (
                    <b key={reason}>{reason}</b>
                  ))}
                </span>
              </div>
            )}
          </div>
        )}

        {tab === "Files" && (
          <div className="pd-table">
            {(data?.files || []).map((row) => (
              <div className="pd-row" key={row.path}>
                <span className="pd-ops">
                  {row.created > 0 && <b className="op-create">created ×{row.created}</b>}
                  {row.modified > 0 && <b className="op-modify">written ×{row.modified}</b>}
                  {row.renamed > 0 && <b className="op-modify">renamed ×{row.renamed}</b>}
                  {row.deleted > 0 && <b className="op-delete">deleted ×{row.deleted}</b>}
                  {row.executed > 0 && <b className="op-exec">executed ×{row.executed}</b>}
                  {row.module_loads > 0 && <b className="op-modify">loaded ×{row.module_loads}</b>}
                </span>
                <div className="pd-row-main">
                  <code title={row.path}>
                    {pathBadge(row.path) && (
                      <b className={`path-badge ${row.user_writable ? "hot" : ""}`}>
                        {pathBadge(row.path)}
                      </b>
                    )}
                    {row.yara.map((hit) => (
                      <b className="path-badge yara" key={hit.rule} title={hit.description}>
                        YARA: {hit.rule}
                      </b>
                    ))}
                    {row.path}
                  </code>
                  <small>
                    {row.sha256 ? `SHA-256 ${row.sha256.slice(0, 16)}… · ` : ""}
                    {row.first_seen ? formatTime(row.first_seen) : ""}
                    {row.last_seen && row.last_seen !== row.first_seen
                      ? ` – ${formatTime(row.last_seen)}`
                      : ""}
                  </small>
                </div>
                <CopyButton value={row.path} label="path" />
              </div>
            ))}
            {data && !data.files.length && (
              <div className="empty small">No file activity attributed to this process.</div>
            )}
          </div>
        )}

        {tab === "Registry" && (
          <div className="pd-table">
            {(data?.registry || []).map((row, index) => (
              <div className="pd-row" key={`${row.key}-${row.value_name}-${row.operation}-${index}`}>
                <span className="pd-ops">
                  <b className={`op-${row.operation.toLowerCase().includes("delete") ? "delete" : row.operation === "CreateKey" ? "create" : "modify"}`}>
                    {row.operation}
                    {row.count > 1 ? ` ×${row.count}` : ""}
                  </b>
                  {row.persistence && <b className="op-exec">{row.persistence}</b>}
                </span>
                <div className="pd-row-main">
                  <code title={row.key}>
                    {row.key}
                    {row.value_name ? ` → ${row.value_name}` : ""}
                  </code>
                  <small>{row.first_seen ? formatTime(row.first_seen) : ""}</small>
                </div>
                <CopyButton value={row.key} label="registry key" />
              </div>
            ))}
            {data && !data.registry.length && (
              <div className="empty small">No registry changes attributed to this process.</div>
            )}
          </div>
        )}

        {tab === "Persistence" && (
          <div className="pd-table">
            {(data?.persistence || []).map((row, index) => (
              <div className="pd-row" key={`${row.key}-${index}`}>
                <span className="pd-ops">
                  <b className="op-exec">{row.persistence}</b>
                  <b className="op-modify">{row.operation}</b>
                </span>
                <div className="pd-row-main">
                  <code title={row.key}>
                    {row.key}
                    {row.value_name ? ` → ${row.value_name}` : ""}
                  </code>
                  <small>{row.first_seen ? formatTime(row.first_seen) : ""}</small>
                </div>
                <CopyButton value={row.key} label="registry key" />
              </div>
            ))}
            {data && !data.persistence.length && (
              <div className="empty small">
                No registry persistence attributed to this process. Services and
                scheduled tasks appear in the timeline and findings.
              </div>
            )}
          </div>
        )}

        {tab === "Network" && (
          <div className="pd-network">
            <label>DNS QUERIES</label>
            <div className="pd-table">
              {(data?.dns || []).map((row) => (
                <div className="pd-row" key={row.domain}>
                  <span className="pd-ops">
                    <b className="op-net">×{row.count}</b>
                  </span>
                  <div className="pd-row-main">
                    <code>{row.domain}</code>
                    <small>
                      {row.first_seen ? formatTime(row.first_seen) : ""}
                      {row.last_seen && row.last_seen !== row.first_seen
                        ? ` – ${formatTime(row.last_seen)}`
                        : ""}
                    </small>
                  </div>
                  <CopyButton value={row.domain} label="domain" />
                </div>
              ))}
              {data && !data.dns.length && (
                <div className="empty small">No DNS queries.</div>
              )}
            </div>
            <label>CONNECTIONS</label>
            <div className="pd-table">
              {(data?.connections || []).map((row, index) => (
                <div className="pd-row" key={`${row.remote}-${row.port}-${index}`}>
                  <span className="pd-ops">
                    {row.connect_count > 0 && (
                      <b className="op-net">connect ×{row.connect_count}</b>
                    )}
                    {row.traffic_count > 0 && (
                      <b className="op-modify">traffic ×{row.traffic_count}</b>
                    )}
                  </span>
                  <div className="pd-row-main">
                    <code>
                      {row.remote}
                      {row.port ? `:${row.port}` : ""}
                      {row.protocol ? ` · ${row.protocol}` : ""}
                    </code>
                    <small>
                      {row.first_seen ? formatTime(row.first_seen) : ""}
                      {row.last_seen && row.last_seen !== row.first_seen
                        ? ` – ${formatTime(row.last_seen)}`
                        : ""}
                    </small>
                  </div>
                  <CopyButton value={`${row.remote}${row.port ? `:${row.port}` : ""}`} label="endpoint" />
                </div>
              ))}
              {data && !data.connections.length && (
                <div className="empty small">No network connections.</div>
              )}
            </div>
          </div>
        )}

        {tab === "Commands" && (
          <div className="pd-table">
            {profile.children
              .map((pid) => ({ pid, child: profileMap.get(pid) }))
              .sort((a, b) =>
                (a.child?.start_time || "").localeCompare(b.child?.start_time || ""),
              )
              .map(({ pid, child }) => (
                <div className="pd-row pd-cmd-row" key={pid}>
                  <span className="pd-ops">
                    {child && (child.verdict !== "none" || child.score >= 20) ? (
                      <VerdictBadge verdict={child.verdict} score={child.score} />
                    ) : (
                      <b className="op-modify">exec</b>
                    )}
                  </span>
                  <div className="pd-row-main">
                    <button
                      className="pd-row-click pd-cmd-name"
                      onClick={() => onSelectPid(pid)}
                    >
                      {child?.name || "unknown"} (PID {pid})
                      {child?.start_time ? (
                        <small> · {formatTime(child.start_time)}</small>
                      ) : null}
                    </button>
                    <code className="pd-cmd-line">
                      {child?.command_line || child?.image_path || "No command line recorded"}
                    </code>
                    {!!child?.tags.length && (
                      <span className="tag-strip">
                        {child.tags.map((tag) => (
                          <b key={tag}>{tag}</b>
                        ))}
                      </span>
                    )}
                  </div>
                  {child?.command_line && (
                    <CopyButton value={child.command_line} label="command line" />
                  )}
                </div>
              ))}
            {!profile.children.length && (
              <div className="empty small">
                No observed child processes — this process executed no commands.
              </div>
            )}
          </div>
        )}

        {tab === "Modules" && (
          <div className="pd-table">
            {(data?.modules || []).map((row) => (
              <div className="pd-row" key={row.path}>
                <span className="pd-ops">
                  <b className={row.user_writable ? "op-exec" : "op-modify"}>
                    load ×{row.count}
                  </b>
                </span>
                <div className="pd-row-main">
                  <code title={row.path}>
                    {row.user_writable && <b className="path-badge hot">user-writable</b>}
                    {row.path}
                  </code>
                  <small>{row.first_seen ? formatTime(row.first_seen) : ""}</small>
                </div>
              </div>
            ))}
            {data && !data.modules.length && (
              <div className="empty small">No module loads recorded.</div>
            )}
          </div>
        )}

        {tab === "Findings" && (
          <div className="pd-table">
            {processFindings.map((item) => (
              <div className="pd-row" key={item.id}>
                <span className="pd-ops">
                  <SeverityBadge severity={item.severity} score={item.score} />
                </span>
                <div className="pd-row-main">
                  <code>{item.title}</code>
                  <small>{item.target || item.description}</small>
                </div>
              </div>
            ))}
            {!processFindings.length && (
              <div className="empty small">
                No findings for this process. A quiet process is not proof it is
                safe.
              </div>
            )}
          </div>
        )}

        {tab === "Timeline" && (
          <div className="pd-timeline">
            {(data?.timeline || []).map((entry, index) => (
              <div className="pd-timeline-row" key={`${entry.kind}-${index}`}>
                <time>{formatTime(entry.timestamp)}</time>
                <i style={{ background: tones[entry.kind] || "#7c8794" }} />
                <div>
                  <strong>{entry.title}</strong>
                  {entry.detail && <small>{entry.detail}</small>}
                </div>
              </div>
            ))}
            {data && !data.timeline.length && (
              <div className="empty small">
                <Activity size={13} /> No timeline entries.
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
