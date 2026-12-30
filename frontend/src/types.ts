export type Category =
  | "all"
  | "process"
  | "file"
  | "registry"
  | "service"
  | "task"
  | "persistence"
  | "network"
  | "dns";
export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type View =
  | "overview"
  | "suspicious"
  | "process"
  | "commands"
  | "file"
  | "registry"
  | "persistence"
  | "service"
  | "task"
  | "network"
  | "dns"
  | "timeline"
  | "yara"
  | "iocs";

export interface Analysis {
  id: number;
  name: string;
  source_name: string | null;
  created_at: string;
  root_process_pid: number | null;
}

export interface Event {
  id: number;
  analysis_id: number;
  timestamp: string;
  source: string;
  category: Exclude<Category, "all"> | string;
  action: string;
  process_pid: number | null;
  process_ppid: number | null;
  process_name: string | null;
  process_path: string | null;
  target: string | null;
  detail: string | null;
  protocol: string | null;
  src_ip: string | null;
  src_port: number | null;
  dst_ip: string | null;
  dst_port: number | null;
  domain: string | null;
  md5: string | null;
  sha1: string | null;
  sha256: string | null;
}

export interface Summary {
  total_events: number;
  categories: Record<string, number>;
  domains: string[];
  ips: string[];
  ports: number[];
  hashes: string[];
  files_changed: number;
  processes: number;
  connections: number;
  sources: Record<string, number>;
  first_event: string | null;
  last_event: string | null;
}

export interface Process {
  pid: number;
  ppid: number | null;
  name: string;
  path: string | null;
  command_line: string | null;
  timestamp: string;
}

export interface LabContext {
  present: boolean;
  overall: "ready" | "review" | "unknown";
  environment_type: string;
  hostname?: string | null;
  os_name?: string | null;
  os_build?: string | null;
  network_mode: string;
  checkpoint_name?: string | null;
  sysmon_installed?: boolean | null;
  sysmon_running?: boolean | null;
  collector_versions?: Record<string, string>;
  captured_at?: string | null;
  checks: Record<
    "isolation" | "checkpoint" | "sysmon" | "tshark",
    "pass" | "warn" | "fail" | "unknown"
  >;
  safety?: {
    overall: "ready" | "warn" | "unknown";
    warnings: string[];
    network_isolated?: boolean | null;
    internet_access?: boolean | null;
    default_gateway_present?: boolean | null;
    dns_present?: boolean | null;
    checkpoint_age?: string | null;
    shared_resources_enabled?: boolean | null;
    agent_version?: string | null;
  };
  coverage: Record<string, number>;
}

export interface CaptureStatus {
  native: boolean;
  status: "capturing" | "stopped" | "imported";
  session_id?: string;
  hostname?: string | null;
  agent_version?: string | null;
  last_seen_at?: string;
}

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  description: string;
  severity: Severity;
  score: number;
  category: string;
  process_pid: number | null;
  process_name: string | null;
  target: string | null;
  event_ids: number[];
  timestamp: string;
  evidence: Record<string, unknown>;
  suppressed_reason: string | null;
}

export interface FindingsResponse {
  total: number;
  items: Finding[];
  raw_event_count: number;
  normalized_event_count: number;
}

export interface TriageResponse {
  findings: Finding[];
  finding_total: number;
  verdict: Verdict;
  chains: BehaviorChain[];
  process_risks: ProcessRisk[];
  iocs: IOC[];
  raw_event_count: number;
  normalized_event_count: number;
  cache_hit: boolean;
  suppressed_findings: Finding[];
  suppressed_total: number;
  trust_contexts: Record<string, ProcessTrust>;
  process_groups: ProcessGroup[];
  root_process: RootProcess | null;
  process_profiles: ProcessProfileSummary[];
  yara_matches: YaraMatch[];
  yara_status: YaraStatus;
  category_signals: CategorySignal[];
  story: Story;
}

export type StoryKind =
  | "execution"
  | "persistence"
  | "defense"
  | "privilege"
  | "credentials"
  | "discovery"
  | "network"
  | "file"
  | "impact"
  | "injection"
  | "spread"
  | "cleanup"
  | "yara";

export interface MitreTechnique {
  id: string;
  name: string;
  tactic: string;
  tactic_id: string;
}

export interface StoryStep {
  id: string;
  timestamp: string;
  offset_label: string;
  process_pid: number | null;
  process_name: string;
  kind: StoryKind;
  text: string;
  sentence: string;
  severity: Severity;
  techniques: MitreTechnique[];
  finding_ids: string[];
  event_ids: number[];
  event_count: number;
  sample_tree: boolean;
  note: string | null;
}

export interface Story {
  headline: string;
  steps: StoryStep[];
  omitted_steps: number;
  matrix: {
    tactic_id: string;
    tactic: string;
    techniques: (MitreTechnique & { severity: Severity; step_ids: string[] })[];
  }[];
  normal_windows_count: number;
}

export type MalwareCategory =
  | "rat"
  | "worm"
  | "ransomware"
  | "stealer"
  | "trojan_downloader";

export interface CategorySignal {
  category: MalwareCategory;
  confidence: number;
  contributing_chains: string[];
  contributing_rules: string[];
}

export interface BehaviorChain {
  chain_id: string;
  score: number;
  severity: Severity;
  title: string;
  description: string;
  processes: { pid: number; name: string | null; path: string | null }[];
  event_ids: number[];
  findings: string[];
  started_at: string;
  ended_at: string;
}

export interface ProcessRisk {
  process_pid: number;
  process_name: string | null;
  process_path: string | null;
  parent_process_id: number | null;
  command_line: string | null;
  start_timestamp: string | null;
  stop_timestamp: string | null;
  sha256: string | null;
  score: number;
  severity: Severity;
  reasons: {
    rule_id: string;
    title: string;
    score: number;
    severity: Severity;
    finding_id: string;
  }[];
  finding_count: number;
  trust_score: number;
  trusted_context: string[];
  suspicious_context: string[];
  signed: boolean | null;
  signature_valid: string;
  signer_subject: string | null;
  publisher: string | null;
  sample_tree: boolean;
}

export interface Verdict {
  score: number;
  level: string;
  severity: Severity;
  explanation: string;
  top_findings: {
    id: string;
    rule_id: string;
    title: string;
    score: number;
    severity: Severity;
  }[];
  high_critical_findings: number;
  suspicious_processes: number;
  persistence_findings: number;
  network_indicators: number;
  ioc_count: number;
  confidence: "low" | "medium" | "high";
  suppressed_findings: number;
  primary_reasons: string[];
  raw_event_count: number;
  normalized_event_count: number;
}

export interface IOC {
  type:
    | "sha256"
    | "domain"
    | "ip"
    | "port"
    | "executable_path"
    | "registry_key"
    | string;
  value: string;
  first_seen: string;
  last_seen: string;
  processes: { pid: number; name: string | null }[];
  finding_count: number;
  finding_ids: string[];
  risk_level: Severity;
  connection_count: number;
  sample_tree: boolean;
  signers: string[];
  yara_matches: YaraMatch[];
}

export interface ProcessTrust {
  process_pid: number;
  trust_score: number;
  trusted_context: string[];
  suspicious_context: string[];
  signed: boolean | null;
  signature_valid: string;
  signer_subject: string | null;
  publisher: string | null;
}

export interface ProcessGroup {
  name: string | null;
  pids: number[];
  instance_count: number;
  event_count: number;
  high_risk_findings: number;
  trusted: boolean;
  breakout: boolean;
}

export interface RootProcess {
  pid: number;
  name: string | null;
  path: string | null;
  inferred: boolean;
}

export type ProcessVerdict = "clean" | "none" | "suspicious" | "malicious";
export type DisplayClass =
  | "sample"
  | "suspicious"
  | "active"
  | "trusted"
  | "background";

export interface ProcessProfileSummary {
  pid: number;
  ppid: number | null;
  name: string | null;
  image_path: string | null;
  command_line: string | null;
  username: string | null;
  start_time: string | null;
  end_time: string | null;
  state: "running" | "terminated" | "pre-existing" | "unknown";
  parent_name: string | null;
  children: number[];
  counters: Record<string, number>;
  score: number;
  severity: Severity;
  verdict: ProcessVerdict;
  trust_score: number;
  signed: boolean | null;
  signature_valid: string;
  publisher: string | null;
  signer_subject: string | null;
  sha256: string | null;
  sample_tree: boolean;
  is_root: boolean;
  interpreter: boolean;
  tags: string[];
  signatures: CommandSignature[];
  yara: ProfileYaraHit[];
  relevant: boolean;
  relevance_reasons: string[];
  display_class: DisplayClass;
  windows_normal: boolean;
  windows_basis: { location: string; parent: string; signature: string } | null;
  finding_count: number;
  background_finding_count: number;
  first_activity: string | null;
  last_activity: string | null;
}

export interface CommandSignature {
  tag: string;
  mitre: string;
  mitre_name: string;
  severity: string;
  description: string;
}

export interface ProfileYaraHit {
  rule: string;
  namespace: string;
  severity: Severity;
  score: number;
  description: string;
  sha256: string | null;
  file: string | null;
}

export interface FileActivityRow {
  path: string;
  extension: string;
  created: number;
  modified: number;
  deleted: number;
  renamed: number;
  executed: number;
  module_loads: number;
  high_interest: boolean;
  user_writable: boolean;
  sha256: string | null;
  first_seen: string | null;
  last_seen: string | null;
  yara: ProfileYaraHit[];
}

export interface RegistryActivityRow {
  key: string;
  value_name: string | null;
  operation: string;
  count: number;
  persistence: string | null;
  first_seen: string | null;
  last_seen: string | null;
}

export interface DnsActivityRow {
  domain: string;
  count: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface ConnectionActivityRow {
  remote: string;
  port: number | null;
  protocol: string | null;
  connect_count: number;
  traffic_count: number;
  first_seen: string | null;
  last_seen: string | null;
}

export interface ModuleActivityRow {
  path: string;
  count: number;
  user_writable: boolean;
  first_seen: string | null;
  last_seen: string | null;
}

export interface ProfileTimelineEntry {
  timestamp: string;
  kind: string;
  title: string;
  detail: string | null;
  event_id: number | null;
}

export interface ProcessProfileDetail extends ProcessProfileSummary {
  files: FileActivityRow[];
  registry: RegistryActivityRow[];
  persistence: RegistryActivityRow[];
  dns: DnsActivityRow[];
  connections: ConnectionActivityRow[];
  modules: ModuleActivityRow[];
  timeline: ProfileTimelineEntry[];
  finding_ids: string[];
}

export interface YaraMatch {
  rule: string;
  namespace: string;
  tags: string[];
  meta: Record<string, unknown>;
  file: string;
  sha256: string;
  severity: Severity;
  score: number;
  process_pid?: number | null;
}

export interface YaraStatus {
  available: boolean;
  rules_loaded: number;
  compilation_errors: { file: string; error: string }[];
}

export type RunState =
  | "queued"
  | "preparing"
  | "testing_isolation"
  | "running"
  | "collecting"
  | "finished"
  | "failed"
  | "cancelled";

export interface IsolationResult {
  name: string;
  label: string;
  passed: boolean;
  detail: string | null;
}

export interface SandboxRun {
  id: string;
  kind: "analysis" | "self_test";
  state: RunState;
  analysis_id: number | null;
  file_name: string | null;
  sha256: string | null;
  size: number | null;
  duration: number;
  isolation: IsolationResult[];
  error: string | null;
  created_at: string;
  started_at: string | null;
  deadline_at: string | null;
  finished_at: string | null;
}

export interface SandboxStatus {
  ready: boolean;
  can_submit: boolean;
  reason: string | null;
  steps: string[];
  durations: number[];
  active_run: string | null;
  isolation: {
    passed: boolean;
    current: boolean;
    checked_at: string | null;
    checks: IsolationResult[];
  };
}

export interface RunScreens {
  run: SandboxRun | null;
  frames: number[];
}
