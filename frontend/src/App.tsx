import {
  ChangeEvent,
  useDeferredValue,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import {
  Activity,
  AlertTriangle,
  Check,
  ChevronDown,
  CircleDot,
  Clipboard,
  Download,
  FileCode2,
  FileUp,
  FolderOpen,
  GitBranch,
  Globe2,
  Info,
  LayoutDashboard,
  Layers3,
  Network,
  Play,
  Radar,
  RefreshCw,
  Search,
  ServerCog,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  TerminalSquare,
  Video,
  X,
} from "lucide-react";
import type {
  Analysis,
  BehaviorChain,
  CaptureStatus,
  Category,
  CategorySignal,
  Event,
  Finding,
  IOC,
  LabContext,
  Process,
  ProcessProfileSummary,
  RootProcess,
  RunScreens as Screens,
  SandboxRun,
  SandboxStatus,
  Severity,
  Story,
  Summary,
  TriageResponse,
  Verdict,
  View,
  YaraMatch,
  YaraStatus,
} from "./types";
import {
  SeverityBadge,
  WindowsHiddenRow,
  downloadFile,
  fetchJSON,
  formatDate,
  formatTime,
  severityOrder,
  targetOf,
  tones,
} from "./ui";
import { isRecording, maskDownload, setRecording } from "./recording";
import ProcessTreePanel from "./components/ProcessTree";
import ProcessDetailsPanel from "./components/ProcessDetails";
import WhatHappened from "./components/WhatHappened";
import NewAnalysis from "./components/NewAnalysis";
import LiveRun, { runIsActive } from "./components/LiveRun";
import RunScreens from "./components/RunScreens";
import {
  CommandExecutionsPanel,
  GroupedFilePanel,
  GroupedRegistryPanel,
  NetworkByProcessPanel,
  SuspiciousProcesses,
} from "./components/BehaviorPanels";
import {
  AttackTimeline,
  IocExplorer,
  SignaturePanel,
} from "./components/Investigation";

const API = "/api";
const MAX_CLIENT_EVENTS = 3000;
const MAX_RENDERED_EVENTS = 750;
const nav: {
  id: View;
  label: string;
  icon: typeof Activity;
  category?: Category;
}[] = [
  { id: "overview", label: "Overview", icon: LayoutDashboard },
  { id: "suspicious", label: "Suspicious", icon: ShieldAlert },
  { id: "process", label: "Processes", icon: GitBranch, category: "process" },
  { id: "commands", label: "Commands", icon: TerminalSquare, category: "process" },
  { id: "file", label: "Files", icon: FolderOpen, category: "file" },
  { id: "registry", label: "Registry", icon: FileCode2, category: "registry" },
  {
    id: "persistence",
    label: "Persistence",
    icon: Layers3,
    category: "persistence",
  },
  { id: "service", label: "Services", icon: ServerCog, category: "service" },
  { id: "task", label: "Scheduled tasks", icon: Clipboard, category: "task" },
  { id: "network", label: "Network", icon: Network, category: "network" },
  { id: "dns", label: "DNS", icon: Globe2, category: "dns" },
  { id: "timeline", label: "Timeline", icon: Activity },
  { id: "yara", label: "Signatures / YARA", icon: ShieldCheck },
  { id: "iocs", label: "IOCs", icon: Radar },
];
function mergeRecentEvents(current: Event[], incoming: Event[]) {
  const merged = new Map(current.map((event) => [event.id, event]));
  incoming.forEach((event) => merged.set(event.id, event));
  return [...merged.values()]
    .sort((left, right) => left.id - right.id)
    .slice(-MAX_CLIENT_EVENTS);
}

function isLowValueRegistryEvent(event: Event) {
  if (event.category !== "registry") return false;
  const text = `${event.action} ${event.detail || ""}`.toLowerCase();
  return [
    "kcbcreate",
    "kcbdelete",
    "registry/open",
    "registry/query",
    "registry/enumerate",
  ].some((value) => text.includes(value));
}

function normalizeInvestigationEvents(events: Event[], rawRegistry: boolean) {
  if (rawRegistry) return events;
  const lastSeen = new Map<string, number>();
  return events.filter((event) => {
    if (event.category !== "registry") return true;
    if (isLowValueRegistryEvent(event)) return false;
    const key = `${event.action}|${event.process_pid}|${event.target}|${event.detail}`;
    const timestamp = new Date(event.timestamp).getTime();
    const previous = lastSeen.get(key);
    lastSeen.set(key, timestamp);
    return previous === undefined || timestamp - previous > 1000;
  });
}

export default function App() {
  const [analyses, setAnalyses] = useState<Analysis[]>([]),
    [analysisId, setAnalysisId] = useState<number | null>(null);
  const [events, setEvents] = useState<Event[]>([]),
    [summary, setSummary] = useState<Summary | null>(null),
    [processes, setProcesses] = useState<Process[]>([]);
  const [lab, setLab] = useState<LabContext | null>(null),
    [capture, setCapture] = useState<CaptureStatus | null>(null),
    [health, setHealth] = useState<{ status: string; tshark: boolean } | null>(
      null,
    );
  const [findings, setFindings] = useState<Finding[]>([]),
    [findingTotal, setFindingTotal] = useState(0),
    [chains, setChains] = useState<BehaviorChain[]>([]),
    [profiles, setProfiles] = useState<ProcessProfileSummary[]>([]),
    [verdict, setVerdict] = useState<Verdict | null>(null),
    [iocs, setIocs] = useState<IOC[]>([]);
  const [suppressed, setSuppressed] = useState<Finding[]>([]),
    [suppressedTotal, setSuppressedTotal] = useState(0),
    [showSuppressed, setShowSuppressed] = useState(false),
    [rootProcess, setRootProcess] = useState<RootProcess | null>(null),
    [yaraMatches, setYaraMatches] = useState<YaraMatch[]>([]),
    [yaraStatus, setYaraStatus] = useState<YaraStatus | null>(null),
    [categorySignals, setCategorySignals] = useState<CategorySignal[]>([]),
    [story, setStory] = useState<Story | null>(null),
    [showWindows, setShowWindows] = useState(false);
  const [creating, setCreating] = useState(false),
    [run, setRun] = useState<SandboxRun | null>(null),
    [showLive, setShowLive] = useState(false),
    [screens, setScreens] = useState<Screens | null>(null);
  const [view, setView] = useState<View>("overview"),
    [source, setSource] = useState("all"),
    [query, setQuery] = useState(""),
    [processPid, setProcessPid] = useState<number | null>(null),
    [registryRaw, setRegistryRaw] = useState(false),
    [timelineSeverity, setTimelineSeverity] = useState<Severity | "all">("all");
  const deferredQuery = useDeferredValue(query),
    [selectedEvent, setSelectedEvent] = useState<Event | null>(null),
    [caseOpen, setCaseOpen] = useState(false),
    [exportOpen, setExportOpen] = useState(false),
    [recording, setRecordingState] = useState(isRecording);
  const [loading, setLoading] = useState(true),
    [uploading, setUploading] = useState(false),
    [error, setError] = useState(""),
    [eventReload, setEventReload] = useState(0),
    [summaryReload, setSummaryReload] = useState(0),
    [captureReload, setCaptureReload] = useState(0),
    [labReload, setLabReload] = useState(0),
    [triageReload, setTriageReload] = useState(0);
  const logInput = useRef<HTMLInputElement>(null),
    contextInput = useRef<HTMLInputElement>(null),
    eventAnalysis = useRef<number | null>(null),
    lastEventId = useRef(0);
  const category = nav.find((item) => item.id === view)?.category;

  useEffect(() => {
    Promise.all([
      fetchJSON<Analysis[]>(`${API}/analyses`),
      fetchJSON<{ status: string; tshark: boolean }>(`${API}/health`),
    ])
      .then(async ([list, status]) => {
        if (!list.length) {
          await fetchJSON(`${API}/demo`, { method: "POST" });
          list = await fetchJSON(`${API}/analyses`);
        }
        setAnalyses(list);
        setAnalysisId((current) => current || list[0]?.id || null);
        setHealth(status);
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!analysisId) return;
    const initial = eventAnalysis.current !== analysisId;
    if (initial) {
      setLoading(true);
      setEvents([]);
      setStory(null);
      lastEventId.current = 0;
      setRegistryRaw(false);
    }
    setSelectedEvent(null);
    const controller = new AbortController();
    const params = new URLSearchParams({
      limit: initial ? "2000" : "5000",
    });
    if (!initial && lastEventId.current)
      params.set("after_id", String(lastEventId.current));
    fetchJSON<Event[]>(`${API}/analyses/${analysisId}/events?${params}`, {
      signal: controller.signal,
    })
      .then((eventData) => {
        if (initial) {
          setEvents(eventData.slice(-MAX_CLIENT_EVENTS));
          eventAnalysis.current = analysisId;
        } else {
          setEvents((current) => mergeRecentEvents(current, eventData));
        }
        if (eventData.length)
          lastEventId.current = Math.max(
            lastEventId.current,
            ...eventData.map((event) => event.id),
          );
        setError("");
      })
      .catch((e) => {
        if (e.name !== "AbortError") setError(e.message);
      })
      .finally(() => setLoading(false));
    return () => controller.abort();
  }, [analysisId, eventReload]);

  useEffect(() => {
    if (!analysisId) return;
    Promise.all([
      fetchJSON<Summary>(`${API}/analyses/${analysisId}/summary?compact=true`),
      fetchJSON<Process[]>(`${API}/analyses/${analysisId}/processes`),
    ])
      .then(([summaryData, processData]) => {
        setSummary(summaryData);
        setProcesses(processData);
      })
      .catch((e) => setError(e.message));
  }, [analysisId, summaryReload]);

  useEffect(() => {
    if (!analysisId) return;
    fetchJSON<LabContext>(`${API}/analyses/${analysisId}/lab-context`)
      .then(setLab)
      .catch((e) => setError(e.message));
  }, [analysisId, labReload]);

  useEffect(() => {
    if (!analysisId) return;
    fetchJSON<CaptureStatus>(`${API}/analyses/${analysisId}/capture`)
      .then(setCapture)
      .catch((e) => setError(e.message));
  }, [analysisId, captureReload]);

  useEffect(() => {
    if (!analysisId) return;
    fetchJSON<TriageResponse>(`${API}/analyses/${analysisId}/triage`)
      .then((triage) => {
        setFindings(triage.findings);
        setFindingTotal(triage.finding_total);
        setVerdict(triage.verdict);
        setChains(triage.chains);
        setProfiles(triage.process_profiles || []);
        setIocs(triage.iocs);
        setSuppressed(triage.suppressed_findings);
        setSuppressedTotal(triage.suppressed_total);
        setRootProcess(triage.root_process);
        setYaraMatches(triage.yara_matches);
        setYaraStatus(triage.yara_status);
        setCategorySignals(triage.category_signals || []);
        setStory(triage.story);
      })
      .catch((e) => setError(e.message));
  }, [analysisId, triageReload]);

  // Pick a run up again after the page was reloaded.
  useEffect(() => {
    fetchJSON<SandboxStatus>(`${API}/sandbox`)
      .then((status) =>
        status.active_run
          ? fetchJSON<SandboxRun>(`${API}/runs/${status.active_run}`)
          : null,
      )
      .then((active) => {
        if (active) {
          setRun(active);
          setShowLive(true);
        }
      })
      .catch(() => {
        // The sandbox answers only on this computer; reading results works without it.
      });
  }, []);

  const runActive = !!run && runIsActive(run.state);
  useEffect(() => {
    if (!run?.id || !runActive) return;
    const timer = window.setInterval(() => {
      fetchJSON<SandboxRun>(`${API}/runs/${run.id}`)
        .then(setRun)
        .catch((e) => setError(e.message));
    }, 1000);
    return () => clearInterval(timer);
  }, [run?.id, runActive]);

  useEffect(() => {
    if (!run?.analysis_id) return;
    setAnalysisId(run.analysis_id);
    fetchJSON<Analysis[]>(`${API}/analyses`)
      .then(setAnalyses)
      .catch((e) => setError(e.message));
  }, [run?.analysis_id]);

  // A finished run turns into the normal investigation view.
  useEffect(() => {
    if (run?.state !== "finished" || run.kind !== "analysis") return;
    setRun(null);
    setShowLive(false);
    setView("overview");
    setEventReload((value) => value + 1);
    setSummaryReload((value) => value + 1);
    setCaptureReload((value) => value + 1);
    setLabReload((value) => value + 1);
    setTriageReload((value) => value + 1);
  }, [run?.state, run?.kind]);

  useEffect(() => {
    setScreens(null);
    if (!analysisId) return;
    let current = true;
    fetchJSON<Screens>(`${API}/analyses/${analysisId}/run`)
      .then((value) => current && setScreens(value))
      .catch(() => {
        // Not available from another computer.
      });
    return () => {
      current = false;
    };
  }, [analysisId, run?.state]);

  useEffect(() => {
    if (!analysisId) return;
    const live = capture?.status === "capturing";
    const eventTimer = window.setInterval(
      () => setEventReload((value) => value + 1),
      live ? 2500 : 15000,
    );
    const captureTimer = window.setInterval(
      () => setCaptureReload((value) => value + 1),
      live ? 2500 : 10000,
    );
    const summaryTimer = window.setInterval(
      () => setSummaryReload((value) => value + 1),
      live ? 5000 : 30000,
    );
    const triageTimer = window.setInterval(
      () => setTriageReload((value) => value + 1),
      runActive ? 3000 : live ? 12500 : 60000,
    );
    return () => {
      clearInterval(eventTimer);
      clearInterval(captureTimer);
      clearInterval(summaryTimer);
      clearInterval(triageTimer);
    };
  }, [analysisId, capture?.status, runActive]);

  const visible = useMemo(() => {
    const needle = deferredQuery.trim().toLowerCase();
    const filtered = events.filter(
      (event) =>
        (!category || event.category === category) &&
        (source === "all" || event.source === source) &&
        (!processPid || event.process_pid === processPid) &&
        (!needle ||
          `${event.process_name} ${event.target} ${event.detail} ${event.domain} ${event.dst_ip}`
            .toLowerCase()
            .includes(needle)),
    );
    return normalizeInvestigationEvents(
      filtered,
      view === "registry" && registryRaw,
    );
  }, [events, category, source, processPid, deferredQuery, view, registryRaw]);
  const visibleFindings = useMemo(() => {
    const needle = deferredQuery.trim().toLowerCase();
    return [...findings, ...(showSuppressed ? suppressed : [])].filter(
      (item) =>
        (!processPid || item.process_pid === processPid) &&
        (!needle ||
          `${item.title} ${item.description} ${item.process_name} ${item.target}`
            .toLowerCase()
            .includes(needle)),
    );
  }, [findings, suppressed, showSuppressed, processPid, deferredQuery]);
  const sources = Object.keys(summary?.sources || {}),
    current = analyses.find((item) => item.id === analysisId),
    profileMap = useMemo(
      () => new Map(profiles.map((item) => [item.pid, item])),
      [profiles],
    );
  const backgroundObservations = useMemo(
      () => suppressed.reduce((total, item) => total + Math.max(Number(item.evidence.occurrence_count || 0), item.event_ids.length, 1), 0),
      [suppressed],
    ),
    trustedProcessesHidden = useMemo(
      () =>
        profiles.filter(
          (item) =>
            !item.windows_normal &&
            (item.display_class === "trusted" || item.display_class === "background"),
        ).length,
      [profiles],
    );
  // Lists leave out verified Windows processes until asked. Raw event tables keep them.
  const windowsPids = useMemo(
      () => new Set(profiles.filter((item) => item.windows_normal).map((item) => item.pid)),
      [profiles],
    ),
    listProfiles = useMemo(
      () => (showWindows ? profiles : profiles.filter((item) => !item.windows_normal)),
      [profiles, showWindows],
    ),
    listEvents = useMemo(
      () =>
        showWindows
          ? visible
          : visible.filter((item) => !item.process_pid || !windowsPids.has(item.process_pid)),
      [visible, windowsPids, showWindows],
    );
  const toggleWindows = () => setShowWindows((value) => !value),
    metrics = (
      <section className="metric-strip">
        <Metric
          icon={Activity}
          label="NORMALIZED EVENTS"
          value={
            verdict?.normalized_event_count ?? summary?.total_events ?? 0
          }
          color="#7b8fa6"
        />
        <Metric
          icon={ShieldAlert}
          label="FINDINGS"
          value={findingTotal}
          color="#f07d70"
        />
        <Metric
          icon={AlertTriangle}
          label="HIGH / CRITICAL"
          value={verdict?.high_critical_findings || 0}
          color="#f0b84c"
        />
        <Metric
          icon={TerminalSquare}
          label="SUSPICIOUS PROCESSES"
          value={verdict?.suspicious_processes || 0}
          color="#ad8cff"
        />
        <Metric
          icon={Globe2}
          label="IOC OBJECTS"
          value={iocs.length}
          color="#3bc89b"
        />
      </section>
    ),
    windowsRow = (
      <WindowsHiddenRow
        boxed
        count={windowsPids.size}
        showing={showWindows}
        onToggle={toggleWindows}
      />
    );

  function openProcess(pid: number) {
    setProcessPid(pid);
    setView("process");
    setSelectedEvent(null);
  }

  async function uploadLogs(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file) return;
    setUploading(true);
    setError("");
    const form = new FormData();
    form.append("file", file);
    try {
      const result = await fetchJSON<Analysis>(`${API}/ingest`, {
        method: "POST",
        body: form,
      });
      const list = await fetchJSON<Analysis[]>(`${API}/analyses`);
      setAnalyses(list);
      setAnalysisId(result.id);
      setEventReload((v) => v + 1);
      setSummaryReload((v) => v + 1);
      setTriageReload((v) => v + 1);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setUploading(false);
      event.target.value = "";
    }
  }
  async function uploadContext(event: ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !analysisId) return;
    try {
      const payload = JSON.parse(await file.text());
      await fetchJSON(`${API}/analyses/${analysisId}/lab-context`, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      setLabReload((v) => v + 1);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      event.target.value = "";
    }
  }
  function toggleRecording() {
    const next = !recording;
    setRecording(next);
    setRecordingState(next);
    // Drop everything already on screen: it was loaded under the other mode.
    setEvents([]);
    setFindings([]);
    setChains([]);
    setProfiles([]);
    setProcesses([]);
    setIocs([]);
    setSuppressed([]);
    setYaraMatches([]);
    setLab(null);
    setAnalyses([]);
    setVerdict(null);
    setStory(null);
    setRootProcess(null);
    setProcessPid(null);
    setSelectedEvent(null);
    setQuery("");
    eventAnalysis.current = null;
    fetchJSON<Analysis[]>(`${API}/analyses`)
      .then(setAnalyses)
      .catch((e) => setError(e.message));
    setEventReload((value) => value + 1);
    setSummaryReload((value) => value + 1);
    setLabReload((value) => value + 1);
    setTriageReload((value) => value + 1);
  }
  function exportCSV() {
    const cells = (values: unknown[]) =>
      values
        .map((value) => `"${String(value ?? "").replaceAll('"', '""')}"`)
        .join(",");
    const csv = [
      cells([
        "timestamp",
        "source",
        "category",
        "process",
        "pid",
        "action",
        "target",
        "detail",
      ]),
      ...visible.map((event) =>
        cells([
          event.timestamp,
          event.source,
          event.category,
          event.process_name,
          event.process_pid,
          event.action,
          targetOf(event),
          event.detail,
        ]),
      ),
    ].join("\r\n");
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    link.download = `${current?.name || "localrun"}-events.csv`;
    link.click();
    URL.revokeObjectURL(link.href);
  }
  function selectView(next: View) {
    setShowLive(false);
    setView(next);
    setSelectedEvent(null);
  }

  async function markSample(pid: number) {
    if (!analysisId) return;
    await fetchJSON(`${API}/analyses/${analysisId}/root-process`, {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ process_pid: pid }),
    });
    setTriageReload((value) => value + 1);
  }

  const center = (() => {
    if (view === "overview")
      return (
        <>
          <WhatHappened
            analysisId={analysisId}
            story={story}
            profiles={profiles}
            profileMap={profileMap}
            showWindows={showWindows}
            onToggleWindows={toggleWindows}
            onOpenProcess={openProcess}
            onSelectEvent={setSelectedEvent}
          />
          <RunScreens screens={screens} recording={recording} />
          {metrics}
          <VerdictPanel
            verdict={verdict}
            rootProcess={rootProcess}
            chain={chains[0] || null}
            findings={findings}
            profiles={profileMap}
            yaraCount={yaraMatches.length}
            categorySignals={categorySignals}
            backgroundObservations={backgroundObservations}
            trustedProcessesHidden={trustedProcessesHidden}
            showingBackground={showSuppressed}
            onToggleBackground={() => setShowSuppressed((value) => !value)}
          />
          <FindingList
            findings={visibleFindings.slice(0, 6)}
            title="Top contributing findings"
          />
          <ChainPanel chains={chains.slice(0, 4)} />
          <Timeline events={visible} />
        </>
      );
    if (view === "suspicious")
      return (
        <>
          <SuspiciousProcesses
            profiles={profiles}
            findings={findings}
            onSelect={openProcess}
          />
          <ChainPanel chains={chains} />
          <FindingList
            findings={visibleFindings.filter(
              (item) => severityOrder[item.severity] >= 2,
            )}
            title="Supporting findings"
          />
          <BackgroundSummary count={suppressedTotal} showing={showSuppressed} onToggle={() => setShowSuppressed((value) => !value)} />
        </>
      );
    if (view === "process") {
      const selectedProfile = processPid ? profileMap.get(processPid) : undefined;
      return (
        <>
          <ProcessTreePanel
            variant="full"
            profiles={profiles}
            fallback={processes}
            rootProcess={rootProcess}
            selectedPid={processPid}
            onSelect={setProcessPid}
            onMarkSample={markSample}
            showWindows={showWindows}
            onToggleWindows={toggleWindows}
          />
          {selectedProfile && analysisId ? (
            <ProcessDetailsPanel
              analysisId={analysisId}
              profile={selectedProfile}
              profileMap={profileMap}
              findings={[...findings, ...suppressed]}
              onSelectPid={setProcessPid}
              onClose={() => setProcessPid(null)}
            />
          ) : (
            <div className="panel empty">
              Select a process in the tree to open its details panel: command
              line, dropped files, registry, persistence, network, children,
              and timeline.
            </div>
          )}
          <EventTable
            events={visible}
            loading={loading}
            title={processPid ? `Raw events · PID ${processPid}` : "Raw process events"}
            sources={sources}
            source={source}
            setSource={setSource}
            onSelect={setSelectedEvent}
          />
        </>
      );
    }
    if (view === "commands")
      return (
        <>
          <CommandExecutionsPanel profiles={listProfiles} onSelect={openProcess} />
          {windowsRow}
          <EventTable
            events={visible}
            loading={loading}
            title="Raw process events"
            sources={sources}
            source={source}
            setSource={setSource}
            onSelect={setSelectedEvent}
          />
        </>
      );
    if (view === "file")
      return (
        <>
          <GroupedFilePanel
            events={listEvents}
            profileMap={profileMap}
            onSelect={openProcess}
          />
          {windowsRow}
          <EventTable
            events={visible}
            loading={loading}
            title="Raw file events"
            sources={sources}
            source={source}
            setSource={setSource}
            onSelect={setSelectedEvent}
          />
        </>
      );
    if (view === "network" || view === "dns")
      return (
        <>
          <NetworkByProcessPanel
            profiles={listProfiles}
            kind={view}
            onSelect={openProcess}
          />
          {windowsRow}
          <Timeline events={visible} />
          <EventTable
            events={visible}
            loading={loading}
            title={view === "dns" ? "Raw DNS events" : "Raw network events"}
            sources={sources}
            source={source}
            setSource={setSource}
            onSelect={setSelectedEvent}
          />
        </>
      );
    if (view === "registry")
      return (
        <>
          <RegistryTriage
            findings={visibleFindings}
            events={visible}
            raw={registryRaw}
            onToggleRaw={() => setRegistryRaw((value) => !value)}
          />
          <GroupedRegistryPanel events={listEvents} onSelect={openProcess} />
          {windowsRow}
          <EventTable
            events={visible}
            loading={loading}
            title="Other registry activity"
            sources={sources}
            source={source}
            setSource={setSource}
            onSelect={setSelectedEvent}
          />
        </>
      );
    if (view === "persistence")
      return (
        <>
          <FindingList
            findings={visibleFindings.filter(
              (item) => item.category === "persistence",
            )}
            title="Persistence findings"
          />
          <EventTable
            events={visible}
            loading={loading}
            title="Raw persistence events"
            sources={sources}
            source={source}
            setSource={setSource}
            onSelect={setSelectedEvent}
          />
        </>
      );
    if (view === "service" || view === "task")
      return (
        <>
          <FindingList
            findings={visibleFindings.filter(
              (item) =>
                item.rule_id ===
                (view === "service" ? "SERVICE_CREATED" : "TASK_CREATED"),
            )}
            title={`${view === "service" ? "Service" : "Scheduled task"} findings`}
          />
          <EventTable
            events={visible}
            loading={loading}
            title={nav.find((item) => item.id === view)?.label || "Activity"}
            sources={sources}
            source={source}
            setSource={setSource}
            onSelect={setSelectedEvent}
          />
        </>
      );
    if (view === "iocs") return <IocExplorer iocs={iocs} onSelect={openProcess} />;
    if (view === "yara")
      return (
        <>
          <SignaturePanel
            profiles={listProfiles}
            matches={yaraMatches}
            status={yaraStatus}
            onSelect={openProcess}
          />
          {windowsRow}
        </>
      );
    if (view === "timeline")
      return (
        <>
          <AttackTimeline
            events={listEvents}
            profiles={listProfiles}
            onSelect={openProcess}
          />
          {windowsRow}
          <InvestigationTimeline
            screens={recording ? null : screens}
            events={listEvents}
            findings={visibleFindings}
            severity={timelineSeverity}
            setSeverity={setTimelineSeverity}
            onSelect={setSelectedEvent}
          />
        </>
      );
    return (
      <>
        <Timeline events={visible} />
        <EventTable
          events={visible}
          loading={loading}
          title={nav.find((item) => item.id === view)?.label || "Activity"}
          sources={sources}
          source={source}
          setSource={setSource}
          onSelect={setSelectedEvent}
        />
      </>
    );
  })();

  const errorBanner = error && (
          <div className="error-banner">
            <Info size={15} />
            {error}
            <button
              onClick={() => {
                setEventReload((v) => v + 1);
                setSummaryReload((v) => v + 1);
                setCaptureReload((v) => v + 1);
                setLabReload((v) => v + 1);
                setTriageReload((v) => v + 1);
              }}
            >
              Retry
            </button>
          </div>
        );

  return (
    <div className="app-shell">
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-mark">
            <Radar size={19} />
          </div>
          <span>
            LOCAL<b>RUN</b>
          </span>
          <em>TRIAGE</em>
        </div>
        <div className="scope-label">INVESTIGATION</div>
        <nav>
          {nav.map((item) => (
            <button
              key={item.id}
              onClick={() => selectView(item.id)}
              className={view === item.id ? "active" : ""}
            >
              <item.icon size={16} />
              <span>{item.label}</span>
              <b>
                {item.id === "suspicious"
                  ? verdict?.high_critical_findings
                  : item.category
                    ? summary?.categories[item.category]
                    : item.id === "iocs"
                      ? iocs.length
                      : ""}
              </b>
            </button>
          ))}
        </nav>
        <div className="scope-label">LAB STATUS</div>
        <button
          className="lab-nav"
          onClick={() => contextInput.current?.click()}
        >
          <ServerCog size={17} />
          <div>
            <strong>
              {lab?.present
                ? `${lab.environment_type.toUpperCase()} · ${lab.hostname || "guest"}`
                : "No lab metadata"}
            </strong>
            <span>
              {lab?.safety?.warnings.length
                ? `${lab.safety.warnings.length} safety warning(s)`
                : lab?.present
                  ? "Lab posture ready"
                  : "Import lab context JSON"}
            </span>
          </div>
          <i
            className={`dot ${lab?.safety?.overall === "warn" ? "review" : lab?.overall || "unknown"}`}
          />
        </button>
        <div className="sidebar-foot">
          <CircleDot size={9} fill="currentColor" />
          <span>
            {health?.status === "ok" ? "LOCAL API ONLINE" : "API OFFLINE"}
          </span>
          <b>v0.5</b>
        </div>
      </aside>
      <main>
        <header>
          <div className="case-wrap">
            <span>CASE</span>
            <button
              className="case-button"
              onClick={() => setCaseOpen(!caseOpen)}
            >
              {current?.name || "Select analysis"}
              <ChevronDown size={14} />
            </button>
            {caseOpen && (
              <div className="case-menu">
                {analyses.map((item) => (
                  <button
                    key={item.id}
                    onClick={() => {
                      setAnalysisId(item.id);
                      setCaseOpen(false);
                      setProcessPid(null);
                    }}
                    className={item.id === analysisId ? "selected" : ""}
                  >
                    <div>
                      <strong>{item.name}</strong>
                      <span>
                        {item.source_name || "local data"} ·{" "}
                        {formatDate(item.created_at)}
                      </span>
                    </div>
                    {item.id === analysisId && <Check size={14} />}
                  </button>
                ))}
              </div>
            )}
          </div>
          <div className="header-actions">
            <button
              className={`quiet-button${recording ? " recording-on" : ""}`}
              aria-pressed={recording}
              title="Larger text; masks user names, IPs, domains, host names and hashes"
              onClick={toggleRecording}
            >
              <Video size={15} /> {recording ? "Recording view on" : "Recording view"}
            </button>
            <label className="search">
              <Search size={15} />
              <input
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search evidence and findings…"
              />
              {query && (
                <button onClick={() => setQuery("")}>
                  <X size={13} />
                </button>
              )}
            </label>
            <div className="export-wrap">
              <button
                className="quiet-button"
                onClick={() => setExportOpen((value) => !value)}
              >
                <Download size={15} /> Export <ChevronDown size={13} />
              </button>
              {exportOpen && (
                <div className="export-menu">
                  <button
                    onClick={() => {
                      exportCSV();
                      setExportOpen(false);
                    }}
                  >
                    <FileCode2 size={13} /> Events CSV
                    <span>current view</span>
                  </button>
                  <button
                    disabled={!analysisId}
                    onClick={() => {
                      if (analysisId)
                        downloadFile(
                          `${API}/analyses/${analysisId}/report?format=markdown`,
                          "localrun-report.md",
                          recording ? maskDownload : undefined,
                        ).catch((e) => setError(e.message));
                      setExportOpen(false);
                    }}
                  >
                    <Clipboard size={13} /> Investigation report
                    <span>Markdown</span>
                  </button>
                  <button
                    disabled={!analysisId}
                    onClick={() => {
                      if (analysisId)
                        downloadFile(
                          `${API}/analyses/${analysisId}/sigma?download=true`,
                          "localrun-sigma.yml",
                          recording ? maskDownload : undefined,
                        ).catch((e) => setError(e.message));
                      setExportOpen(false);
                    }}
                  >
                    <ShieldAlert size={13} /> Sigma rules
                    <span>derived detections</span>
                  </button>
                </div>
              )}
            </div>
            <input
              ref={logInput}
              hidden
              type="file"
              accept=".evtx,.csv,.pcap,.pcapng,.txt,.log"
              onChange={uploadLogs}
            />
            <input
              ref={contextInput}
              hidden
              type="file"
              accept=".json"
              onChange={uploadContext}
            />
            {run && !showLive && (
              <button className="quiet-button live-button" onClick={() => setShowLive(true)}>
                <CircleDot size={13} /> {runActive ? "Live run" : "Last run"}
              </button>
            )}
            <button
              className="quiet-button import-button"
              disabled={uploading}
              onClick={() => logInput.current?.click()}
            >
              {uploading ? (
                <RefreshCw className="spin" size={15} />
              ) : (
                <FileUp size={15} />
              )}{" "}
              {uploading ? "Importing" : "Import evidence"}
            </button>
            <button
              className="primary-button"
              disabled={runActive}
              onClick={() => setCreating(true)}
            >
              <Play size={14} /> New analysis
            </button>
          </div>
        </header>
        {creating && (
          <NewAnalysis
            onClose={() => setCreating(false)}
            onStarted={(started) => {
              setCreating(false);
              setRun(started);
              setShowLive(true);
              if (started.kind === "analysis") setStory(null);
            }}
          />
        )}
        {run && showLive ? (
          <>
            {errorBanner}
            <LiveRun
              run={run}
              story={run.analysis_id === analysisId ? story : null}
              recording={recording}
              onChange={setRun}
              onError={setError}
              onClose={() => {
                setRun(null);
                setShowLive(false);
              }}
              tree={
                run.analysis_id && run.analysis_id === analysisId ? (
                  <ProcessTreePanel
                    variant="compact"
                    profiles={profiles}
                    fallback={processes}
                    rootProcess={rootProcess}
                    selectedPid={processPid}
                    onSelect={setProcessPid}
                    onMarkSample={markSample}
                    showWindows={showWindows}
                    onToggleWindows={toggleWindows}
                  />
                ) : null
              }
            />
          </>
        ) : (
          <>
        <section className="case-hero">
          <div>
            <div className="eyebrow">
              <span>BEHAVIORAL ANALYSIS</span>
              <b>
                {capture?.status === "capturing"
                  ? "LIVE CAPTURE"
                  : capture?.native
                    ? "NATIVE CAPTURE"
                    : "IMPORTED EVIDENCE"}
              </b>
            </div>
            <h1>{current?.name || "Local analysis"}</h1>
            <p>
              {current?.source_name || "No source"} <i />{" "}
              {formatDate(summary?.first_event)} —{" "}
              {formatDate(summary?.last_event)}
              {processPid && (
                <button
                  className="pid-filter"
                  onClick={() => setProcessPid(null)}
                >
                  PID {processPid} <X size={10} />
                </button>
              )}
            </p>
          </div>
          <div className={`verdict verdict-${verdict?.severity || "info"}`}>
            <ShieldAlert size={18} />
            <div>
              <small>EXPLAINABLE VERDICT</small>
              <strong>
                {verdict?.level || "Analyzing"} · {verdict?.score ?? 0}/100
              </strong>
            </div>
          </div>
        </section>
        {view !== "overview" && metrics}
        {errorBanner}
        <section
          className={`workspace-grid ${selectedEvent ? "with-inspector" : ""}`}
        >
          <div className="center-column">{center}</div>
          <aside className="right-column">
            <LabPosture
              lab={lab}
              health={health}
              onImport={() => contextInput.current?.click()}
            />
            {view !== "process" && (
              <ProcessTreePanel
                variant="compact"
                profiles={profiles}
                fallback={processes}
                rootProcess={rootProcess}
                selectedPid={processPid}
                onSelect={setProcessPid}
                onMarkSample={markSample}
                showWindows={showWindows}
                onToggleWindows={toggleWindows}
              />
            )}
            <IocPanel iocs={iocs} />
          </aside>
          {selectedEvent && (
            <EventInspector
              event={selectedEvent}
              onClose={() => setSelectedEvent(null)}
            />
          )}
        </section>
          </>
        )}
      </main>
    </div>
  );
}

const CATEGORY_SIGNAL_LABELS: Record<string, string> = {
  rat: "RAT",
  worm: "Worm",
  ransomware: "Ransomware",
  stealer: "Stealer",
  trojan_downloader: "Trojan-Downloader",
};

function VerdictPanel({
  verdict,
  rootProcess,
  chain,
  findings,
  profiles,
  yaraCount,
  categorySignals,
  backgroundObservations,
  trustedProcessesHidden,
  showingBackground,
  onToggleBackground,
}: {
  verdict: Verdict | null;
  rootProcess: RootProcess | null;
  chain: BehaviorChain | null;
  findings: Finding[];
  profiles: Map<number, ProcessProfileSummary>;
  yaraCount: number;
  categorySignals: CategorySignal[];
  backgroundObservations: number;
  trustedProcessesHidden: number;
  showingBackground: boolean;
  onToggleBackground: () => void;
}) {
  if (!verdict)
    return <div className="panel empty">Analysis score is loading.</div>;
  const chainFindings = new Set(chain?.findings || []),
    evidence = findings.filter((item) => chainFindings.has(item.id));
  const behaviorSteps = [
    evidence.some((item) => item.rule_id === "FILE_APPDATA_DROP" || item.rule_id === "PROC_APPDATA_EXEC") && "Dropped into AppData",
    evidence.some((item) => ["FILE_DROP_EXECUTED", "FILE_RENAME_EXECUTED"].includes(item.rule_id)) && "Executed",
    evidence.some((item) => item.category === "persistence") && "Startup persistence",
    evidence.some((item) => item.category === "network" || item.category === "dns") && "Network activity",
  ].filter(Boolean) as string[];
  const chainProcesses = chain?.processes || [],
    behaviorRoot = chainProcesses[0] || rootProcess,
    children = chainProcesses.slice(1);
  return (
    <div className="panel verdict-panel">
      <div
        className="score-ring"
        style={
          {
            "--score": `${verdict.score * 3.6}deg`,
            "--ring": verdict.score >= 70 ? "#e5534b" : verdict.score >= 35 ? "#e5a94f" : "#42a6f5",
          } as React.CSSProperties
        }
      >
        <strong>{verdict.score}</strong>
        <span>/100</span>
      </div>
      <div className="verdict-copy">
        <span>VERDICT</span>
        <h2>{verdict.level.toUpperCase()} <small>{verdict.score}/100</small></h2>
        <strong className="confidence">Confidence: {verdict.confidence[0].toUpperCase() + verdict.confidence.slice(1)}</strong>
        {!!categorySignals.length && (
          <div className="category-signals">
            {categorySignals.map((signal) => (
              <span className="category-badge" key={signal.category}>
                {CATEGORY_SIGNAL_LABELS[signal.category] || signal.category} ({signal.confidence})
              </span>
            ))}
          </div>
        )}
        <p>{verdict.explanation}</p>
        <div className="primary-behavior">
          <h3>Primary behavior</h3>
          <div className="behavior-root"><b>{behaviorRoot?.name || "No sample selected"}</b>{behaviorRoot && <small>PID {behaviorRoot.pid}</small>}</div>
          {children.map((process) => {
            const risk = profiles.get(process.pid);
            return <div className="behavior-child" key={process.pid}><span>└─</span><b>{process.name || "process"}</b>{risk && <SeverityBadge severity={risk.severity} />}</div>;
          })}
          {!!behaviorSteps.length && <ul>{behaviorSteps.map((step) => <li key={step}>{step}</li>)}</ul>}
        </div>
      </div>
      <div className="verdict-side-facts">
        <div><span>YARA</span><b>{yaraCount} match{yaraCount === 1 ? "" : "es"}</b></div>
        <div><span>Background</span><b>{backgroundObservations.toLocaleString()} observations collapsed</b><small>{trustedProcessesHidden.toLocaleString()} trusted or inactive processes collapsed</small></div>
        <button className="quiet-button" onClick={onToggleBackground}>{showingBackground ? "Hide background" : "Show background"}</button>
      </div>
    </div>
  );
}
function FindingList({
  findings,
  title,
}: {
  findings: Finding[];
  title: string;
}) {
  const renderedFindings = findings.slice(0, 250);
  return (
    <div className="panel finding-panel">
      <div className="panel-title">
        <div>
          <ShieldAlert size={16} />
          <strong>{title}</strong>
          <span>{findings.length}</span>
        </div>
      </div>
      <div className="finding-list">
        {renderedFindings.map((item) => (
          <article className="finding-card" key={item.id}>
            <SeverityBadge severity={item.severity} score={item.score} />
            <div>
              <h3>{item.title}</h3>
              <p>{item.description}</p>
              <div className="finding-context">
                <b>
                  {item.process_name || "system"}
                  {item.process_pid ? ` · PID ${item.process_pid}` : ""}
                </b>
                <code>{item.target || "No target recorded"}</code>
              </div>
              <details>
                <summary>
                  Evidence · {item.event_ids.length} related event(s)
                </summary>
                <pre>{JSON.stringify(item.evidence, null, 2)}</pre>
              </details>
              {item.suppressed_reason && <small className="suppressed-reason">Background: {item.suppressed_reason}</small>}
            </div>
          </article>
        ))}
        {!findings.length && (
          <div className="empty">
            No findings match this view. A quiet result is not proof that
            software is safe.
          </div>
        )}
      </div>
    </div>
  );
}

function BackgroundSummary({ count, showing, onToggle }: { count: number; showing: boolean; onToggle: () => void }) {
  return (
    <div className="panel background-summary">
      <div><ShieldCheck size={16} /><strong>Background activity</strong><span>{count.toLocaleString()} suppressed low-confidence observations</span></div>
      <button className="quiet-button" onClick={onToggle}>{showing ? "Hide suppressed findings" : "Show suppressed findings"}</button>
    </div>
  );
}

function ChainPanel({ chains }: { chains: BehaviorChain[] }) {
  const renderedChains = chains.slice(0, 200);
  return (
    <div className="panel chain-panel">
      <div className="panel-title">
        <div>
          <GitBranch size={16} />
          <strong>Behavior chains</strong>
          <span>{chains.length}</span>
        </div>
      </div>
      {renderedChains.map((chain) => (
        <article className="chain-card" key={chain.chain_id}>
          <SeverityBadge severity={chain.severity} score={chain.score} />
          <div>
            <strong>{chain.title}</strong>
            <p>{chain.description}</p>
            <small>
              {chain.processes
                .map(
                  (process) => `${process.name || "process"} (${process.pid})`,
                )
                .join(" → ")}{" "}
              · {chain.event_ids.length} events · {formatTime(chain.started_at)}
              –{formatTime(chain.ended_at)}
            </small>
          </div>
        </article>
      ))}
      {!chains.length && (
        <div className="empty small">
          No multi-category behavior chains were identified.
        </div>
      )}
    </div>
  );
}
function RegistryTriage({
  findings,
  events,
  raw,
  onToggleRaw,
}: {
  findings: Finding[];
  events: Event[];
  raw: boolean;
  onToggleRaw: () => void;
}) {
  const persistence = findings.filter(
      (item) => item.category === "persistence",
    ),
    important = findings.filter((item) => item.category === "registry");
  return (
    <>
      <FindingList
        findings={[...persistence, ...important]}
        title="Important and persistence changes"
      />
      <div className="panel registry-summary">
        <div>
          <strong>Persistence changes</strong>
          <b>{persistence.length}</b>
        </div>
        <div>
          <strong>Other important changes</strong>
          <b>{important.length}</b>
        </div>
        <div>
          <strong>{raw ? "Raw" : "Important"} registry events shown</strong>
          <b>{events.length}</b>
        </div>
        <p>
          KCB/open/query lifecycle noise is hidden by default. Existing raw
          telemetry remains available for older analyses.
        </p>
        <button className="quiet-button" onClick={onToggleRaw}>
          {raw ? "Show important changes" : "Show legacy raw registry"}
        </button>
      </div>
    </>
  );
}
function InvestigationTimeline({
  screens,
  events,
  findings,
  severity,
  setSeverity,
  onSelect,
}: {
  screens: Screens | null;
  events: Event[];
  findings: Finding[];
  severity: Severity | "all";
  setSeverity: (value: Severity | "all") => void;
  onSelect: (event: Event) => void;
}) {
  const items = useMemo(
    () =>
      [
        ...events.map((value) => ({
          kind: "event" as const,
          time: value.timestamp,
          value,
        })),
        ...findings
          .filter((item) => severity === "all" || item.severity === severity)
          .map((value) => ({
            kind: "finding" as const,
            time: value.timestamp,
            value,
          })),
        ...(screens?.run?.started_at ? screens.frames : []).map((offset) => ({
          kind: "screen" as const,
          time: new Date(
            new Date(screens!.run!.started_at!).getTime() + offset,
          ).toISOString(),
          value: offset,
        })),
      ]
        .sort((a, b) => new Date(a.time).getTime() - new Date(b.time).getTime())
        .slice(-MAX_RENDERED_EVENTS),
    [events, findings, severity, screens],
  );
  return (
    <div className="panel investigation-timeline">
      <div className="panel-title">
        <div>
          <Activity size={16} />
          <strong>Investigation timeline</strong>
          <span>{items.length}</span>
        </div>
        <label className="severity-filter">
          Severity{" "}
          <select
            value={severity}
            onChange={(e) => setSeverity(e.target.value as Severity | "all")}
          >
            <option value="all">All</option>
            {(["critical", "high", "medium", "low", "info"] as Severity[]).map(
              (value) => (
                <option key={value}>{value}</option>
              ),
            )}
          </select>
        </label>
      </div>
      <div className="timeline-list">
        {items.map((item) =>
          item.kind === "screen" ? (
            <div className="timeline-entry" key={`s-${item.value}`}>
              <time>{formatTime(item.time)}</time>
              <span className="event-type">desktop</span>
              <div>
                <strong>The screen changed</strong>
                <img
                  className="timeline-screen"
                  loading="lazy"
                  alt="Desktop of the virtual machine"
                  src={`${API}/runs/${screens?.run?.id}/frames/${item.value}`}
                />
              </div>
            </div>
          ) : item.kind === "finding" ? (
            <div
              className="timeline-entry finding-entry"
              key={`f-${item.value.id}`}
            >
              <time>{formatTime(item.time)}</time>
              <SeverityBadge severity={item.value.severity} />
              <div>
                <strong>{item.value.title}</strong>
                <small>
                  {item.value.process_name || "system"} ·{" "}
                  {item.value.target || item.value.rule_id}
                </small>
              </div>
            </div>
          ) : (
            <button
              className="timeline-entry"
              key={`e-${item.value.id}`}
              onClick={() => onSelect(item.value)}
            >
              <time>{formatTime(item.time)}</time>
              <span
                className="event-type"
                style={{ color: tones[item.value.category] }}
              >
                {item.value.category}
              </span>
              <div>
                <strong>
                  {item.value.process_name || "system"} · {item.value.action}
                </strong>
                <small>{targetOf(item.value)}</small>
              </div>
            </button>
          ),
        )}
      </div>
    </div>
  );
}
function Timeline({ events }: { events: Event[] }) {
  const buckets = useMemo(() => {
    const values = Array.from(
      { length: 28 },
      () => ({}) as Record<string, number>,
    );
    if (!events.length) return values;
    const times = events.map((e) => new Date(e.timestamp).getTime()),
      min = Math.min(...times),
      span = Math.max(1, Math.max(...times) - min);
    events.forEach((event, index) => {
      const bucket = Math.min(
        27,
        Math.floor(((times[index] - min) / span) * 28),
      );
      values[bucket][event.category] =
        (values[bucket][event.category] || 0) + 1;
    });
    return values;
  }, [events]);
  const max = Math.max(
    1,
    ...buckets.map((bucket) =>
      Object.values(bucket).reduce((a, b) => a + b, 0),
    ),
  );
  return (
    <div className="timeline-panel">
      <div>
        <Activity size={14} />
        <span>ACTIVITY DENSITY</span>
      </div>
      <div className="bars">
        {buckets.map((bucket, i) => (
          <div className="bar" key={i}>
            {Object.entries(bucket).map(([type, count]) => (
              <i
                key={type}
                style={{
                  height: `${Math.max(3, (count / max) * 38)}px`,
                  background: tones[type] || "#718095",
                }}
              />
            ))}
          </div>
        ))}
      </div>
      <time>{events.length ? formatTime(events[0].timestamp) : "—"}</time>
      <time>{events.length ? formatTime(events.at(-1)!.timestamp) : "—"}</time>
    </div>
  );
}
function EventTable({
  events,
  loading,
  title,
  sources,
  source,
  setSource,
  onSelect,
}: {
  events: Event[];
  loading: boolean;
  title: string;
  sources: string[];
  source: string;
  setSource: (value: string) => void;
  onSelect: (event: Event) => void;
}) {
  const renderedEvents = events.slice(-MAX_RENDERED_EVENTS);
  return (
    <div className="panel event-panel">
      <div className="panel-title">
        <div>
          <Activity size={16} />
          <strong>{title}</strong>
          <span>
            {renderedEvents.length}
            {events.length > renderedEvents.length
              ? ` of ${events.length}`
              : ""}
            {" shown"}
          </span>
        </div>
        <div className="table-actions">
          <label>
            <SlidersHorizontal size={13} />
            <select value={source} onChange={(e) => setSource(e.target.value)}>
              <option value="all">All sources</option>
              {sources.map((item) => (
                <option key={item}>{item}</option>
              ))}
            </select>
          </label>
        </div>
      </div>
      <div className="event-head">
        <span>TIME</span>
        <span>TYPE</span>
        <span>PROCESS</span>
        <span>ACTION</span>
        <span>TARGET / DETAILS</span>
      </div>
      <div className="event-list">
        {loading ? (
          <LoadingRows />
        ) : (
          renderedEvents.map((event) => (
            <button
              className="event-row"
              key={event.id}
              onClick={() => onSelect(event)}
            >
              <time>{formatTime(event.timestamp)}</time>
              <span
                className="event-type"
                style={{ color: tones[event.category] || "#8b98a6" }}
              >
                <i style={{ background: tones[event.category] || "#8b98a6" }} />
                {event.category}
              </span>
              <span className="process">
                <b>{event.process_name || "system"}</b>
                <small>
                  {event.process_pid
                    ? `PID ${event.process_pid}`
                    : event.source}
                </small>
              </span>
              <span className="action">{event.action}</span>
              <span className="target">{targetOf(event)}</span>
            </button>
          ))
        )}
        {!loading && !events.length && (
          <div className="empty">No raw events match the current filters.</div>
        )}
      </div>
    </div>
  );
}
function Metric({
  icon: Icon,
  label,
  value,
  color,
}: {
  icon: typeof Activity;
  label: string;
  value: number;
  color: string;
}) {
  return (
    <div className="metric">
      <div style={{ color, background: `${color}12` }}>
        <Icon size={17} />
      </div>
      <span>
        {label}
        <strong>{value.toLocaleString()}</strong>
      </span>
    </div>
  );
}
function LoadingRows() {
  return (
    <>
      {Array.from({ length: 6 }, (_, i) => (
        <div className="loading-row" key={i}>
          <i />
          <i />
          <i />
        </div>
      ))}
    </>
  );
}
function LabPosture({
  lab,
  health,
  onImport,
}: {
  lab: LabContext | null;
  health: { status: string; tshark: boolean } | null;
  onImport: () => void;
}) {
  const checks = [
    { label: "Network isolation", value: lab?.checks.isolation || "unknown" },
    { label: "Clean checkpoint", value: lab?.checks.checkpoint || "unknown" },
    {
      label: "Native agent",
      value: lab?.safety?.agent_version ? "pass" : "unknown",
    },
    {
      label: "Optional PCAP parser",
      value: health?.tshark ? "pass" : "unknown",
    },
  ];
  return (
    <div className="panel posture-panel">
      <div className="panel-title">
        <div>
          <ShieldCheck size={16} />
          <strong>Lab safety</strong>
        </div>
        <span
          className={`readiness ${lab?.safety?.overall === "warn" ? "review" : lab?.overall || "unknown"}`}
        >
          {lab?.safety?.overall || lab?.overall || "unknown"}
        </span>
      </div>
      {lab?.safety?.warnings.map((warning) => (
        <div className="safety-warning" key={warning}>
          <AlertTriangle size={13} />
          {warning}
        </div>
      ))}
      <div className="lab-identity">
        <div>
          <ServerCog size={19} />
        </div>
        <span>
          <strong>
            {lab?.present
              ? lab.hostname || "Unnamed guest"
              : "Metadata not provided"}
          </strong>
          <small>
            {lab?.present
              ? `${lab.environment_type} · ${lab.os_name || "Unknown OS"} ${lab.os_build || ""}`
              : "No live safety controls are modified"}
          </small>
        </span>
      </div>
      <div className="checks">
        {checks.map((item) => (
          <div key={item.label}>
            <span>{item.label}</span>
            <b className={item.value}>{item.value}</b>
          </div>
        ))}
      </div>
      <button className="context-import" onClick={onImport}>
        <FileUp size={13} />
        {lab?.present ? "Replace lab metadata" : "Import lab metadata"}
      </button>
    </div>
  );
}
function IocPanel({ iocs }: { iocs: IOC[] }) {
  const groups = ["domain", "ip", "sha256", "registry_key"].map((type) => ({
    label: type.replace("_", " ").toUpperCase(),
    values: iocs.filter((item) => item.type === type),
  }));
  return (
    <div className="panel ioc-panel">
      <div className="panel-title">
        <div>
          <Globe2 size={16} />
          <strong>Indicators</strong>
        </div>
      </div>
      {groups.map((group) => (
        <div className="ioc-group" key={group.label}>
          <label>
            {group.label}
            <span>{group.values.length}</span>
          </label>
          {group.values.slice(0, 3).map((item) => (
            <code title={item.value} key={item.value}>
              {item.value}
            </code>
          ))}
          {!group.values.length && <em>None observed</em>}
        </div>
      ))}
    </div>
  );
}
function EventInspector({
  event,
  onClose,
}: {
  event: Event;
  onClose: () => void;
}) {
  const fields: [string, unknown][] = [
    ["Timestamp", formatDate(event.timestamp)],
    ["Source", event.source],
    ["Category", event.category],
    ["Action", event.action],
    ["Process", event.process_name],
    ["PID", event.process_pid],
    ["Parent PID", event.process_ppid],
    ["Image path", event.process_path],
    ["Target", event.target],
    ["Raw metadata", event.detail],
    ["Protocol", event.protocol],
    [
      "Source endpoint",
      [event.src_ip, event.src_port].filter(Boolean).join(":"),
    ],
    [
      "Destination endpoint",
      [event.dst_ip, event.dst_port].filter(Boolean).join(":"),
    ],
    ["Domain", event.domain],
    ["MD5", event.md5],
    ["SHA-1", event.sha1],
    ["SHA-256", event.sha256],
  ];
  return (
    <aside className="inspector">
      <div className="inspector-head">
        <div>
          <span>RAW EVENT #{event.id}</span>
          <strong>{event.action}</strong>
        </div>
        <button onClick={onClose}>
          <X size={16} />
        </button>
      </div>
      <div className="inspector-body">
        <div className="inspector-summary">
          <i style={{ background: tones[event.category] || "#8391a0" }} />
          <span>{event.category}</span>
          <strong>{event.process_name || "system"}</strong>
          <small>{formatTime(event.timestamp)}</small>
        </div>
        {fields
          .filter(
            ([, value]) =>
              value !== null && value !== undefined && value !== "",
          )
          .map(([label, value]) => (
            <div className="detail-field" key={label}>
              <label>{label}</label>
              <div>
                <code>{String(value)}</code>
                <button
                  onClick={() => navigator.clipboard.writeText(String(value))}
                  title={`Copy ${label}`}
                >
                  <Clipboard size={12} />
                </button>
              </div>
            </div>
          ))}
      </div>
    </aside>
  );
}
