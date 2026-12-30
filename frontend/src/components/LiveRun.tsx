import { ReactNode, useEffect, useRef, useState } from "react";
import { Activity, Eye, EyeOff, Monitor, Plus, ShieldCheck, Square, X } from "lucide-react";
import type { RunState, SandboxRun, Story } from "../types";
import { SeverityBadge, fetchJSON } from "../ui";
import { IsolationList } from "./NewAnalysis";

export const runIsActive = (state: RunState) => !["finished", "failed", "cancelled"].includes(state);

const STAGES: { state: RunState; label: string }[] = [
  { state: "preparing", label: "Start a clean Windows" },
  { state: "testing_isolation", label: "Check isolation" },
  { state: "running", label: "Watch the file" },
  { state: "collecting", label: "Collect and destroy" },
];

const EXPLAIN: Record<RunState, string> = {
  queued: "Waiting to start.",
  preparing: "Making a fresh copy of the clean Windows image.",
  testing_isolation: "Windows is starting. Before the file is opened, it checks that nothing but LocalRun can be reached.",
  running: "",
  collecting: "Receiving the last events, then deleting the virtual machine.",
  finished: "Done. The virtual machine was deleted.",
  failed: "The run failed. The virtual machine was deleted.",
  cancelled: "Stopped before the file was opened. The virtual machine was deleted.",
};

function useSecondsLeft(deadline: string | null) {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    if (!deadline) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 250);
    return () => window.clearInterval(timer);
  }, [deadline]);
  return deadline ? Math.max(0, Math.ceil((new Date(deadline).getTime() - now) / 1000)) : null;
}

export function formatCountdown(seconds: number) {
  return `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
}

function Desktop({ runId, hidden, started }: { runId: string; hidden: boolean; started: boolean }) {
  const screen = useRef<HTMLDivElement>(null);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    if (!started) return;
    let closed = false;
    let retry = 0;
    let viewer: import("@novnc/novnc").default | null = null;
    async function connect() {
      const { default: RFB } = await import("@novnc/novnc");
      if (closed || !screen.current) return;
      const scheme = location.protocol === "https:" ? "wss" : "ws";
      viewer = new RFB(screen.current, `${scheme}://${location.host}/api/runs/${runId}/vnc`, { shared: true });
      viewer.scaleViewport = true;
      viewer.background = "transparent";
      // The clipboard is deliberately not connected in either direction.
      viewer.addEventListener("connect", () => setConnected(true));
      viewer.addEventListener("disconnect", () => {
        setConnected(false);
        viewer = null;
        if (!closed) retry = window.setTimeout(connect, 1500);
      });
    }
    connect();
    return () => {
      closed = true;
      window.clearTimeout(retry);
      viewer?.disconnect();
    };
  }, [runId, started]);

  return (
    <div className={`desktop${hidden ? " blurred" : ""}`}>
      <div ref={screen} className="desktop-screen" />
      {!connected && (
        <div className="desktop-wait">
          <Monitor size={26} />
          <span>Waiting for the screen of the virtual machine</span>
        </div>
      )}
    </div>
  );
}

export default function LiveRun({
  run,
  story,
  tree,
  recording,
  onChange,
  onClose,
  onError,
}: {
  run: SandboxRun;
  story: Story | null;
  tree: ReactNode;
  recording: boolean;
  onChange: (run: SandboxRun) => void;
  onClose: () => void;
  onError: (message: string) => void;
}) {
  const [hidden, setHidden] = useState(recording);
  useEffect(() => setHidden(recording), [recording]);
  const secondsLeft = useSecondsLeft(run.deadline_at);
  const active = runIsActive(run.state);
  const current = STAGES.findIndex((stage) => stage.state === run.state);
  const act = (action: "extend" | "stop") =>
    fetchJSON<SandboxRun>(`/api/runs/${run.id}/${action}`, { method: "POST" })
      .then(onChange)
      .catch((e) => onError(e.message));
  const steps = [...(story?.steps || [])].reverse().slice(0, 8);
  const stages = run.kind === "self_test" ? STAGES.filter((stage) => stage.state !== "running") : STAGES;

  return (
    <div className="live-run">
      <section className="panel live-bar">
        <div className="live-name">
          <h1>{run.file_name || "Isolation self-test"}</h1>
          <p role="status">{run.error || EXPLAIN[run.state] || "The file is open in the virtual machine. You can use its mouse and keyboard."}</p>
        </div>
        <ol className="live-stages">
          {stages.map((stage) => {
            const index = STAGES.indexOf(stage);
            const done = run.state === "finished" || (current >= 0 && index < current);
            return (
              <li key={stage.state} className={done ? "done" : index === current ? "now" : ""} aria-current={index === current ? "step" : undefined}>
                {stage.label}
              </li>
            );
          })}
        </ol>
        {secondsLeft !== null && (
          <time className={`countdown${secondsLeft <= 10 ? " ending" : ""}`} title="Time left">
            {formatCountdown(secondsLeft)}
          </time>
        )}
        <div className="live-actions">
          {run.state === "running" && (
            <button className="quiet-button" onClick={() => act("extend")}>
              <Plus size={14} /> Add 60 s
            </button>
          )}
          {active ? (
            <button className="quiet-button stop-button" disabled={run.state === "collecting"} onClick={() => act("stop")}>
              <Square size={12} /> Stop
            </button>
          ) : (
            <button className="quiet-button" onClick={onClose}>
              <X size={14} /> Close
            </button>
          )}
        </div>
      </section>
      <div className={`live-grid${run.kind === "self_test" ? " single" : ""}`}>
        <section className="panel">
          <div className="panel-title">
            <div>
              <Monitor size={16} />
              <strong>Windows desktop</strong>
              <span>{active ? "live" : "ended"}</span>
            </div>
            <button className="quiet-button" aria-pressed={hidden} onClick={() => setHidden(!hidden)}>
              {hidden ? <Eye size={13} /> : <EyeOff size={13} />} {hidden ? "Show desktop" : "Blur desktop"}
            </button>
          </div>
          {active ? <Desktop runId={run.id} hidden={hidden} started={current >= 1} /> : <div className="desktop desktop-ended">The virtual machine no longer exists.</div>}
          {!!run.isolation.length && (
            <details className="live-isolation" open={run.isolation.some((item) => !item.passed)}>
              <summary>
                <ShieldCheck size={13} /> Isolation: {run.isolation.filter((item) => item.passed).length} of {run.isolation.length} checks as expected
              </summary>
              <IsolationList checks={run.isolation} />
            </details>
          )}
        </section>
        {run.kind === "analysis" && (
          <aside>
            <section className="panel">
              <div className="panel-title">
                <div>
                  <Activity size={16} />
                  <strong>Newest behavior</strong>
                  <span>{story?.steps.length || 0}</span>
                </div>
              </div>
              {steps.length ? (
                <ul className="live-steps">
                  {steps.map((step) => (
                    <li key={step.id}>
                      <time>{step.offset_label}</time>
                      <p>
                        <b>{step.process_name}</b> {step.text}
                      </p>
                      <SeverityBadge severity={step.severity} />
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="empty">Nothing suspicious so far.</div>
              )}
            </section>
            {tree}
          </aside>
        )}
      </div>
    </div>
  );
}
