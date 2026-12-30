import { useCallback, useEffect, useRef, useState } from "react";
import { Check, FileUp, Play, RefreshCw, ShieldAlert, ShieldCheck, X } from "lucide-react";
import type { IsolationResult, SandboxRun, SandboxStatus } from "../types";
import { fetchJSON, formatDate } from "../ui";

const TYPES = ".exe,.msi,.bat,.cmd,.ps1,.js,.vbs,.lnk,.docx,.xlsx,.pdf,.zip";
const MAX_SIZE = 200 * 1024 * 1024;

const readableSize = (bytes: number) =>
  bytes < 1024 * 1024 ? `${Math.max(1, Math.round(bytes / 1024))} KB` : `${(bytes / 1024 / 1024).toFixed(1)} MB`;

export function IsolationList({ checks }: { checks: IsolationResult[] }) {
  return (
    <ul className="isolation-list">
      {checks.map((item) => (
        <li key={item.name} className={item.passed ? "passed" : "failed"} title={item.detail || undefined}>
          {item.passed ? <Check size={12} /> : <X size={12} />}
          {item.label}
          <b>{item.passed ? "as expected" : "problem"}</b>
        </li>
      ))}
    </ul>
  );
}

export default function NewAnalysis({
  onClose,
  onStarted,
}: {
  onClose: () => void;
  onStarted: (run: SandboxRun) => void;
}) {
  const [status, setStatus] = useState<SandboxStatus | null>(null);
  const [file, setFile] = useState<File | null>(null);
  const [duration, setDuration] = useState(60);
  const [over, setOver] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const input = useRef<HTMLInputElement>(null);
  const dialog = useRef<HTMLDialogElement>(null);

  const load = useCallback(() => {
    fetchJSON<SandboxStatus>("/api/sandbox")
      .then(setStatus)
      .catch((e) => setError(e.message));
  }, []);
  useEffect(load, [load]);
  useEffect(() => {
    dialog.current?.showModal();
  }, []);

  function choose(next: File | undefined) {
    setError("");
    if (!next) return;
    const extension = `.${next.name.split(".").pop()?.toLowerCase()}`;
    if (!TYPES.split(",").includes(extension)) {
      setError(`Supported files: ${TYPES.replaceAll(".", "").replaceAll(",", ", ")}.`);
      return;
    }
    if (next.size > MAX_SIZE) {
      setError("The file is larger than 200 MB.");
      return;
    }
    setFile(next);
  }

  async function start(selfTest: boolean) {
    setBusy(true);
    setError("");
    try {
      const run = selfTest
        ? await fetchJSON<SandboxRun>("/api/sandbox/self-test", { method: "POST" })
        : await fetchJSON<SandboxRun>(
            `/api/runs?${new URLSearchParams({ name: file!.name, duration: String(duration) })}`,
            { method: "POST", headers: { "Content-Type": "application/octet-stream" }, body: file },
          );
      onStarted(run);
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
      setBusy(false);
      load();
    }
  }

  const isolation = status?.isolation;
  return (
    <dialog ref={dialog} className="new-analysis" onClose={onClose} aria-labelledby="new-analysis-title">
      <div className="panel-title">
        <div>
          <Play size={15} />
          <strong id="new-analysis-title">New analysis</strong>
        </div>
        <button className="icon-button" aria-label="Close" onClick={() => dialog.current?.close()}>
          <X size={14} />
        </button>
      </div>
      <div className="new-analysis-body">
        <button
          className={`drop-zone${over ? " over" : ""}${file ? " chosen" : ""}`}
          onClick={() => input.current?.click()}
          onDragOver={(event) => {
            event.preventDefault();
            setOver(true);
          }}
          onDragLeave={() => setOver(false)}
          onDrop={(event) => {
            event.preventDefault();
            setOver(false);
            choose(event.dataTransfer.files[0]);
          }}
        >
          <FileUp size={20} />
          <strong>{file ? file.name : "Drop a file here, or click to choose"}</strong>
          <span>
            {file
              ? `${readableSize(file.size)} · opens only inside the virtual machine`
              : "Programs, scripts, documents, and ZIP files up to 200 MB"}
          </span>
        </button>
        <input ref={input} hidden type="file" accept={TYPES} onChange={(event) => choose(event.target.files?.[0])} />

        <fieldset className="durations">
          <legend>Watch for</legend>
          {(status?.durations || [60, 120, 300]).map((seconds) => (
            <button key={seconds} aria-pressed={duration === seconds} onClick={() => setDuration(seconds)}>
              {seconds} s
            </button>
          ))}
          <span>You can add time while it runs, up to 10 minutes.</span>
        </fieldset>

        <section className={`isolation ${isolation?.passed ? "passed" : "blocked"}`}>
          <h3>
            {isolation?.passed ? <ShieldCheck size={15} /> : <ShieldAlert size={15} />}
            {!status
              ? "Checking the sandbox…"
              : isolation?.passed
                ? "Isolation checked: the virtual machine reaches only LocalRun"
                : status.reason}
          </h3>
          {!!isolation?.checks.length && isolation.current && <IsolationList checks={isolation.checks} />}
          {isolation?.passed && <p>Checked {formatDate(isolation.checked_at)}. It runs again before every file is opened.</p>}
          {!!status?.steps.length && (
            <ol>
              {status.steps.map((step) => (
                <li key={step}>{step}</li>
              ))}
            </ol>
          )}
          {status?.ready && !isolation?.passed && (
            <button className="quiet-button" disabled={busy || !!status.active_run} onClick={() => start(true)}>
              <RefreshCw size={13} /> Run the isolation self-test
            </button>
          )}
        </section>
        {error && <p className="form-error" role="alert">{error}</p>}
        <footer>
          <button className="quiet-button" onClick={() => dialog.current?.close()}>
            Cancel
          </button>
          <button className="primary-button" disabled={!file || !status?.can_submit || busy} onClick={() => start(false)}>
            {busy ? <RefreshCw className="spin" size={14} /> : <Play size={14} />} Start analysis
          </button>
        </footer>
      </div>
    </dialog>
  );
}
