import { maskForRecording } from "./recording";
import { useState } from "react";
import { Check, Clipboard, ShieldCheck } from "lucide-react";
import type { Event, ProcessVerdict, Severity } from "./types";

export const tones: Record<string, string> = {
  process: "#ad8cff",
  file: "#4eb8e9",
  registry: "#f0b84c",
  network: "#3bc89b",
  dns: "#64d8c1",
  image: "#b38bea",
  persistence: "#f07d70",
  service: "#f07d70",
  task: "#f07d70",
  telemetry: "#7c92aa",
  child: "#ad8cff",
  start: "#8f9aa8",
  exit: "#8f9aa8",
  module: "#b38bea",
};

export const severityOrder: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export const verdictLabels: Record<ProcessVerdict, string> = {
  clean: "Benign",
  none: "No verdict",
  suspicious: "Suspicious",
  malicious: "Malicious",
};

export function formatTime(value: string) {
  return new Date(value).toLocaleTimeString([], {
    hour12: false,
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    fractionalSecondDigits: 3,
  });
}

export function formatDate(value?: string | null) {
  return value
    ? new Date(value).toLocaleString([], {
        dateStyle: "medium",
        timeStyle: "short",
      })
    : "Unknown";
}

export function targetOf(event: Event) {
  return event.category === "network"
    ? `${event.domain || event.dst_ip || event.target || "—"}${event.dst_port ? `:${event.dst_port}` : ""}`
    : event.target || event.process_path || event.detail || "—";
}

export function baseName(path: string | null | undefined) {
  if (!path) return "";
  const parts = path.replace(/\//g, "\\").split("\\");
  return parts[parts.length - 1] || path;
}

export function pathBadge(path: string | null | undefined): string | null {
  const value = (path || "").toLowerCase();
  if (!value) return null;
  if (value.includes("\\startup\\")) return "Startup";
  if (value.includes("\\appdata\\")) return "AppData";
  if (value.includes("\\temp\\") || value.includes("\\tmp\\")) return "Temp";
  if (value.includes("\\downloads\\")) return "Downloads";
  if (value.includes("\\desktop\\")) return "Desktop";
  if (value.includes("\\programdata\\")) return "ProgramData";
  if (value.includes("\\users\\public\\")) return "Public";
  if (/^[a-z]:\\windows\\/.test(value)) return "Windows";
  return null;
}

export function SeverityBadge({
  severity,
  score,
}: {
  severity: Severity;
  score?: number;
}) {
  return (
    <span className={`severity severity-${severity}`}>
      {severity}
      {score !== undefined ? ` ${score}` : ""}
    </span>
  );
}

export function VerdictBadge({
  verdict,
  score,
}: {
  verdict: ProcessVerdict;
  score?: number;
}) {
  return (
    <span className={`pverdict pverdict-${verdict}`}>
      {verdictLabels[verdict]}
      {score !== undefined && verdict !== "none" && verdict !== "clean"
        ? ` ${score}`
        : ""}
    </span>
  );
}

export function WindowsHiddenRow({
  count,
  showing,
  onToggle,
  boxed,
}: {
  count: number;
  showing: boolean;
  onToggle: () => void;
  boxed?: boolean;
}) {
  if (!count) return null;
  return (
    <div className={`windows-row${boxed ? " boxed" : ""}`}>
      <ShieldCheck size={13} />
      <span title="Checked by full path, parent process, and signature when available. Raw events are kept.">
        {count} normal Windows process{count === 1 ? "" : "es"}{" "}
        {showing ? "shown" : "hidden"}
      </span>
      <button aria-expanded={showing} onClick={onToggle}>
        {showing ? "Hide" : "Show"}
      </button>
    </div>
  );
}

export function CopyButton({ value, label }: { value: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      className="copy-button"
      title={`Copy ${label || "value"}`}
      onClick={() => {
        navigator.clipboard.writeText(value);
        setCopied(true);
        window.setTimeout(() => setCopied(false), 1200);
      }}
    >
      {copied ? <Check size={11} /> : <Clipboard size={11} />}
    </button>
  );
}

export async function downloadFile(
  url: string,
  fallbackName: string,
  transform?: (text: string) => string,
) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${response.status} ${response.statusText}`);
  const blob = transform
    ? new Blob([transform(await response.text())], { type: "text/plain;charset=utf-8" })
    : await response.blob();
  const disposition = response.headers.get("content-disposition") || "";
  const match = disposition.match(/filename="?([^"]+)"?/);
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = match?.[1] || fallbackName;
  link.click();
  URL.revokeObjectURL(link.href);
}

export async function fetchJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const response = await fetch(url, init);
  const body = await response.json().catch(() => ({}));
  if (!response.ok)
    throw new Error(
      (body as { detail?: string }).detail ||
        `${response.status} ${response.statusText}`,
    );
  return maskForRecording(body as T);
}
