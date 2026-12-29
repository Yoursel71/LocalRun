import { useEffect, useMemo, useState } from "react";
import {
  Bug,
  ChevronDown,
  ChevronRight,
  Copy,
  FilePlus2,
  Flame,
  Globe2,
  KeyRound,
  Pin,
  Play,
  ScrollText,
  Search,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  Syringe,
  Trash2,
} from "lucide-react";
import type {
  Event,
  ProcessProfileSummary,
  Story,
  StoryKind,
  StoryStep,
} from "../types";
import {
  SeverityBadge,
  WindowsHiddenRow,
  fetchJSON,
  formatTime,
  severityOrder,
  targetOf,
  tones,
} from "../ui";

const ICONS: Record<StoryKind, typeof Play> = {
  execution: Play,
  persistence: Pin,
  defense: ShieldOff,
  privilege: ShieldAlert,
  credentials: KeyRound,
  discovery: Search,
  network: Globe2,
  file: FilePlus2,
  impact: Flame,
  injection: Syringe,
  spread: Copy,
  cleanup: Trash2,
  yara: Bug,
};
// A short story is shown whole; a long one starts with what matters.
const SHOW_ALL_BELOW = 12;

const techniqueUrl = (id: string) =>
  `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;

export default function WhatHappened({
  analysisId,
  story,
  profiles,
  profileMap,
  showWindows,
  onToggleWindows,
  onOpenProcess,
  onSelectEvent,
}: {
  analysisId: number | null;
  story: Story | null;
  profiles: ProcessProfileSummary[];
  profileMap: Map<number, ProcessProfileSummary>;
  showWindows: boolean;
  onToggleWindows: () => void;
  onOpenProcess: (pid: number) => void;
  onSelectEvent: (event: Event) => void;
}) {
  const [openStep, setOpenStep] = useState<string | null>(null);
  const [technique, setTechnique] = useState<string | null>(null);
  const [showLow, setShowLow] = useState(false);
  useEffect(() => {
    setOpenStep(null);
    setTechnique(null);
    setShowLow(false);
  }, [analysisId]);

  if (!story)
    return <div className="panel empty">Reading what happened…</div>;

  const isLow = (step: StoryStep) => severityOrder[step.severity] < 2;
  const lowCount =
    story.steps.length > SHOW_ALL_BELOW ? story.steps.filter(isLow).length : 0;
  const steps = story.steps.filter((step) =>
    technique
      ? step.techniques.some((item) => item.id === technique)
      : showLow || !lowCount || !isLow(step),
  );

  return (
    <section className="panel story-panel" aria-label="What happened">
      <div className="panel-title">
        <div>
          <ScrollText size={16} />
          <strong>What happened</strong>
          {!!story.steps.length && (
            <span>
              {story.steps.length} step{story.steps.length === 1 ? "" : "s"}
            </span>
          )}
        </div>
        {technique ? (
          <button className="ghost-btn" onClick={() => setTechnique(null)}>
            Showing {technique} · clear
          </button>
        ) : (
          lowCount > 0 && (
            <button className="ghost-btn" onClick={() => setShowLow((value) => !value)}>
              {showLow ? "Hide" : "Show"} {lowCount} minor step{lowCount === 1 ? "" : "s"}
            </button>
          )
        )}
      </div>
      <p className="story-headline">{story.headline}</p>
      {!story.steps.length && (
        <p className="story-quiet">
          A quiet result is not proof that software is safe. It may wait, or need
          input it did not get.
        </p>
      )}
      <ol className="story-steps">
        {steps.map((step) => (
          <StepRow
            key={step.id}
            step={step}
            open={openStep === step.id}
            analysisId={analysisId}
            profile={step.process_pid ? profileMap.get(step.process_pid) : undefined}
            onToggle={() => setOpenStep(openStep === step.id ? null : step.id)}
            onOpenProcess={onOpenProcess}
            onSelectEvent={onSelectEvent}
          />
        ))}
      </ol>
      {story.omitted_steps > 0 && (
        <p className="story-quiet">
          {story.omitted_steps} lower-severity steps are not listed.
        </p>
      )}
      <WindowsHiddenRow
        count={story.normal_windows_count}
        showing={showWindows}
        onToggle={onToggleWindows}
      />
      {showWindows && <WindowsList profiles={profiles} onOpenProcess={onOpenProcess} />}
      {!!story.matrix.length && (
        <div className="story-matrix">
          <h3>MITRE ATT&amp;CK techniques seen</h3>
          <div>
            {story.matrix.map((column) => (
              <div key={column.tactic_id}>
                <h4>{column.tactic}</h4>
                {column.techniques.map((item) => (
                  <button
                    key={item.id}
                    className={`matrix-cell cell-${item.severity}`}
                    aria-pressed={technique === item.id}
                    title={`Show the ${item.step_ids.length} step(s) behind ${item.id}`}
                    onClick={() => setTechnique(technique === item.id ? null : item.id)}
                  >
                    <b>{item.id}</b>
                    {item.name}
                  </button>
                ))}
              </div>
            ))}
          </div>
        </div>
      )}
    </section>
  );
}

function StepRow({
  step,
  open,
  analysisId,
  profile,
  onToggle,
  onOpenProcess,
  onSelectEvent,
}: {
  step: StoryStep;
  open: boolean;
  analysisId: number | null;
  profile?: ProcessProfileSummary;
  onToggle: () => void;
  onOpenProcess: (pid: number) => void;
  onSelectEvent: (event: Event) => void;
}) {
  const Icon = ICONS[step.kind];
  return (
    <li className={`story-step step-${step.severity} ${open ? "open" : ""}`}>
      <button className="story-row" aria-expanded={open} onClick={onToggle}>
        <time title={formatTime(step.timestamp)}>{step.offset_label}</time>
        <i className="story-icon">
          <Icon size={14} />
        </i>
        <span className="story-text">
          <b>{step.process_name}</b> {step.text}
        </span>
        <span className="story-mitre">
          {step.techniques.map((item) => (
            <em key={item.id} title={`${item.tactic}: ${item.name}`}>
              {item.id}
            </em>
          ))}
          {!step.techniques.length && (
            <em className="none" title="No ATT&CK technique matches this on its own">
              no technique
            </em>
          )}
        </span>
        <SeverityBadge severity={step.severity} />
        {open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
      </button>
      {open && (
        <StepEvidence
          step={step}
          analysisId={analysisId}
          profile={profile}
          onOpenProcess={onOpenProcess}
          onSelectEvent={onSelectEvent}
        />
      )}
    </li>
  );
}

function StepEvidence({
  step,
  analysisId,
  profile,
  onOpenProcess,
  onSelectEvent,
}: {
  step: StoryStep;
  analysisId: number | null;
  profile?: ProcessProfileSummary;
  onOpenProcess: (pid: number) => void;
  onSelectEvent: (event: Event) => void;
}) {
  const [events, setEvents] = useState<Event[] | null>(null),
    [error, setError] = useState("");
  const ids = step.event_ids.join(",");
  useEffect(() => {
    const controller = new AbortController();
    fetchJSON<Event[]>(`/api/analyses/${analysisId}/events?ids=${ids}`, {
      signal: controller.signal,
    })
      .then((rows) => {
        setEvents(rows);
        setError("");
      })
      .catch((e) => {
        if (e.name !== "AbortError") setError(e.message);
      });
    return () => controller.abort();
  }, [analysisId, ids]);

  return (
    <div className="story-evidence">
      {step.note && <p>{step.note}</p>}
      <div className="story-process">
        <div>
          <strong>
            {step.process_name}
            {step.process_pid ? ` · PID ${step.process_pid}` : ""}
          </strong>
          {profile?.parent_name && <span>started by {profile.parent_name}</span>}
          {profile?.image_path && <code>{profile.image_path}</code>}
          {profile?.command_line && profile.command_line !== profile.image_path && (
            <code>{profile.command_line}</code>
          )}
        </div>
        {!!step.process_pid && (
          <button className="ghost-btn" onClick={() => onOpenProcess(step.process_pid!)}>
            Open process
          </button>
        )}
      </div>
      {!!step.techniques.length && (
        <div className="story-techniques">
          {step.techniques.map((item) => (
            <a
              key={item.id}
              className="mitre-chip"
              href={techniqueUrl(item.id)}
              target="_blank"
              rel="noreferrer"
            >
              {item.id} {item.name}
            </a>
          ))}
        </div>
      )}
      <h4>
        Evidence ·{" "}
        {step.event_count > step.event_ids.length
          ? `first ${step.event_ids.length} of ${step.event_count} events`
          : `${step.event_count} event${step.event_count === 1 ? "" : "s"}`}
      </h4>
      {error && <p>Could not load the events: {error}</p>}
      {!events && !error && <p>Loading events…</p>}
      {events?.map((event) => (
        <button key={event.id} className="story-event" onClick={() => onSelectEvent(event)}>
          <time>{formatTime(event.timestamp)}</time>
          <span style={{ color: tones[event.category] }}>
            {event.category} {event.action.replace(/_/g, " ")}
          </span>
          <code>{targetOf(event)}</code>
        </button>
      ))}
    </div>
  );
}

function WindowsList({
  profiles,
  onOpenProcess,
}: {
  profiles: ProcessProfileSummary[];
  onOpenProcess: (pid: number) => void;
}) {
  const groups = useMemo(() => {
    const map = new Map<string, ProcessProfileSummary[]>();
    profiles
      .filter((item) => item.windows_normal)
      .forEach((item) => {
        const basis = item.windows_basis;
        const key = `${item.name}|${basis?.location}|${basis?.parent}|${basis?.signature}`;
        map.set(key, [...(map.get(key) || []), item]);
      });
    return [...map.values()].sort((a, b) => b.length - a.length);
  }, [profiles]);
  return (
    <div className="story-windows">
      {groups.map((items) => (
        <button key={items[0].pid} onClick={() => onOpenProcess(items[0].pid)}>
          <ShieldCheck size={12} />
          <b>
            {items[0].name}
            {items.length > 1 ? ` ×${items.length}` : ""}
          </b>
          <span>
            {items[0].windows_basis?.location} · {items[0].windows_basis?.parent} ·{" "}
            {items[0].windows_basis?.signature}
          </span>
        </button>
      ))}
    </div>
  );
}
