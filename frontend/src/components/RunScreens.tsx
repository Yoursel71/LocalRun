import { useEffect, useState } from "react";
import { Eye, EyeOff, Monitor, X } from "lucide-react";
import type { RunScreens as Screens } from "../types";
import { formatCountdown } from "./LiveRun";

/** Screens of the virtual machine, kept only where the picture changed. */
export default function RunScreens({ screens, recording }: { screens: Screens | null; recording: boolean }) {
  const [open, setOpen] = useState<number | null>(null);
  const [hidden, setHidden] = useState(recording);
  useEffect(() => setHidden(recording), [recording]);
  useEffect(() => setOpen(null), [screens?.run?.id]);
  if (!screens?.run || !screens.frames.length) return null;
  const source = (offset: number) => `/api/runs/${screens.run!.id}/frames/${offset}`;
  const label = (offset: number) => formatCountdown(Math.floor(offset / 1000));
  return (
    <section className="panel run-screens">
      <div className="panel-title">
        <div>
          <Monitor size={16} />
          <strong>Desktop during the run</strong>
          <span>{screens.frames.length} changes</span>
        </div>
        <button className="quiet-button" aria-pressed={hidden} onClick={() => setHidden(!hidden)}>
          {hidden ? <Eye size={13} /> : <EyeOff size={13} />} {hidden ? "Show" : "Blur"}
        </button>
      </div>
      {open !== null && (
        <figure className={hidden ? "blurred" : ""}>
          <img src={source(open)} alt={`Desktop ${label(open)} after the file was opened`} />
          <figcaption>
            {label(open)} after the file was opened
            <button aria-label="Close picture" onClick={() => setOpen(null)}>
              <X size={13} />
            </button>
          </figcaption>
        </figure>
      )}
      <div className={`screen-strip${hidden ? " blurred" : ""}`}>
        {screens.frames.map((offset) => (
          <button key={offset} aria-pressed={open === offset} onClick={() => setOpen(open === offset ? null : offset)}>
            <img loading="lazy" src={source(offset)} alt="" />
            <span>{label(offset)}</span>
          </button>
        ))}
      </div>
    </section>
  );
}
