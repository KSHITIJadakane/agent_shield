import React, { useEffect, useState } from "react";
import { BrandMark } from "./BrandMark";

const INTRO_STORAGE_KEY = "agentshield_intro_seen_v1";

/**
 * Plumbline-inspired architectural opening curtain with an Agent Shield twist:
 *   1. Vertical indigo plumb-string drops from top edge
 *   2. Geometric shield-bob drops in with damped pendulum swing
 *   3. Corner registration crosshairs lock inward + status line sweeps
 *   4. Curtain lifts cleanly upward to reveal the hero (~1.6s total)
 * Plays once per browser tab session; click/Esc skips immediately; honors reduced motion.
 */
export function IntroOverlay() {
  const [visible, setVisible] = useState(() => {
    if (typeof window === "undefined") return false;
    if (window.matchMedia?.("(prefers-reduced-motion: reduce)").matches) return false;
    try {
      return !sessionStorage.getItem(INTRO_STORAGE_KEY);
    } catch {
      return false;
    }
  });
  const [exiting, setExiting] = useState(false);

  useEffect(() => {
    if (!visible) return;
    try {
      sessionStorage.setItem(INTRO_STORAGE_KEY, "1");
    } catch {
      /* ignore storage errors */
    }
    const exitTimer = window.setTimeout(() => setExiting(true), 1250);
    const doneTimer = window.setTimeout(() => setVisible(false), 1850);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" || e.key === "Enter" || e.key === " ") dismiss();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(exitTimer);
      window.clearTimeout(doneTimer);
      window.removeEventListener("keydown", onKey);
    };
  }, [visible]);

  function dismiss() {
    setExiting(true);
    window.setTimeout(() => setVisible(false), 500);
  }

  if (!visible) return null;

  return (
    <div
      role="presentation"
      onClick={dismiss}
      className={`guides fixed inset-0 z-[100] flex flex-col items-center justify-center bg-carbon transition-transform duration-500 ease-[cubic-bezier(0.76,0,0.24,1)] cursor-pointer ${
        exiting ? "-translate-y-full pointer-events-none" : "translate-y-0"
      }`}
    >
      {/* Top-to-center dropping plumb line */}
      <div
        className="intro-line absolute top-0 left-1/2 w-[1.5px] -translate-x-1/2 bg-gradient-to-b from-[#8b82f0] via-[#4b3fd1] to-[#a39cff]"
        aria-hidden="true"
      />

      {/* Centered locking frame */}
      <div className="intro-frame relative flex flex-col items-center px-8 py-7 sm:px-12 sm:py-9">
        {/* Corner registration brackets */}
        <span className="intro-corner-tl pointer-events-none absolute top-0 left-0 size-4 border-t-2 border-l-2 border-iris/80" />
        <span className="intro-corner-tr pointer-events-none absolute top-0 right-0 size-4 border-t-2 border-r-2 border-iris/80" />
        <span className="intro-corner-bl pointer-events-none absolute bottom-0 left-0 size-4 border-b-2 border-l-2 border-iris/80" />
        <span className="intro-corner-br pointer-events-none absolute bottom-0 right-0 size-4 border-b-2 border-r-2 border-iris/80" />

        <div className="intro-bob">
          <BrandMark size={58} swing />
        </div>

        <p className="intro-word mt-4 font-display text-2xl font-extrabold uppercase tracking-[0.14em] text-bone sm:text-3xl">
          Agent Shield
        </p>

        <div className="intro-status mt-2.5 flex items-center gap-2 rounded-full border border-iris/40 bg-accent-brand/15 px-3 py-1">
          <span className="size-1.5 rounded-full bg-ok" />
          <span className="font-mono text-[10px] font-semibold uppercase tracking-wider text-iris">
            Boundary Locked · L1–L5 Ready
          </span>
        </div>
      </div>

      <span className="absolute bottom-6 font-label text-[10px] text-ash/70">
        Tap anywhere to skip
      </span>
    </div>
  );
}
