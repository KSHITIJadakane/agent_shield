import React, { useEffect, useState } from "react";
import { createPortal } from "react-dom";
import { Menu, X } from "lucide-react";

export const NAV_LINKS = [
  { path: "/", label: "Home", sub: "Overview & live preview" },
  { path: "/app", label: "Demo", sub: "Resume Ranker & Email Assistant" },
  { path: "/gateway", label: "Registry", sub: "Agents, DLP assets & policies" },
  { path: "/approvals", label: "Approvals", sub: "Human-in-the-loop queue" },
  { path: "/audit", label: "Audit", sub: "Findings, decisions & executions" },
  { path: "/about", label: "How I Know It Works", sub: "Benchmarks & live Gemini proof" },
  { path: "/status", label: "Status", sub: "Subsystem health & API state" },
];

export function BrandMark({ size = 32, swing = false }: { size?: number; swing?: boolean }) {
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 34 34"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      aria-hidden="true"
    >
      {/* Horizontal datum bar */}
      <line x1="6" y1="3" x2="28" y2="3" stroke="#edebe6" strokeWidth="2.2" strokeLinecap="square" />
      {/* Plumb bob / diamond shield hanging on violet string */}
      <g className={swing ? "plumb-swing" : undefined}>
        <line x1="17" y1="3" x2="17" y2="14" stroke="#8b82f0" strokeWidth="1.8" />
        <path
          d="M17 12.5 L25.5 21 L17 31 L8.5 21 Z"
          fill="#4b3fd1"
          stroke="#a39cff"
          strokeWidth="1.2"
        />
        <line x1="17" y1="15.5" x2="17" y2="27.5" stroke="#edebe6" strokeWidth="1.1" strokeOpacity="0.65" />
      </g>
    </svg>
  );
}

export function HangingPlumbDecor() {
  return (
    <div
      className="pointer-events-none absolute top-0 right-10 hidden h-56 flex-col items-center lg:flex"
      aria-hidden="true"
    >
      <div className="h-44 w-px border-l border-dashed border-[#8b82f0]/75" />
      <svg width="20" height="24" viewBox="0 0 20 24" fill="none">
        <path d="M10 1 L18 11 L10 23 L2 11 Z" fill="#4b3fd1" stroke="#a39cff" strokeWidth="1" />
      </svg>
    </div>
  );
}

/**
 * Reusable top-left 3-bar (hamburger) menu + slide-in navigation drawer for phone & tablet users.
 */
export function MobileMenuDrawer({
  currentPath,
  onNavigate,
}: {
  currentPath: string;
  onNavigate: (path: string) => void;
}) {
  const [open, setOpen] = useState(false);

  useEffect(() => {
    if (!open) return;
    const prevOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = prevOverflow;
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  function go(path: string) {
    setOpen(false);
    onNavigate(path);
  }

  const drawer =
    open && typeof document !== "undefined"
      ? createPortal(
          <div
            className="fixed inset-0 z-[90] md:hidden"
            role="dialog"
            aria-modal="true"
            aria-label="Site navigation"
          >
            {/* Full-viewport Backdrop (portaled out of backdrop-blur headers) */}
            <div
              className="drawer-fade-in fixed inset-0 bg-black/75 backdrop-blur-sm"
              onClick={() => setOpen(false)}
            />

            {/* Slide-in Solid Opaque Drawer from Left */}
            <aside className="drawer-slide-in guides fixed inset-y-0 left-0 flex h-[100dvh] max-h-[100dvh] w-[84vw] max-w-[316px] flex-col justify-between overflow-y-auto overscroll-contain border-r border-line bg-[#121216] px-5 pt-[max(1.25rem,env(safe-area-inset-top))] pb-[max(1.25rem,env(safe-area-inset-bottom))] shadow-[20px_0_60px_rgba(0,0,0,0.85)]">
              <div>
                <div className="flex items-center justify-between border-b border-line pb-4">
                  <button
                    type="button"
                    onClick={() => go("/")}
                    className="flex items-center gap-2.5 cursor-pointer"
                  >
                    <BrandMark size={26} />
                    <span className="font-display text-sm font-bold uppercase tracking-wider text-bone">
                      Agent Shield
                    </span>
                  </button>
                  <button
                    type="button"
                    onClick={() => setOpen(false)}
                    aria-label="Close navigation menu"
                    className="inline-flex size-9 items-center justify-center rounded-md border border-line bg-carbon text-ash hover:border-white/40 hover:text-bone cursor-pointer"
                  >
                    <X className="size-4" />
                  </button>
                </div>

                <nav className="mt-4 space-y-1.5">
                  {NAV_LINKS.map((lnk) => {
                    const active = currentPath === lnk.path;
                    return (
                      <button
                        key={lnk.path}
                        type="button"
                        onClick={() => go(lnk.path)}
                        className={`flex w-full flex-col rounded-lg border px-3.5 py-2.5 text-left transition-colors cursor-pointer ${
                          active
                            ? "border-iris/60 bg-accent-brand/25 text-bone"
                            : "border-transparent bg-transparent text-bone/90 hover:border-line hover:bg-raised"
                        }`}
                      >
                        <span className="font-display text-sm font-bold uppercase tracking-wide">
                          {lnk.label}
                        </span>
                        <span className="mt-0.5 text-[11px] text-ash">{lnk.sub}</span>
                      </button>
                    );
                  })}
                </nav>
              </div>

              <div className="mt-6 border-t border-line pt-4">
                <button
                  type="button"
                  onClick={() => go("/app")}
                  className="btn-sweep min-h-11 w-full rounded-md bg-bone px-4 py-2.5 font-display text-xs font-bold uppercase tracking-wide text-carbon cursor-pointer"
                >
                  Rank Resumes Now
                </button>
                <p className="mt-3 text-center font-label text-[10px] text-ash/80">
                  Evidence over trust · L1–L5 active
                </p>
              </div>
            </aside>
          </div>,
          document.body
        )
      : null;

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        aria-label="Open navigation menu"
        aria-expanded={open}
        className="inline-flex size-10 shrink-0 items-center justify-center rounded-md border border-line bg-panel text-bone transition-colors hover:border-iris hover:text-iris md:hidden cursor-pointer"
      >
        <Menu className="size-5" />
      </button>
      {drawer}
    </>
  );
}

export function AppHeader({
  currentPath,
  onNavigate,
}: {
  currentPath: string;
  onNavigate: (path: string) => void;
}) {
  const desktopLinks = NAV_LINKS.filter((l) => l.path !== "/");

  return (
    <header className="sticky top-0 z-40 border-b border-line bg-carbon/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-3 sm:px-8 sm:py-3.5">
        <div className="flex items-center gap-2.5">
          {/* Top-left 3 horizontal bars for phone navigation */}
          <MobileMenuDrawer currentPath={currentPath} onNavigate={onNavigate} />

          <button
            onClick={() => onNavigate("/")}
            className="flex items-center gap-2 text-left transition-opacity hover:opacity-85 cursor-pointer"
          >
            <BrandMark size={28} />
            <span className="font-display text-sm font-bold uppercase tracking-wider text-bone">
              Agent Shield
            </span>
          </button>
        </div>

        <nav className="hidden items-center gap-5 md:flex">
          {desktopLinks.map((lnk) => {
            const active = currentPath === lnk.path;
            return (
              <button
                key={lnk.path}
                onClick={() => onNavigate(lnk.path)}
                className={`font-label text-[11px] font-semibold tracking-wider transition-colors cursor-pointer ${
                  active ? "text-iris underline decoration-2 underline-offset-8" : "text-ash hover:text-bone"
                }`}
              >
                {lnk.label}
              </button>
            );
          })}
        </nav>

        <button
          onClick={() => onNavigate("/app")}
          className="shrink-0 rounded-full bg-bone px-3.5 py-1.5 font-display text-[11px] font-bold uppercase tracking-wide text-carbon transition-colors hover:bg-accent-brand hover:text-white sm:px-4 cursor-pointer"
        >
          Rank
        </button>
      </div>
    </header>
  );
}
