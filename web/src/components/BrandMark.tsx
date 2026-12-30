import React from "react";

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

export function AppHeader({
  currentPath,
  onNavigate,
}: {
  currentPath: string;
  onNavigate: (path: string) => void;
}) {
  const navLinks = [
    { path: "/app", label: "Demo" },
    { path: "/gateway", label: "Registry" },
    { path: "/approvals", label: "Approvals" },
    { path: "/audit", label: "Audit" },
    { path: "/about", label: "How I Know It Works" },
    { path: "/status", label: "Status" },
  ];

  return (
    <header className="sticky top-0 z-40 border-b border-line bg-carbon/85 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl items-center justify-between gap-4 px-5 py-3.5 sm:px-8">
        <button
          onClick={() => onNavigate("/")}
          className="flex items-center gap-2.5 text-left transition-opacity hover:opacity-85 cursor-pointer"
        >
          <BrandMark size={28} />
          <span className="font-display text-sm font-bold uppercase tracking-wider text-bone">
            Agent Shield
          </span>
        </button>

        <nav className="hidden items-center gap-5 md:flex">
          {navLinks.map((lnk) => {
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
          className="rounded-full bg-bone px-4 py-1.5 font-display text-[11px] font-bold uppercase tracking-wide text-carbon transition-colors hover:bg-accent-brand hover:text-white cursor-pointer"
        >
          Rank Resumes
        </button>
      </div>
      {/* Compact mobile nav */}
      <div className="flex gap-3 overflow-x-auto border-t border-line/60 px-4 py-2 md:hidden">
        {navLinks.map((lnk) => (
          <button
            key={lnk.path}
            onClick={() => onNavigate(lnk.path)}
            className={`shrink-0 font-label text-[10px] font-semibold ${
              currentPath === lnk.path ? "text-iris" : "text-ash"
            }`}
          >
            {lnk.label}
          </button>
        ))}
      </div>
    </header>
  );
}
