import React, { useEffect, useState } from "react";
import { Check } from "lucide-react";
import { HangingPlumbDecor } from "../components/BrandMark";
import type { StatusPayload } from "../types";

export function StatusPage() {
  const [status, setStatus] = useState<StatusPayload | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetch("/api/status")
      .then((r) => r.json())
      .then((d) => setStatus(d))
      .catch(() => setError("Unable to reach Agent Shield API."));
  }, []);

  return (
    <div className="guides relative min-h-[calc(100vh-58px)] overflow-x-clip px-4 py-10 sm:px-8 sm:py-16">
      <HangingPlumbDecor />
      <div className="mx-auto max-w-3xl space-y-8">
        <div>
          <p className="font-label text-xs font-semibold text-ash">Live Health Check</p>
          <h1 className="mt-2 font-display text-[clamp(2.5rem,6vw,4.8rem)] font-extrabold uppercase leading-[0.86] tracking-[-0.04em] text-bone">
            Status
          </h1>
        </div>

        {error && (
          <div className="rounded-2xl border border-blocking/50 bg-blocking/10 p-6 text-sm text-blocking">
            {error}
          </div>
        )}

        {status && (
          <div className="overflow-hidden rounded-2xl bg-panel ring-1 ring-line">
            <div className="flex items-center justify-between border-b border-line px-6 py-5">
              <div>
                <p className="font-display text-lg font-extrabold uppercase text-bone">
                  {status.engine} Checker
                </p>
                <p className="mt-0.5 font-mono text-xs text-ash">
                  v{status.version} · mode={status.mode} · {status.scenarios_loaded} scenarios ·{" "}
                  {status.persistence.runs_count} saved runs · {status.persistence.audit_events_count} audit events
                </p>
              </div>
              <div className="inline-flex items-center gap-2 font-label text-xs font-bold text-ok">
                <span className="live-dot size-2.5 rounded-full bg-ok" />
                Up
              </div>
            </div>

            <dl className="divide-y divide-line">
              {status.services.map((svc) => {
                const up = svc.status === "Available";
                return (
                  <div key={svc.name} className="flex items-center justify-between px-6 py-3.5 text-sm">
                    <dt className="text-bone">{svc.name}</dt>
                    <dd
                      className={`inline-flex items-center gap-1.5 font-medium ${
                        up ? "text-ok" : "text-major"
                      }`}
                    >
                      {up && <Check className="size-4" />}
                      {svc.status}
                    </dd>
                  </div>
                );
              })}
            </dl>
          </div>
        )}
      </div>
    </div>
  );
}
