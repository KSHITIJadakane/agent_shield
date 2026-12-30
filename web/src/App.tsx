import React, { useEffect, useState } from "react";
import { ArrowRight } from "lucide-react";
import { AppHeader } from "./components/BrandMark";
import { IntroOverlay } from "./components/IntroOverlay";
import { AboutPage } from "./pages/AboutPage";
import { ApprovalsPage, AuditPage } from "./pages/ApprovalsAuditPage";
import { CheckerPage } from "./pages/CheckerPage";
import { LandingPage } from "./pages/LandingPage";
import { RegistryPage } from "./pages/RegistryPage";
import { StatusPage } from "./pages/StatusPage";

function getPath(): string {
  const url = new URL(window.location.href);
  return url.pathname === "/login" ? "/" : url.pathname;
}

export default function App() {
  const [path, setPath] = useState(getPath);

  useEffect(() => {
    const onPop = () => setPath(getPath());
    window.addEventListener("popstate", onPop);
    return () => window.removeEventListener("popstate", onPop);
  }, []);

  function navigate(target: string) {
    window.history.pushState({}, "", target);
    setPath(getPath());
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  if (path === "/") {
    return (
      <>
        <IntroOverlay />
        <LandingPage onNavigate={navigate} />
      </>
    );
  }

  return (
    <div className="min-h-screen bg-carbon text-bone">
      <IntroOverlay />
      <AppHeader currentPath={path} onNavigate={navigate} />
      {path === "/app" && <CheckerPage onNavigate={navigate} />}
      {path === "/gateway" && <RegistryPage />}
      {path === "/approvals" && <ApprovalsPage />}
      {path === "/audit" && <AuditPage />}
      {path === "/about" && <AboutPage />}
      {path === "/status" && <StatusPage />}
      {!["/app", "/gateway", "/approvals", "/audit", "/about", "/status"].includes(path) && (
        <CheckerPage onNavigate={navigate} />
      )}
    </div>
  );
}
