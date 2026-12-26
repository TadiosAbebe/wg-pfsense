import "@fontsource-variable/atkinson-hyperlegible-next";
import "@fontsource-variable/atkinson-hyperlegible-mono";
import "./styles/app.css";
import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { qc, useSession } from "./api.ts";
import { Account } from "./pages/Account.tsx";
import { AuditPage } from "./pages/Audit.tsx";
import { Gate } from "./pages/Gate.tsx";
import { Home } from "./pages/Home.tsx";
import { ImportPage } from "./pages/Import.tsx";
import { ListsPage } from "./pages/Lists.tsx";
import { PeersPage } from "./pages/Peers.tsx";
import { RulesPage } from "./pages/Rules.tsx";
import { SettingsPage } from "./pages/Settings.tsx";
import { Frame, WorkspaceFrame } from "./pages/Shell.tsx";
import { Users } from "./pages/Users.tsx";
import { AddWorkspace } from "./pages/AddWorkspace.tsx";
import { applyTheme } from "./theme.ts";
import { Loading, Notice, Toasts } from "./ui.tsx";

applyTheme();

function App() {
  const s = useSession();
  if (s.error) return <main><Notice tone="error">{s.error.message}</Notice></main>;
  if (!s.data) return <main><Loading what="portal" /></main>;
  if (!s.data.user) return <Gate setup={s.data.needsSetup} />;
  return (
    <Routes>
      <Route path="/w/:id" element={<WorkspaceFrame />}>
        <Route index element={<PeersPage />} /><Route path="t/:tunnel" element={<PeersPage />} /><Route path="rules" element={<RulesPage />} /><Route path="lists" element={<ListsPage />} />
        <Route path="import" element={<ImportPage />} /><Route path="audit" element={<AuditPage />} /><Route path="settings" element={<SettingsPage />} />
      </Route>
      <Route element={<Frame />}>
        <Route path="/" element={<Home />} /><Route path="/account" element={<Account />} />
        {s.data.user.isOwner && <><Route path="/users" element={<Users />} /><Route path="/workspaces/new" element={<AddWorkspace />} /><Route path="/audit" element={<AuditPage />} /></>}
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  );
}

createRoot(document.getElementById("root")!).render(<StrictMode><QueryClientProvider client={qc}><BrowserRouter><Toasts><App /></Toasts></BrowserRouter></QueryClientProvider></StrictMode>);
