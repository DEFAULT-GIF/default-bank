import React from "react";
import { Navigate, Route, Routes } from "react-router-dom";
import { Layout } from "./components/Layout";
import { Spinner } from "./components/ui";
import { useAuth } from "./hooks/useAuth";
import { Admin } from "./pages/Admin";
import { ApiSecurityPage, EndpointPage, NetworkPage } from "./pages/SimpleModules";
import { Audit } from "./pages/Audit";
import { Events } from "./pages/Events";
import { Identity } from "./pages/Identity";
import { IncidentDetail } from "./pages/IncidentDetail";
import { Inspector } from "./pages/Inspector";
import { Incidents } from "./pages/Incidents";
import { Integrity } from "./pages/Integrity";
import { Intelligence } from "./pages/Intelligence";
import { Login } from "./pages/Login";
import { MfaEnrollment } from "./pages/MfaEnrollment";
import { OrganizationPortal } from "./pages/OrganizationPortal";
import { Overview } from "./pages/Overview";
import { Phishing } from "./pages/Phishing";
import { Recovery } from "./pages/Recovery";
import { Risk } from "./pages/Risk";
import { Transactions } from "./pages/Transactions";

export default function App() {
  const { user, loading, mfaEnrollmentRequired } = useAuth();

  if (loading) {
    return (
      <div className="login-wrap">
        <Spinner label="Checking session…" />
      </div>
    );
  }

  if (!user) {
    return <Login />;
  }

  if (mfaEnrollmentRequired) {
    return <MfaEnrollment />;
  }

  if (user.role.startsWith("org_")) {
    return <OrganizationPortal />;
  }

  return (
    <Layout>
      <Routes>
        <Route path="/" element={<Overview />} />
        <Route path="/events" element={<Events />} />
        <Route path="/risk" element={<Risk />} />
        <Route path="/phishing" element={<Phishing />} />
        <Route path="/transactions" element={<Transactions />} />
        <Route path="/identity" element={<Identity />} />
        <Route path="/integrity" element={<Integrity />} />
        <Route path="/api-security" element={<ApiSecurityPage />} />
        <Route path="/network" element={<NetworkPage />} />
        <Route path="/endpoint" element={<EndpointPage />} />
        <Route path="/intelligence" element={<Intelligence />} />
        <Route path="/inspector" element={<Inspector />} />
        <Route path="/incidents" element={<Incidents />} />
        <Route path="/incidents/:incidentId" element={<IncidentDetail />} />
        <Route path="/audit" element={<Audit />} />
        <Route path="/recovery" element={<Recovery />} />
        <Route path="/admin" element={<Admin />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </Layout>
  );
}
