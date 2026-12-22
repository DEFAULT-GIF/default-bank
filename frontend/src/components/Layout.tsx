import React, { useState } from "react";
import { NavLink } from "react-router-dom";
import { useAuth } from "../hooks/useAuth";
import { Badge, Icon } from "./ui";

const NAV_GROUPS: Array<{ label: string; items: Array<{ to: string; label: string }> }> = [
  {
    label: "Command",
    items: [
      { to: "/", label: "Executive overview" },
      { to: "/events", label: "Live security events" },
      { to: "/risk", label: "Risk overview" },
    ],
  },
  {
    label: "Detection modules",
    items: [
      { to: "/phishing", label: "Phishing intelligence" },
      { to: "/transactions", label: "Transactions" },
      { to: "/identity", label: "Identity & access" },
      { to: "/integrity", label: "Application integrity" },
      { to: "/api-security", label: "API security" },
      { to: "/network", label: "Network" },
      { to: "/endpoint", label: "Endpoint" },
      { to: "/intelligence", label: "Threat intelligence" },
      { to: "/inspector", label: "Artifact inspector" },
    ],
  },
  {
    label: "Operations",
    items: [
      { to: "/incidents", label: "Incident management" },
      { to: "/audit", label: "Audit records" },
      { to: "/recovery", label: "Recovery readiness" },
      { to: "/admin", label: "Administration" },
    ],
  },
];

export function Layout({ children }: { children: React.ReactNode }) {
  const { user, logout } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);

  return (
    <div className="shell">
      {menuOpen && <div className="sidebar-backdrop" onClick={() => setMenuOpen(false)} />}
      <aside className={`sidebar ${menuOpen ? "open" : ""}`}>
        <div className="brand">
          <div className="brand-mark">DB</div>
          <div>
            <strong>DEFAULT BANK</strong>
            <span>Security Operations</span>
          </div>
        </div>
        <nav>
          {NAV_GROUPS.map((group) => (
            <div className="nav-group" key={group.label}>
              <span className="nav-group-label">{group.label}</span>
              {group.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  end={item.to === "/"}
                  className={({ isActive }) => `nav-link ${isActive ? "active" : ""}`}
                  onClick={() => setMenuOpen(false)}
                >
                  {item.label}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <span className="small muted">Defensive research build. No live financial systems.</span>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <button className="btn btn-ghost btn-sm menu-toggle" onClick={() => setMenuOpen((open) => !open)}>
            ☰ Menu
          </button>
          <div className="topbar-title">
            <span className="muted small">Security Operations Console</span>
          </div>
          <div className="topbar-user">
            <div className="user-meta">
              <strong>{user?.email}</strong>
              <Badge value={user?.role ?? "viewer"} />
            </div>
            <button className="btn btn-ghost btn-sm" onClick={() => void logout()}>
              Log out
            </button>
          </div>
        </header>
        <main className="content">{children}</main>
      </div>

      <nav className="bottom-nav" aria-label="Quick navigation">
        <NavLink
          to="/"
          end
          className={({ isActive }) => `bottom-nav-item ${isActive ? "active" : ""}`}
          onClick={() => setMenuOpen(false)}
        >
          <span className="bottom-nav-icon"><Icon name="home" /></span>
          <span>Home</span>
        </NavLink>
        <NavLink
          to="/events"
          className={({ isActive }) => `bottom-nav-item ${isActive ? "active" : ""}`}
          onClick={() => setMenuOpen(false)}
        >
          <span className="bottom-nav-icon"><Icon name="events" /></span>
          <span>Events</span>
        </NavLink>
        <NavLink
          to="/risk"
          className={({ isActive }) => `bottom-nav-item ${isActive ? "active" : ""}`}
          onClick={() => setMenuOpen(false)}
        >
          <span className="bottom-nav-icon"><Icon name="risk" /></span>
          <span>Risk</span>
        </NavLink>
        <NavLink
          to="/incidents"
          className={({ isActive }) => `bottom-nav-item ${isActive ? "active" : ""}`}
          onClick={() => setMenuOpen(false)}
        >
          <span className="bottom-nav-icon"><Icon name="incidents" /></span>
          <span>Incidents</span>
        </NavLink>
        <button
          type="button"
          className={`bottom-nav-item ${menuOpen ? "active" : ""}`}
          onClick={() => setMenuOpen((open) => !open)}
        >
          <span className="bottom-nav-icon"><Icon name="menu" /></span>
          <span>Menu</span>
        </button>
      </nav>
    </div>
  );
}
