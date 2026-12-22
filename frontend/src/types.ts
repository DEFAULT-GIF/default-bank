export interface ApiUser {
  id: string;
  email: string;
  full_name: string;
  role: "admin" | "analyst" | "auditor" | "viewer" | "org_admin" | "org_analyst" | "org_viewer";
  organization_id?: string | null;
  is_active: boolean;
  mfa_enabled: boolean;
  mfa_enrollment_required?: boolean;
  last_login_at?: string | null;
  created_at?: string | null;
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  contact_email: string;
  status: string;
  notes: string;
  created_at?: string | null;
  updated_at?: string | null;
  approved_at?: string | null;
  approved_by?: string | null;
  user_count?: number;
}

export interface OrgApp {
  id: string;
  organization_id: string;
  name: string;
  slug: string;
  description: string;
  embed_url: string;
  is_active: boolean;
  has_bundle: boolean;
  bundle_sha256: string;
  bundle_size_bytes: number;
  bundle_file_count: number;
  bundle_uploaded_by: string;
  bundle_uploaded_at?: string | null;
  bundle_status: "" | "pending" | "approved" | "rejected";
  bundle_approved_by: string;
  bundle_approved_at?: string | null;
  bundle_review_note: string;
  bundle_scan_summary?: {
    scanner?: string;
    status?: string;
    scanned_files?: number;
    blocking_count?: number;
    warning_count?: number;
    finding_count?: number;
    findings?: Array<{ rule: string; severity: string; file: string; detail: string }>;
  };
  is_demo: boolean;
  created_by: string;
  created_at?: string | null;
  updated_at?: string | null;
}

export interface SecurityEvent {
  id: string;
  event_id: string;
  timestamp: string | null;
  received_at: string | null;
  source_module: string;
  category: string;
  severity: string;
  entity_id: string;
  title: string;
  description: string;
  metadata: Record<string, any>;
  rule_id: string | null;
  risk_score: number;
  confidence: number;
  investigation_status: string;
  is_synthetic: boolean;
  detection_factors: Factor[];
  created_by: string;
}

export interface FactorDetail {
  factor: string;
  weight: number;
  detail: string;
}

export interface Factor {
  rule_id: string;
  title: string;
  description: string;
  base_score: number;
  weight: number;
  score: number;
  confidence: number;
  factors: FactorDetail[];
}

export interface Assessment {
  id: string;
  event_id: string;
  score: number;
  level: string;
  confidence: number;
  factors: Factor[];
  rule_ids: string[];
  is_false_positive?: boolean | null;
  feedback_note?: string;
  feedback_by?: string | null;
  created_at?: string | null;
}

export interface IncidentAction {
  id: string;
  incident_id: string;
  action_type: string;
  description: string;
  status: string;
  requested_by: string;
  approved_by?: string | null;
  decision_note?: string;
  created_at?: string | null;
  decided_at?: string | null;
  executed_at?: string | null;
}

export interface Incident {
  id: string;
  incident_number: string;
  title: string;
  description: string;
  classification: string;
  severity: string;
  status: string;
  assigned_to?: string | null;
  entity_id: string;
  risk_score: number;
  created_at?: string | null;
  updated_at?: string | null;
  closed_at?: string | null;
  event_ids: string[];
  recommendations: string[];
  evidence: Array<Record<string, any>>;
  actions: IncidentAction[];
  events?: SecurityEvent[];
}

export interface Paged<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
  pages: number;
}

export interface TimelineBucket {
  hour: string;
  count: number;
}

export interface ModuleSummary {
  module: string;
  total: number;
  last_24h: number;
  flagged: number;
  synthetic: number;
  real: number;
  avg_risk_score: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
  by_status: Record<string, number>;
  top_rules: Array<{ rule_id: string; count: number; max_risk: number }>;
  top_entities: Array<{ entity_id: string; max_risk: number; events: number }>;
  timeline: TimelineBucket[];
  latest_events: Array<Record<string, any>>;
}

export interface Device {
  id: string;
  device_id: string;
  entity_id: string;
  hostname: string;
  os_name: string;
  trusted: boolean;
  notes: string;
  registered_at: string;
  last_seen_at: string;
}

export interface Indicator {
  id: string;
  indicator_type: string;
  value: string;
  source: string;
  confidence: number;
  description: string;
  tags: string[];
  status: string;
  created_at: string;
  last_seen_at?: string | null;
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  actor: string;
  actor_role: string;
  action: string;
  resource_type: string;
  resource_id: string;
  details: Record<string, any>;
  ip_address: string;
  prev_hash: string;
  entry_hash: string;
}

export interface BackupRecord {
  id: string;
  label: string;
  filename: string;
  status: string;
  size_bytes: number;
  sha256: string;
  notes: string;
  created_by: string;
  started_at: string;
  completed_at?: string | null;
  restore_tested_at?: string | null;
  restore_result: string;
}

export interface DrTestRecord {
  id: string;
  test_name: string;
  result: string;
  rto_minutes: number;
  notes: string;
  performed_by: string;
  performed_at: string;
}
