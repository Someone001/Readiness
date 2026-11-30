export interface Domain {
  id: string;
  user_id: string;
  hostname: string;
  verify_token: string;
  verified: boolean;
  created_at: string;
}

export type ScanStatus = "running" | "done" | "failed";

export interface Scan {
  id: string;
  domain_id: string;
  status: ScanStatus;
  score: number | null;
  started_at: string;
  finished_at: string | null;
}

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "pass";

export interface Finding {
  id: string;
  scan_id: string;
  check_id: string;
  severity: FindingSeverity;
  title: string;
  detail: string;
  fix: string;
}
