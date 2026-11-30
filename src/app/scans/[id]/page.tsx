import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { z } from "zod";
import { AppHeader } from "@/components/AppHeader";
import { CopyFixButton } from "@/components/CopyFixButton";
import { PrintButton } from "@/components/PrintButton";
import { createClient } from "@/lib/supabase/server";
import type { Finding, FindingSeverity, ScanStatus } from "@/types/domain";

const uuidSchema = z.string().uuid();

interface ScanWithDomain {
  id: string;
  domain_id: string;
  status: ScanStatus;
  score: number | null;
  started_at: string;
  finished_at: string | null;
  domains: {
    id: string;
    hostname: string;
    user_id: string;
  };
}

const ISSUE_SEVERITIES: Exclude<FindingSeverity, "pass">[] = [
  "critical",
  "high",
  "medium",
  "low",
];

const SEVERITY_META: Record<
  Exclude<FindingSeverity, "pass">,
  { label: string; badgeClass: string; borderClass: string }
> = {
  critical: {
    label: "Critical",
    badgeClass: "border-red-300 bg-red-50 text-red-800",
    borderClass: "border-red-200",
  },
  high: {
    label: "High",
    badgeClass: "border-orange-300 bg-orange-50 text-orange-800",
    borderClass: "border-orange-200",
  },
  medium: {
    label: "Medium",
    badgeClass: "border-amber-300 bg-amber-50 text-amber-800",
    borderClass: "border-amber-200",
  },
  low: {
    label: "Low",
    badgeClass: "border-gray-300 bg-gray-100 text-gray-700",
    borderClass: "border-gray-200",
  },
};

function formatDateTime(iso: string): string {
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(new Date(iso));
}

function getScoreMeta(score: number): { label: string; barClass: string } {
  if (score >= 90) {
    return { label: "Good", barClass: "bg-blue-900" };
  }
  if (score >= 70) {
    return { label: "Fair", barClass: "bg-amber-600" };
  }
  if (score >= 50) {
    return { label: "Poor", barClass: "bg-orange-600" };
  }
  return { label: "Critical", barClass: "bg-red-700" };
}

export default async function ScanReportPage({
  params,
}: {
  params: Promise<{ id: string }>;
}) {
  const { id } = await params;

  if (!uuidSchema.safeParse(id).success) {
    notFound();
  }

  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    redirect("/login");
  }

  const { data: scanData, error: scanError } = await supabase
    .from("scans")
    .select(
      "id, domain_id, status, score, started_at, finished_at, domains!inner(id, hostname, user_id)"
    )
    .eq("id", id)
    .eq("domains.user_id", user.id)
    .single();

  if (scanError || !scanData) {
    notFound();
  }

  const scan = scanData as unknown as ScanWithDomain;
  const scanDate = scan.finished_at ?? scan.started_at;

  let findings: Finding[] = [];
  if (scan.status === "done") {
    const { data: findingsData } = await supabase
      .from("findings")
      .select(
        "id, scan_id, check_id, severity, title, detail, fix, scans!inner(domains!inner(user_id))"
      )
      .eq("scan_id", scan.id)
      .eq("scans.domains.user_id", user.id);

    findings = (findingsData ?? []) as unknown as Finding[];
  }

  const grouped = new Map<Exclude<FindingSeverity, "pass">, Finding[]>([
    ["critical", []],
    ["high", []],
    ["medium", []],
    ["low", []],
  ]);
  const passFindings: Finding[] = [];

  for (const finding of findings) {
    if (finding.severity === "pass") {
      passFindings.push(finding);
    } else {
      grouped.get(finding.severity)?.push(finding);
    }
  }

  const issueCount = ISSUE_SEVERITIES.reduce(
    (sum, sev) => sum + (grouped.get(sev)?.length ?? 0),
    0
  );

  const summaryParts = ISSUE_SEVERITIES.map((sev) => {
    const count = grouped.get(sev)?.length ?? 0;
    return count > 0 ? `${count} ${sev}` : null;
  }).filter((part): part is string => part !== null);

  const scoreValue = scan.score ?? 0;
  const scoreMeta = getScoreMeta(scoreValue);

  return (
    <div className="min-h-screen bg-slate-50 print:bg-white">
      <AppHeader />
      <main className="mx-auto max-w-3xl px-4 py-8 sm:px-6 print:max-w-none print:px-0 print:py-0">
        <div className="mb-4 print:hidden">
          <Link
            href={`/domains/${scan.domain_id}`}
            className="text-sm font-medium text-gray-600 hover:text-gray-900"
          >
            Back to {scan.domains.hostname}
          </Link>
        </div>

        <header className="mb-6 flex flex-wrap items-start justify-between gap-4 border-b border-gray-200 pb-4">
          <div>
            <h1 className="break-all text-xl font-semibold text-gray-900">
              {scan.domains.hostname}
            </h1>
            <div className="mt-1 flex flex-wrap items-center gap-3 text-sm text-gray-600">
              <span>{formatDateTime(scanDate)}</span>
              <span className="capitalize">Status: {scan.status}</span>
            </div>
          </div>
          {scan.status === "done" && <PrintButton />}
        </header>

        {scan.status === "failed" ? (
          <div className="rounded border border-red-200 bg-red-50 p-6 text-sm text-red-800">
            <p className="font-medium">This scan failed to complete.</p>
            <p className="mt-1">
              Return to the domain page to run a new scan.
            </p>
            <Link
              href={`/domains/${scan.domain_id}`}
              className="mt-4 inline-block rounded border border-red-300 bg-white px-3 py-1.5 text-sm font-medium text-red-800 hover:bg-red-50 print:hidden"
            >
              Back to domain
            </Link>
          </div>
        ) : scan.status === "running" ? (
          <div className="rounded border border-gray-200 bg-white p-6 text-sm text-gray-700 shadow-xs">
            <p>This scan is still running. Refresh in a moment.</p>
            <Link
              href={`/domains/${scan.domain_id}`}
              className="mt-4 inline-block font-medium text-blue-900 hover:underline print:hidden"
            >
              Back to domain
            </Link>
          </div>
        ) : (
          <div className="space-y-6">
            <section className="print-card rounded border border-gray-200 bg-white p-6 shadow-xs">
              <div className="flex flex-wrap items-baseline justify-between gap-4">
                <div className="flex items-baseline gap-2">
                  <span className="text-4xl font-semibold tracking-tight text-gray-900">
                    {scoreValue}
                  </span>
                  <span className="text-base text-gray-500">/ 100</span>
                </div>
                <span className="text-sm font-medium text-gray-700">
                  {scoreMeta.label}
                </span>
              </div>

              <div className="mt-3 h-2 w-full overflow-hidden rounded bg-gray-200">
                <div
                  className={`h-full ${scoreMeta.barClass}`}
                  style={{ width: `${Math.max(0, Math.min(100, scoreValue))}%` }}
                />
              </div>

              {issueCount > 0 && (
                <p className="mt-4 text-sm text-gray-600">
                  {summaryParts.join(", ")}
                </p>
              )}
            </section>

            {issueCount === 0 ? (
              <section className="print-card rounded border border-gray-200 bg-white p-6 text-sm text-gray-800 shadow-xs">
                No issues found in the checks we ran
              </section>
            ) : (
              <div className="space-y-6">
                {ISSUE_SEVERITIES.map((severity) => {
                  const items = grouped.get(severity) ?? [];
                  if (items.length === 0) {
                    return null;
                  }
                  const meta = SEVERITY_META[severity];

                  return (
                    <section key={severity} className="space-y-3">
                      <h2 className="text-sm font-semibold uppercase tracking-wider text-gray-700">
                        {meta.label} ({items.length})
                      </h2>
                      <div className="space-y-3">
                        {items.map((finding) => (
                          <article
                            key={finding.id}
                            className={`print-card rounded border ${meta.borderClass} bg-white p-5 shadow-xs`}
                          >
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <h3 className="text-base font-semibold text-gray-900">
                                {finding.title}
                              </h3>
                              <span
                                className={`inline-block rounded border px-2 py-0.5 text-xs font-medium ${meta.badgeClass}`}
                              >
                                {meta.label}
                              </span>
                            </div>

                            <p className="mt-2 text-sm text-gray-700">
                              {finding.detail}
                            </p>

                            <div className="mt-4">
                              <div className="mb-1.5 flex items-center justify-between">
                                <span className="text-xs font-medium uppercase tracking-wider text-gray-500">
                                  How to fix
                                </span>
                                <CopyFixButton text={finding.fix} />
                              </div>
                              <pre className="overflow-x-auto whitespace-pre-wrap rounded border border-gray-200 bg-gray-50 p-3 font-mono text-xs text-gray-800">
                                {finding.fix}
                              </pre>
                            </div>
                          </article>
                        ))}
                      </div>
                    </section>
                  );
                })}
              </div>
            )}

            {passFindings.length > 0 && (
              <details className="print-card rounded border border-gray-200 bg-white shadow-xs">
                <summary className="cursor-pointer px-5 py-3 text-sm font-medium text-gray-800 hover:bg-gray-50">
                  Passed checks ({passFindings.length})
                </summary>
                <div className="divide-y divide-gray-200 border-t border-gray-200">
                  {passFindings.map((finding) => (
                    <div key={finding.id} className="px-5 py-3">
                      <div className="text-sm font-medium text-gray-900">
                        {finding.title}
                      </div>
                      <div className="mt-0.5 text-xs text-gray-600">
                        {finding.detail}
                      </div>
                    </div>
                  ))}
                </div>
              </details>
            )}

            <p className="border-t border-gray-200 pt-4 text-xs text-gray-500">
              This report covers passive external checks only. It is not a full
              security audit.
            </p>
          </div>
        )}
      </main>
    </div>
  );
}
