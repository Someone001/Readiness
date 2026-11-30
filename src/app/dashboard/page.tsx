import Link from "next/link";
import { redirect } from "next/navigation";
import { AppHeader } from "@/components/AppHeader";
import { createClient } from "@/lib/supabase/server";
import type { Domain, Scan } from "@/types/domain";

function formatDate(iso: string): string {
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
  }).format(new Date(iso));
}

export default async function DashboardPage() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    redirect("/login");
  }

  const [{ data: domains, error }, { data: scans }] = await Promise.all([
    supabase
      .from("domains")
      .select("id, user_id, hostname, verify_token, verified, created_at")
      .eq("user_id", user.id)
      .order("created_at", { ascending: false }),
    supabase
      .from("scans")
      .select(
        "id, domain_id, status, score, started_at, domains!inner(user_id)"
      )
      .eq("domains.user_id", user.id)
      .order("started_at", { ascending: false }),
  ]);

  const domainList: Domain[] = domains ?? [];
  const latestScanByDomain = new Map<string, Scan>();
  for (const scan of (scans ?? []) as unknown as Scan[]) {
    if (!latestScanByDomain.has(scan.domain_id)) {
      latestScanByDomain.set(scan.domain_id, scan);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50">
      <AppHeader />
      <main className="mx-auto max-w-4xl px-4 py-8 sm:px-6">
        <div className="mb-6 flex flex-wrap items-center justify-between gap-4">
          <h1 className="text-xl font-semibold text-gray-900">Domains</h1>
          <Link
            href="/domains/new"
            className="rounded bg-blue-900 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800"
          >
            Add domain
          </Link>
        </div>

        {error ? (
          <div
            role="alert"
            className="rounded border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-700"
          >
            Unable to load domains. Try refreshing the page.
          </div>
        ) : domainList.length === 0 ? (
          <div className="rounded border border-gray-200 bg-white p-8 text-center shadow-xs">
            <p className="text-sm text-gray-600">No domains added yet.</p>
            <Link
              href="/domains/new"
              className="mt-4 inline-block rounded bg-blue-900 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800"
            >
              Add domain
            </Link>
          </div>
        ) : (
          <div className="overflow-x-auto rounded border border-gray-200 bg-white shadow-xs">
            <table className="w-full border-collapse text-left text-sm">
              <thead>
                <tr className="border-b border-gray-200 bg-gray-50 text-xs font-medium uppercase tracking-wider text-gray-500">
                  <th className="px-4 py-3">Hostname</th>
                  <th className="px-4 py-3">Status</th>
                  <th className="px-4 py-3">Last score</th>
                  <th className="px-4 py-3">Last scan</th>
                  <th className="px-4 py-3">Added</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-gray-200">
                {domainList.map((domain) => {
                  const lastScan = latestScanByDomain.get(domain.id);
                  return (
                    <tr key={domain.id} className="hover:bg-gray-50">
                      <td className="px-4 py-3 font-medium text-gray-900">
                        <Link
                          href={`/domains/${domain.id}`}
                          className="text-blue-900 hover:underline"
                        >
                          {domain.hostname}
                        </Link>
                      </td>
                      <td className="px-4 py-3">
                        {domain.verified ? (
                          <span className="inline-block rounded border border-emerald-200 bg-emerald-50 px-2 py-0.5 text-xs font-medium text-emerald-800">
                            Verified
                          </span>
                        ) : (
                          <span className="inline-block rounded border border-gray-200 bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700">
                            Not verified
                          </span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-gray-900">
                        {lastScan && lastScan.score !== null ? (
                          <Link
                            href={`/scans/${lastScan.id}`}
                            className="text-blue-900 hover:underline"
                          >
                            {lastScan.score} / 100
                          </Link>
                        ) : (
                          <span className="text-gray-400">—</span>
                        )}
                      </td>
                      <td className="px-4 py-3 text-gray-600">
                        {lastScan ? formatDate(lastScan.started_at) : "—"}
                      </td>
                      <td className="px-4 py-3 text-gray-600">
                        {formatDate(domain.created_at)}
                      </td>
                      <td className="px-4 py-3 text-right">
                        <Link
                          href={`/domains/${domain.id}`}
                          className="font-medium text-blue-900 hover:underline"
                        >
                          Scan
                        </Link>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </main>
    </div>
  );
}
