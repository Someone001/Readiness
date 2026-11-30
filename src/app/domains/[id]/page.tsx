import Link from "next/link";
import { notFound, redirect } from "next/navigation";
import { z } from "zod";
import { AppHeader } from "@/components/AppHeader";
import { DomainScanPanel } from "@/components/DomainScanPanel";
import { DomainVerification } from "@/components/DomainVerification";
import { createClient } from "@/lib/supabase/server";
import type { Domain, Scan } from "@/types/domain";

const uuidSchema = z.string().uuid();

function formatDateTime(iso: string): string {
  return new Intl.DateTimeFormat("en-US", {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "numeric",
    minute: "2-digit",
  }).format(new Date(iso));
}

export default async function DomainDetailPage({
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

  const { data: domain, error } = await supabase
    .from("domains")
    .select("id, user_id, hostname, verify_token, verified, created_at")
    .eq("id", id)
    .eq("user_id", user.id)
    .single();

  if (error || !domain) {
    notFound();
  }

  const typedDomain = domain as Domain;

  let scansList: Scan[] = [];
  if (typedDomain.verified) {
    const { data: scans } = await supabase
      .from("scans")
      .select(
        "id, domain_id, status, score, started_at, finished_at, domains!inner(user_id)"
      )
      .eq("domain_id", typedDomain.id)
      .eq("domains.user_id", user.id)
      .order("started_at", { ascending: false });

    scansList = (scans ?? []) as unknown as Scan[];
  }

  return (
    <div className="min-h-screen bg-slate-50">
      <AppHeader />
      <main className="mx-auto max-w-3xl px-4 py-8 sm:px-6">
        <div className="mb-4">
          <Link
            href="/dashboard"
            className="text-sm font-medium text-gray-600 hover:text-gray-900"
          >
            Back to domains
          </Link>
        </div>

        <div className="mb-6 flex flex-wrap items-center justify-between gap-3">
          <h1 className="break-all text-xl font-semibold text-gray-900">
            {typedDomain.hostname}
          </h1>
          {typedDomain.verified ? (
            <span className="inline-block rounded border border-emerald-200 bg-emerald-50 px-2.5 py-1 text-xs font-medium text-emerald-800">
              Verified
            </span>
          ) : (
            <span className="inline-block rounded border border-gray-200 bg-gray-100 px-2.5 py-1 text-xs font-medium text-gray-700">
              Not verified
            </span>
          )}
        </div>

        {typedDomain.verified ? (
          <div className="space-y-6">
            <DomainScanPanel domainId={typedDomain.id} />

            <section className="rounded border border-gray-200 bg-white shadow-xs">
              <div className="border-b border-gray-200 px-6 py-4">
                <h2 className="text-base font-semibold text-gray-900">
                  Scan history
                </h2>
              </div>

              {scansList.length === 0 ? (
                <div className="px-6 py-6 text-sm text-gray-600">
                  No scans run yet.
                </div>
              ) : (
                <div className="overflow-x-auto">
                  <table className="w-full border-collapse text-left text-sm">
                    <thead>
                      <tr className="border-b border-gray-200 bg-gray-50 text-xs font-medium uppercase tracking-wider text-gray-500">
                        <th className="px-6 py-3">Date</th>
                        <th className="px-6 py-3">Score</th>
                        <th className="px-6 py-3">Status</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-gray-200">
                      {scansList.map((scan) => (
                        <tr key={scan.id} className="hover:bg-gray-50">
                          <td className="px-6 py-3">
                            <Link
                              href={`/scans/${scan.id}`}
                              className="font-medium text-blue-900 hover:underline"
                            >
                              {formatDateTime(scan.started_at)}
                            </Link>
                          </td>
                          <td className="px-6 py-3 text-gray-900">
                            {scan.score !== null ? `${scan.score} / 100` : "—"}
                          </td>
                          <td className="px-6 py-3">
                            <span className="capitalize text-gray-700">
                              {scan.status}
                            </span>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </div>
        ) : (
          <DomainVerification
            domainId={typedDomain.id}
            verifyToken={typedDomain.verify_token}
            initialVerified={typedDomain.verified}
          />
        )}
      </main>
    </div>
  );
}
