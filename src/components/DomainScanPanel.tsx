"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

interface DomainScanPanelProps {
  domainId: string;
}

export function DomainScanPanel({ domainId }: DomainScanPanelProps) {
  const router = useRouter();
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleRunScan() {
    setScanning(true);
    setError(null);

    try {
      const response = await fetch(`/api/domains/${domainId}/scan`, {
        method: "POST",
      });
      const data = (await response.json()) as {
        scanId?: string;
        error?: string;
      };

      if (!response.ok || !data.scanId) {
        setError(data.error ?? "Scanner is unavailable, try again later");
        setScanning(false);
        return;
      }

      router.push(`/scans/${data.scanId}`);
    } catch {
      setError("Scanner is unavailable, try again later");
      setScanning(false);
    }
  }

  return (
    <div className="rounded border border-gray-200 bg-white p-6 shadow-xs">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-semibold text-gray-900">
            Security scan
          </h2>
          <p className="mt-1 text-sm text-gray-600">
            Run passive checks on TLS, headers, email authentication, cookies,
            and exposed files.
          </p>
        </div>
        <button
          type="button"
          onClick={handleRunScan}
          disabled={scanning}
          className="rounded bg-blue-900 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 disabled:opacity-50"
        >
          {scanning ? "Scanning, this can take up to a minute" : "Run scan"}
        </button>
      </div>

      {error && (
        <div
          role="alert"
          className="mt-4 rounded border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700"
        >
          {error}
        </div>
      )}
    </div>
  );
}
