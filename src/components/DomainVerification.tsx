"use client";

import { useState } from "react";
import { useRouter } from "next/navigation";

interface DomainVerificationProps {
  domainId: string;
  verifyToken: string;
  initialVerified: boolean;
}

interface CopyRowProps {
  label: string;
  value: string;
}

function CopyRow({ label, value }: CopyRowProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable
    }
  }

  return (
    <div className="flex flex-col gap-2 border-b border-gray-200 py-3 last:border-b-0 sm:flex-row sm:items-center sm:justify-between">
      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium uppercase tracking-wider text-gray-500">
          {label}
        </div>
        <div className="mt-0.5 break-all font-mono text-sm text-gray-900">
          {value}
        </div>
      </div>
      <button
        type="button"
        onClick={handleCopy}
        className="self-start rounded border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 sm:self-center"
      >
        {copied ? "Copied" : "Copy"}
      </button>
    </div>
  );
}

export function DomainVerification({
  domainId,
  verifyToken,
  initialVerified,
}: DomainVerificationProps) {
  const router = useRouter();
  const [verified, setVerified] = useState(initialVerified);
  const [loading, setLoading] = useState(false);
  const [resultMessage, setResultMessage] = useState<string | null>(null);
  const [isError, setIsError] = useState(false);

  const txtValue = `readiness-verify=${verifyToken}`;

  async function handleVerify() {
    setLoading(true);
    setResultMessage(null);
    setIsError(false);

    try {
      const response = await fetch(`/api/domains/${domainId}/verify`, {
        method: "POST",
      });
      const data = (await response.json()) as {
        verified?: boolean;
        message?: string;
      };

      if (!response.ok) {
        setIsError(true);
        setResultMessage(data.message ?? "Verification check failed.");
        return;
      }

      const isNowVerified = Boolean(data.verified);
      setVerified(isNowVerified);
      setResultMessage(
        data.message ??
          (isNowVerified
            ? "Domain ownership verified."
            : "Record not found yet, DNS can take up to an hour to update.")
      );

      if (isNowVerified) {
        router.refresh();
      }
    } catch {
      setIsError(true);
      setResultMessage("Network error while checking DNS. Please try again.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded border border-gray-200 bg-white p-6 shadow-xs">
        <h2 className="text-base font-semibold text-gray-900">
          Add this TXT record to your domain&apos;s DNS
        </h2>

        <div className="mt-4 divide-y divide-gray-200 rounded border border-gray-200 bg-gray-50 px-4">
          <CopyRow label="Type" value="TXT" />
          <CopyRow label="Host" value="@" />
          <CopyRow label="Value" value={txtValue} />
        </div>

        <div className="mt-6 flex flex-wrap items-center gap-4">
          <button
            type="button"
            onClick={handleVerify}
            disabled={loading || verified}
            className="rounded bg-blue-900 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 disabled:opacity-50"
          >
            {loading
              ? "Checking DNS..."
              : verified
                ? "Verified"
                : "Verify ownership"}
          </button>
        </div>

        {resultMessage && (
          <div
            role={isError ? "alert" : "status"}
            className={`mt-4 rounded border px-3 py-2 text-sm ${
              verified
                ? "border-emerald-200 bg-emerald-50 text-emerald-800"
                : isError
                  ? "border-red-200 bg-red-50 text-red-700"
                  : "border-gray-200 bg-gray-50 text-gray-700"
            }`}
          >
            {resultMessage}
          </div>
        )}
      </div>
    </div>
  );
}
