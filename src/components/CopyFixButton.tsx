"use client";

import { useState } from "react";

interface CopyFixButtonProps {
  text: string;
}

export function CopyFixButton({ text }: CopyFixButtonProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      // Clipboard API unavailable
    }
  }

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="rounded border border-gray-300 bg-white px-2.5 py-1 text-xs font-medium text-gray-700 hover:bg-gray-50 print:hidden"
    >
      {copied ? "Copied" : "Copy"}
    </button>
  );
}
