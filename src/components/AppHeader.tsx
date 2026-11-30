import Link from "next/link";
import { SignOutButton } from "@/components/SignOutButton";

export function AppHeader() {
  return (
    <header className="border-b border-gray-200 bg-white print:hidden">
      <div className="mx-auto flex max-w-4xl items-center justify-between px-4 py-4 sm:px-6">
        <Link
          href="/dashboard"
          className="text-base font-semibold tracking-tight text-gray-900"
        >
          Readiness
        </Link>
        <SignOutButton />
      </div>
    </header>
  );
}
