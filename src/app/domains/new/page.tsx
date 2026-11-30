"use client";

import { useActionState } from "react";
import Link from "next/link";
import { addDomainAction, type AddDomainState } from "./actions";

const initialState: AddDomainState = { error: null };

export default function NewDomainPage() {
  const [state, formAction, pending] = useActionState(
    addDomainAction,
    initialState
  );

  return (
    <div className="min-h-screen bg-slate-50">
      <header className="border-b border-gray-200 bg-white">
        <div className="mx-auto flex max-w-4xl items-center justify-between px-4 py-4 sm:px-6">
          <Link
            href="/dashboard"
            className="text-base font-semibold tracking-tight text-gray-900"
          >
            Readiness
          </Link>
          <Link
            href="/dashboard"
            className="text-sm font-medium text-gray-600 hover:text-gray-900"
          >
            Back to domains
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-lg px-4 py-8 sm:px-6">
        <div className="rounded border border-gray-200 bg-white p-6 shadow-xs">
          <h1 className="text-xl font-semibold text-gray-900">Add domain</h1>
          <p className="mt-1 text-sm text-gray-600">
            Enter the domain name you want to verify.
          </p>

          <form action={formAction} className="mt-6 space-y-4" noValidate>
            <div>
              <label
                htmlFor="hostname"
                className="block text-sm font-medium text-gray-700"
              >
                Hostname
              </label>
              <input
                id="hostname"
                name="hostname"
                type="text"
                autoComplete="off"
                autoCapitalize="none"
                spellCheck={false}
                required
                placeholder="example.com"
                className="mt-1 block w-full rounded border border-gray-300 bg-white px-3 py-2 text-sm text-gray-900 placeholder:text-gray-400 focus:border-blue-900 focus:outline-none"
              />
            </div>

            {state.error && (
              <div
                role="alert"
                className="rounded border border-red-200 bg-red-50 px-3 py-2 text-sm text-red-700"
              >
                {state.error}
              </div>
            )}

            <div className="flex items-center gap-3 pt-2">
              <button
                type="submit"
                disabled={pending}
                className="rounded bg-blue-900 px-4 py-2 text-sm font-medium text-white hover:bg-blue-800 disabled:opacity-50"
              >
                {pending ? "Adding..." : "Continue"}
              </button>
              <Link
                href="/dashboard"
                className="rounded border border-gray-300 bg-white px-4 py-2 text-sm font-medium text-gray-700 hover:bg-gray-50"
              >
                Cancel
              </Link>
            </div>
          </form>
        </div>
      </main>
    </div>
  );
}
