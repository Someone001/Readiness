import { NextResponse } from "next/server";
import { z } from "zod";
import { createClient } from "@/lib/supabase/server";

export const maxDuration = 60;

const uuidSchema = z.string().uuid();

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;
  const parsedId = uuidSchema.safeParse(id);
  if (!parsedId.success) {
    return NextResponse.json({ error: "Domain not found." }, { status: 404 });
  }

  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    return NextResponse.json(
      { error: "Authentication required." },
      { status: 401 }
    );
  }

  const { data: domain, error: domainError } = await supabase
    .from("domains")
    .select("id, user_id, verified")
    .eq("id", parsedId.data)
    .eq("user_id", user.id)
    .single();

  if (domainError || !domain) {
    return NextResponse.json({ error: "Domain not found." }, { status: 404 });
  }

  if (domain.verified !== true) {
    return NextResponse.json({ error: "Domain not verified" }, { status: 403 });
  }

  const workerUrl = process.env.WORKER_URL?.trim();
  const workerSecret = process.env.WORKER_SECRET?.trim();

  if (!workerUrl || !workerSecret) {
    return NextResponse.json(
      { error: "Scanner is unavailable, try again later" },
      { status: 503 }
    );
  }

  const targetUrl = `${workerUrl.replace(/\/+$/, "")}/scan`;

  let workerResponse: Response;
  try {
    workerResponse = await fetch(targetUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Worker-Secret": workerSecret,
      },
      body: JSON.stringify({ domain_id: domain.id }),
      signal: AbortSignal.timeout(60_000),
    });
  } catch {
    return NextResponse.json(
      { error: "Scanner is unavailable, try again later" },
      { status: 503 }
    );
  }

  if (workerResponse.status === 429) {
    return NextResponse.json(
      { error: "A scan ran in the last 5 minutes, try again shortly" },
      { status: 429 }
    );
  }

  if (workerResponse.status === 403) {
    return NextResponse.json({ error: "Domain not verified" }, { status: 403 });
  }

  if (!workerResponse.ok) {
    return NextResponse.json(
      { error: "Scanner is unavailable, try again later" },
      { status: 502 }
    );
  }

  try {
    const body = (await workerResponse.json()) as { scan_id?: string };
    if (!body.scan_id) {
      return NextResponse.json(
        { error: "Scanner is unavailable, try again later" },
        { status: 502 }
      );
    }
    return NextResponse.json({ scanId: body.scan_id });
  } catch {
    return NextResponse.json(
      { error: "Scanner is unavailable, try again later" },
      { status: 502 }
    );
  }
}
