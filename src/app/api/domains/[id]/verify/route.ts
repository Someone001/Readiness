import { resolveTxt } from "node:dns/promises";
import { NextResponse } from "next/server";
import { createClient } from "@/lib/supabase/server";

const uuidRegex =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const NOT_FOUND_MESSAGE =
  "record not found yet, DNS can take up to an hour to update";

export async function POST(
  _request: Request,
  context: { params: Promise<{ id: string }> }
) {
  const { id } = await context.params;

  if (!uuidRegex.test(id)) {
    return NextResponse.json(
      { verified: false, message: "Domain not found." },
      { status: 404 }
    );
  }

  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    return NextResponse.json(
      { verified: false, message: "Authentication required." },
      { status: 401 }
    );
  }

  const { data: domain, error: fetchError } = await supabase
    .from("domains")
    .select("id, user_id, hostname, verify_token, verified")
    .eq("id", id)
    .eq("user_id", user.id)
    .single();

  if (fetchError || !domain) {
    return NextResponse.json(
      { verified: false, message: "Domain not found." },
      { status: 404 }
    );
  }

  if (domain.verified) {
    return NextResponse.json({
      verified: true,
      message: "Domain ownership is verified.",
    });
  }

  const expectedRecord = `readiness-verify=${domain.verify_token}`;
  let matched = false;

  try {
    const records = await resolveTxt(domain.hostname);
    matched = records.some((chunks) => chunks.join("").trim() === expectedRecord);
  } catch {
    return NextResponse.json({
      verified: false,
      message: NOT_FOUND_MESSAGE,
    });
  }

  if (!matched) {
    return NextResponse.json({
      verified: false,
      message: NOT_FOUND_MESSAGE,
    });
  }

  const { error: updateError } = await supabase
    .from("domains")
    .update({ verified: true })
    .eq("id", domain.id)
    .eq("user_id", user.id);

  if (updateError) {
    return NextResponse.json(
      { verified: false, message: "Unable to save verification status." },
      { status: 500 }
    );
  }

  return NextResponse.json({
    verified: true,
    message: "Domain ownership verified.",
  });
}
