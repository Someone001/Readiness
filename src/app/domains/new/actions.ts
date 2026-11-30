"use server";

import { redirect } from "next/navigation";
import { createClient } from "@/lib/supabase/server";
import { hostnameSchema } from "@/lib/validation/domain";

export interface AddDomainState {
  error: string | null;
}

export async function addDomainAction(
  _prevState: AddDomainState,
  formData: FormData
): Promise<AddDomainState> {
  const rawHostname = formData.get("hostname");
  const parsed = hostnameSchema.safeParse(
    typeof rawHostname === "string" ? rawHostname : ""
  );

  if (!parsed.success) {
    return {
      error: parsed.error.issues[0]?.message ?? "Enter a valid domain name.",
    };
  }

  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();

  if (!user) {
    redirect("/login");
  }

  const { data, error } = await supabase
    .from("domains")
    .insert({
      user_id: user.id,
      hostname: parsed.data,
    })
    .select("id")
    .single();

  if (error) {
    if (error.code === "23505") {
      return { error: "This domain is already in your account." };
    }
    return { error: "Unable to add domain. Please try again." };
  }

  redirect(`/domains/${data.id}`);
}
