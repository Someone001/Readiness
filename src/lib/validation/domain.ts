import { z } from "zod";

function normalizeHostname(raw: string): string {
  let value = raw.trim().toLowerCase();
  value = value.replace(/^https?:\/\//i, "");

  const slashIndex = value.indexOf("/");
  if (slashIndex !== -1) {
    value = value.slice(0, slashIndex);
  }
  const queryIndex = value.indexOf("?");
  if (queryIndex !== -1) {
    value = value.slice(0, queryIndex);
  }
  const hashIndex = value.indexOf("#");
  if (hashIndex !== -1) {
    value = value.slice(0, hashIndex);
  }

  value = value.replace(/\.$/, "");
  return value;
}

const ipv4Regex = /^\d{1,3}(\.\d{1,3}){3}$/;
const hostnameLabelRegex = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

export const hostnameSchema = z
  .string()
  .transform(normalizeHostname)
  .refine((val) => val.length > 0, {
    message: "Enter a domain name.",
  })
  .refine((val) => !/\s/.test(val), {
    message: "Domain name cannot contain spaces.",
  })
  .refine((val) => val.length <= 253, {
    message: "Domain name must be 253 characters or fewer.",
  })
  .refine((val) => val !== "localhost" && !val.endsWith(".localhost"), {
    message: "Localhost is not allowed.",
  })
  .refine((val) => !ipv4Regex.test(val) && !val.includes(":"), {
    message: "Enter a domain name, not an IP address.",
  })
  .refine((val) => val.includes("."), {
    message: "Domain name must include a top-level domain (e.g. example.com).",
  })
  .refine(
    (val) => {
      const labels = val.split(".");
      return labels.every((label) => hostnameLabelRegex.test(label));
    },
    {
      message: "Enter a valid domain name (e.g. example.com).",
    }
  );
