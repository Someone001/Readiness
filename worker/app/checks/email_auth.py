import dns.exception
import dns.resolver
from app.models import Finding


def _resolve_txt_records(name: str) -> list[str]:
    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=5.0)
        records: list[str] = []
        for rdata in answers:
            # rdata.strings is a tuple of bytes chunks
            joined = b"".join(rdata.strings).decode("utf-8", errors="replace")
            records.append(joined)
        return records
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException):
        return []


def check_email_auth(hostname: str) -> list[Finding]:
    findings: list[Finding] = []

    # 1. SPF check
    txt_records = _resolve_txt_records(hostname)
    spf_records = [r for r in txt_records if r.lower().startswith("v=spf1")]

    if not spf_records:
        findings.append(
            Finding(
                check_id="email_spf",
                severity="medium",
                title="Missing SPF record",
                detail=f"No TXT record starting with v=spf1 was found for {hostname}.",
                fix=f'Add a TXT record at @ ({hostname}) with value: "v=spf1 -all" (or include your mail provider, e.g. "v=spf1 include:_spf.google.com ~all").',
            )
        )
    else:
        spf = spf_records[0]
        tokens = spf.lower().split()
        if tokens and tokens[-1] == "+all" or "+all" in tokens:
            findings.append(
                Finding(
                    check_id="email_spf",
                    severity="critical",
                    title="SPF record allows any sender (+all)",
                    detail=f"The SPF record for {hostname} ends with +all, allowing anyone to send email as your domain.",
                    fix=f'Update the TXT record at @ ({hostname}) to replace +all with -all or ~all, e.g.: "v=spf1 -all".',
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="email_spf",
                    severity="pass",
                    title="SPF record is configured",
                    detail=f"Found SPF record: {spf}",
                    fix="No action needed.",
                )
            )

    # 2. DMARC check
    dmarc_host = f"_dmarc.{hostname}"
    dmarc_records = [
        r for r in _resolve_txt_records(dmarc_host) if r.lower().startswith("v=dmarc1")
    ]

    if not dmarc_records:
        findings.append(
            Finding(
                check_id="email_dmarc",
                severity="medium",
                title="Missing DMARC record",
                detail=f"No DMARC TXT record was found at {dmarc_host}.",
                fix=f'Add a TXT record at _dmarc ({dmarc_host}) with value: "v=DMARC1; p=quarantine; rua=mailto:dmarc@{hostname}".',
            )
        )
    else:
        dmarc = dmarc_records[0]
        lower_dmarc = dmarc.lower().replace(" ", "")
        if "p=none" in lower_dmarc:
            findings.append(
                Finding(
                    check_id="email_dmarc",
                    severity="medium",
                    title="DMARC policy is set to none",
                    detail=f"The DMARC record at {dmarc_host} uses p=none, which monitors without blocking spoofed email.",
                    fix=f'Update the TXT record at _dmarc ({dmarc_host}) to enforce quarantine or reject, e.g.: "v=DMARC1; p=quarantine; rua=mailto:dmarc@{hostname}".',
                )
            )
        else:
            findings.append(
                Finding(
                    check_id="email_dmarc",
                    severity="pass",
                    title="DMARC record is enforced",
                    detail=f"Found DMARC record: {dmarc}",
                    fix="No action needed.",
                )
            )

    return findings
