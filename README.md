# DNS Email Authentication Troubleshooting Workflow

A structured, evidence-based workflow for diagnosing and resolving **SPF, DKIM, and DMARC** configuration issues across any email platform — built from real technical support casework.

Email authentication failures are the single most common root cause of deliverability blocks, false spam filtering, and broken mail flow after a platform migration. This project turns that debugging from guesswork into a repeatable investigation process: from first customer contact to a customer-ready remediation summary, in one session.

---

## What this is (and isn't)

This is a **diagnostic runbook plus a reusable command toolkit** — not an automated application. It encodes the decision-making a support engineer goes through when a customer says "our mail is being blocked," with copy-paste `nslookup` commands at each step and parsing guides to interpret the output.

**Covers:** live DNS record lookup, SPF/DKIM/DMARC parsing, alignment-failure detection, severity ranking, and platform-specific guidance (AWS SES, SendGrid, Mailgun, generic SMTP).

**Out of scope (by design):** mail-server bounce logs, ISP reputation databases, and email-client rendering — these are flagged with explicit escalation paths rather than guessed at.

---

## The workflow at a glance

![DNS authentication troubleshooting workflow](dns_auth_troubleshooting_workflow.svg)

> If the diagram doesn't render above, [view it directly here](dns_auth_troubleshooting_workflow.svg).

The full workflow runs in seven phases:

1. **Discovery** — gather domain, DKIM selector, sending IPs, platform, and recent changes before running a single query
2. **Pre-check** — validate tooling and pick the right DNS resolver (public vs. split-horizon)
3. **Live lookups** — query SPF, DKIM, and DMARC directly, including DKIM selector auto-discovery when the selector is unknown
4. **Analysis** — rank findings by severity using a decision tree ("why is my mail blocked?")
5. **Remediation** — produce a customer-ready root-cause summary with prioritized next steps
6. **Escalation** — clear criteria for when an issue moves beyond DNS
7. **Follow-up** — a monitoring cadence through to safe `p=reject` enforcement

📄 **[Read the full workflow →](dns-auth-troubleshooting-workflow.md)**

---

## Why I built it

In day-to-day email-platform support, the same authentication problems recur, but the diagnosis is often ad-hoc and engineer-dependent. I built this to standardize the process — so the investigation is consistent, the evidence is captured, and the output is something a non-technical customer can actually act on. It reflects how I approach customer-facing technical work: methodical debugging, paired with translation of the findings into plain guidance.

---

## Quick reference

```bash
# SPF
nslookup -type=TXT example.com 8.8.8.8 | grep "v=spf1"

# DKIM (known selector)
nslookup -type=TXT selector1._domainkey.example.com 8.8.8.8

# DMARC
nslookup -type=TXT _dmarc.example.com 8.8.8.8
```

Standards referenced: SPF (RFC 7208), DKIM (RFC 6376), DMARC (RFC 7489).

---

## Author

Built by **Praniti (Niti) Giri** — Technical Support Engineer focused on API debugging, integrations, and customer-facing technical resolution.
