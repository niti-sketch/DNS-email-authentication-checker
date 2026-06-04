# DNS Email Authentication Troubleshooting Workflow

A structured project for diagnosing and resolving SPF, DKIM, and DMARC configuration issues across any email platform.

---

## Overview

Email authentication failures are the #1 root cause of deliverability blocks, false spam filtering, and post-migration issues. This workflow transforms DNS troubleshooting from guesswork into a repeatable, evidence-based investigation process.

**Expected outcome:** Root cause identified + actionable remediation steps + customer-ready guidance — in one session.

---

## Project Scope

### What This Covers
- ✅ Live DNS record lookup and validation
- ✅ SPF, DKIM, DMARC configuration analysis
- ✅ Alignment failure detection (DKIM/SPF vs From domain)
- ✅ Best-practice gap identification
- ✅ Platform-specific configuration guidance

### What This Doesn't Cover
- ❌ Email server logs (bounce codes, delivery delays)
- ❌ ISP reputation databases (Gmail Postmaster, Microsoft SNDS)
- ❌ Email client rendering issues

---

## Phase 1: Discovery & Context Gathering

### Goal
Gather enough information to run targeted DNS queries without false starts.

### Inputs Required

| Field | Source | Example | Notes |
|-------|--------|---------|-------|
| **Domain** | Customer / ticket metadata | `example.com`, `mail.company.co.uk` | Root domain for SPF/DMARC lookups |
| **DKIM Selector** | Provisioning docs / customer knowledge | `selector1`, `google`, `default`, `mail` | Often unknown; can be discovered |
| **Sending IPs** | Email platform config / DNS records | `192.0.2.1`, `2001:db8::1` | Required to validate SPF includes |
| **Email Platform** | Customer setup | SendGrid, AWS SES, Generic SMTP, etc. | Determines expected record syntax |
| **Subdomain** | If mail originates from subdomain | `campaigns.example.com` | May have separate DMARC policy |
| **Recent Changes** | Ticket description / customer notes | "Just migrated," "Added new IP," "Enforced DMARC" | Context for root cause |

### Discovery Questions to Ask

```
1. What domain is the mail being sent from? (From: header)
2. Do you know your DKIM selector? (If not, we'll discover it)
3. Has anything changed recently? (IP, provider, DMARC policy)
4. Which ISPs are blocking / filtering the mail? (Gmail, Outlook, Yahoo, etc.)
5. Are you migrating from another platform? (Yes → check alignment)
```

---

## Phase 2: Pre-Check Setup

### Goal
Validate environment and prepare for live DNS queries.

### Prerequisites

**System requirements:**
- `nslookup` installed (or equivalent: `dig`, `host`)
- Network access to public DNS (or internal resolver for private domains)

**Verification command:**
```bash
nslookup -version 2>&1 || echo "nslookup not available"
```

### DNS Resolver Selection

| Resolver | Use When | Command |
|----------|----------|---------|
| `8.8.8.8` (Google DNS) | Default, public domains | `nslookup <record> 8.8.8.8` |
| `1.1.1.1` (Cloudflare DNS) | Google DNS blocked / redundancy | `nslookup <record> 1.1.1.1` |
| Internal resolver | Split-horizon DNS / private domains | `nslookup <record> 10.x.x.x` |

**Default:** Always start with `8.8.8.8` unless customer has split-horizon DNS.

---

## Phase 3: Live Lookups

### Goal
Query DNS directly; capture raw records and anomalies.

### Lookup #1: SPF Record

**Command:**
```bash
DOMAIN="example.com"
DNS="8.8.8.8"
nslookup -type=TXT "$DOMAIN" "$DNS" 2>&1 | grep -i "v=spf1"
```

**Parsing Guide:**

| Pattern | Meaning | Status |
|---------|---------|--------|
| `v=spf1 ... -all` | Hard fail — reject mail that fails SPF | ✅ Secure |
| `v=spf1 ... ~all` | Soft fail — flag but don't reject | ⚠️ Monitor mode |
| `v=spf1 ... ?all` or `v=spf1 ... +all` | Accept/neutral — no enforcement | ❌ Permissive |
| `include:` | Delegate to another domain's SPF | Check included domain |
| `ip4:192.0.2.0/24` | Whitelist an IPv4 range | Validate IPs are authorized |
| `ip6:2001:db8::/32` | Whitelist an IPv6 range | Validate IPs are authorized |
| `a`, `mx` | Use A/MX records as senders | Confirm DNS entries exist |
| No record found | SPF not published | ❌ Missing |
| Multiple records | Invalid per RFC | ❌ Critical error |

**Red Flags:**

```
🚩 +all (permissive — allows anyone to send as your domain)
🚩 No SPF record (no sender authentication)
🚩 Multiple SPF records (DNS invalid, reject mail)
🚩 DNS lookup chain > 10 (SPF syntax error; mail rejected)
🚩 Missing provider include (e.g., if using AWS SES, missing "include:amazonses.com")
```

---

### Lookup #2: DKIM Record

**Challenge:** DKIM lives at `<SELECTOR>._domainkey.<DOMAIN>`, and the selector is often unknown.

#### Path A: Known Selector
```bash
DOMAIN="example.com"
SELECTOR="selector1"
DNS="8.8.8.8"
nslookup -type=TXT "${SELECTOR}._domainkey.${DOMAIN}" "$DNS" 2>&1
```

#### Path B: Unknown Selector (Auto-Discovery)
```bash
DOMAIN="example.com"
DNS="8.8.8.8"
SELECTORS="selector1 selector2 google s1 s2 k1 k2 mail default dkim smtp key"

for SEL in $SELECTORS; do
  RESULT=$(nslookup -type=TXT "${SEL}._domainkey.${DOMAIN}" "$DNS" 2>&1)
  if echo "$RESULT" | grep -q "v=DKIM1"; then
    echo "✅ Found: $SEL"
    echo "$RESULT" | grep "v=DKIM1"
  fi
done
```

**Parsing Guide:**

| Tag | Expected Value | Status |
|-----|---|---|
| `v=DKIM1` | Version string (required) | ✅ Valid |
| `k=rsa` | RSA key (standard) | ✅ Standard |
| `k=ed25519` | EdDSA key (modern) | ✅ Preferred |
| `p=<base64>` | Public key material (present) | ✅ Valid |
| `p=` (empty) | Key revoked / disabled | ❌ Broken |
| `t=s` | Strict subdomain signing | ⚠️ Blocks subdomain delegation |
| `h=sha256` | Hash algorithm | ✅ Standard |

**Red Flags:**

```
🚩 Empty p= tag (key revoked — no signing possible)
🚩 No record found for any selector (DKIM not published)
🚩 Very short key (< 1024 bits — weak, deprecated)
🚩 Multiple selectors found (may indicate rotation — check if old key should be revoked)
```

**Key Length Check (Rough Estimate from Base64):**
- Base64 `p=` value length ~172 chars = ~1024-bit key ✅
- Base64 `p=` value length ~350+ chars = ~2048-bit key ✅✅
- Base64 `p=` value length < 100 chars = weak / incomplete ⚠️

---

### Lookup #3: DMARC Record

**Command:**
```bash
DOMAIN="example.com"
DNS="8.8.8.8"
nslookup -type=TXT "_dmarc.${DOMAIN}" "$DNS" 2>&1
```

**Parsing Guide:**

| Tag | Purpose | Expected | Status |
|-----|---------|----------|--------|
| `v=DMARC1` | Version (required) | Always `DMARC1` | ✅ |
| `p=` | Policy for domain | `reject`, `quarantine`, `none` | See below |
| `sp=` | Subdomain policy | Defaults to `p=` if absent | Optional |
| `pct=` | Enforcement %  | `100` is best practice | ⚠️ If < 100 |
| `adkim=` | DKIM alignment | `r` (relaxed), `s` (strict) | See alignment check |
| `aspf=` | SPF alignment | `r` (relaxed), `s` (strict) | See alignment check |
| `rua=` | Aggregate reports | `mailto:...` email address | Should be present |
| `ruf=` | Forensic reports | `mailto:...` email address | Optional |
| `fo=` | Forensic options | `0`, `1`, `d`, `s` | Optional |

**Policy Interpretation:**

| Policy | Behavior | When to Use |
|--------|----------|------------|
| `p=reject` | ISPs reject misaligned mail | ✅ Production, after validation |
| `p=quarantine` | ISPs mark as spam | ✅ Transitional, safe |
| `p=none` | ISPs deliver; report results | ⚠️ Monitor-only mode |

**Red Flags:**

```
🚩 p=none (no enforcement — attackers can spoof)
🚩 pct=0 (no enforcement)
🚩 pct < 100 (partial enforcement — unpredictable behavior)
🚩 No rua= (blind to attacks, no visibility into failures)
🚩 No DMARC record (no protection; major spoofing/phishing risk)
🚩 adkim=s AND aspf=s (strict alignment can break if subdomains don't match From domain)
```

**DMARC Alignment Check (For Failures):**

If a customer reports mail rejection after enabling `p=reject`:

1. **DKIM Alignment:** Does the `d=` parameter in the DKIM signature match the From domain?
   - From: `user@company.com`
   - DKIM signed as: `d=company.com` → ✅ Aligned (relaxed mode)
   - DKIM signed as: `d=mail.company.com` → ⚠️ Subdomain; requires relaxed alignment

2. **SPF Alignment:** Does the Return-Path domain match the From domain?
   - From: `user@company.com`
   - Return-Path: `@company.com` → ✅ Aligned (relaxed mode)
   - Return-Path: `@bounce.company.com` → ⚠️ Subdomain; requires relaxed alignment

---

## Phase 4: Analysis & Root Cause Ranking

### Goal
Synthesize findings into a ranked diagnosis.

### Standard Issues & Severity

| Issue | Root Cause | Symptom | Fix Complexity |
|-------|-----------|---------|---|
| Missing SPF | No authentication | All ISPs filter | 🟢 Low — add record |
| Soft fail only (~all) | Misconfiguration | Gmail/Outlook warn; some ISPs filter | 🟡 Medium — test then upgrade to -all |
| Missing DKIM | No signing | ISP reputation blocked | 🟡 Medium — provision selector |
| Empty DKIM key | Revoked/misconfigured | Validation fails | 🟡 Medium — republish key |
| DMARC alignment failure | Domain mismatch | p=reject blocks mail | 🟡 Medium — adjust policy or alignment mode |
| p=none only | Unenforced policy | Low-confidence deployment | 🟡 Medium — monitor, then escalate |
| p=reject with alignment fail | Policy + config conflict | Mail rejection | 🔴 High — urgent fix required |
| No DMARC | No protection | Spoofing risk | 🟢 Low — add policy, start at p=none |

### Decision Tree: "Why Is My Mail Blocked?"

```
Is SPF present?
├─ No → SPF Missing (Critical)
│   └─ Action: Publish v=spf1 record with provider include
└─ Yes → Is SPF alignment correct?
    ├─ No → SPF Soft Fail (~all)
    │   └─ Action: Upgrade to -all after testing
    └─ Yes → Is DKIM present?
        ├─ No → DKIM Missing
        │   └─ Action: Provision DKIM selector
        └─ Yes → Is DKIM key valid?
            ├─ No (empty p=) → DKIM Revoked
            │   └─ Action: Republish key
            └─ Yes → Is DMARC present?
                ├─ No → DMARC Missing
                │   └─ Action: Publish p=none; monitor
                └─ Yes → Is DMARC policy enforced?
                    ├─ p=none only → No Enforcement
                    │   └─ Action: Graduate to p=quarantine
                    ├─ p=quarantine → Transitional
                    │   └─ Action: Validate, then p=reject
                    └─ p=reject → Is alignment correct?
                        ├─ Alignment fail → ISP Rejects
                        │   └─ Action: Fix DKIM/SPF alignment OR adjust DMARC
                        └─ Alignment OK → Check ISP reputation (outside DNS scope)
```

---

## Phase 5: Remediation & Customer Guidance

### Template: Root Cause Summary

```
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
📋 Email Authentication Audit — example.com
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

## FINDINGS

### SPF   [✅ PASS | ⚠️ WARN | ❌ FAIL]
Record:   v=spf1 include:sendgrid.net ~all
Policy:   Soft fail (~all) — mail flagged but not rejected
Issue:    ⚠️ Weak enforcement after platform migration
Fix:      Upgrade to -all once all senders are validated

### DKIM  [✅ PASS | ⚠️ WARN | ❌ FAIL]
Selector: mailsystem._domainkey.example.com
Record:   v=DKIM1; k=rsa; p=MIGfMA0GCSqGIb3...
Status:   ✅ Valid RSA public key (appears ~2048-bit)
Issue:    None

### DMARC [✅ PASS | ⚠️ WARN | ❌ FAIL]
Record:   v=DMARC1; p=quarantine; adkim=r; aspf=r; pct=100; rua=mailto:dmarc@example.com
Policy:   Quarantine (relaxed alignment, 100% enforcement)
Status:   ✅ Production-ready (can upgrade to p=reject after 30 days of monitoring)
Issue:    None

## SUMMARY

| Record | Status | Action |
|--------|--------|--------|
| SPF    | ⚠️ WARN | Upgrade to -all |
| DKIM   | ✅ PASS | No action |
| DMARC  | ✅ PASS | Monitor; escalate to p=reject in 30 days |

## NEXT STEPS

1. **Immediate (this week):**
   - Update SPF record: change ~all to -all
   - Test mail delivery to major ISPs (Gmail, Outlook)

2. **Short-term (2 weeks):**
   - Confirm no legitimate mail rejected (check bounce logs)
   - If clean, no further action needed

3. **Long-term (30 days):**
   - Escalate DMARC to p=reject for maximum protection
   - Continue monitoring aggregate reports

## APPENDIX: DNS Records to Add/Modify

**SPF (Current):**
```
v=spf1 include:sendgrid.net ~all
```

**SPF (Recommended):**
```
v=spf1 include:sendgrid.net -all
```

**DKIM (No changes):**
Already valid; no action.

**DMARC (No changes):**
Already valid; can escalate after 30-day monitoring period.
```

---

## Phase 6: Escalation Criteria

### When to Escalate Beyond DNS

| Condition | Escalate To | Reason |
|-----------|-------------|--------|
| Mail rejected despite DNS OK | Deliverability/Reputation Team | IP reputation, bounce processing |
| ISP-specific filtering | ISP Postmaster Tools / Support | ISP reputation database |
| Subdomain alignment complex | Infrastructure/Config Team | May require SPF redirect or subdomain policy |
| High-volume bounce spike | Email Delivery Ops | Possible IP warming or list hygiene issue |
| After p=reject enabled → mail still rejected | Root cause analysis (HAR logs, bounce codes) | Requires deeper debugging |

---

## Phase 7: Follow-Up & Monitoring

### Recommended Cadence

| Timeframe | Check | Tool |
|-----------|-------|------|
| Week 1 | SPF/DKIM/DMARC records live? | Re-run DNS lookups |
| Week 2 | Mail delivery OK? | Check bounce logs for rejections |
| Week 3-4 | Aggregate DMARC reports arriving? | Email inbox / DMARC dashboard |
| Day 30 | Safe to escalate to p=reject? | DMARC reports show 0% auth failures |
| Ongoing | Quarterly audit | Verify records still correct; check for new subdomains |

### DMARC Reporting Analysis

Once aggregate reports arrive (`rua=` configured):

```
✅ All mail aligned:  > 95% DKIM + SPF pass
⚠️ Some failures:     50-95% pass (investigate senders)
❌ Mostly failing:    < 50% pass (blockers exist)
```

---

## Reference: Common Email Platforms

### Expected Record Structure by Platform

#### AWS SES
- **SPF include:** `include:sendgrid.net` OR IP whitelist
- **DKIM:** Custom selector (e.g., `xxxxxxx._domainkey.amazonses.com`)
- **DMARC:** Customer-owned (`_dmarc.yourdomain.com`)

#### SendGrid
- **SPF include:** `include:sendgrid.net`
- **DKIM:** `sendgrid._domainkey.yourdomain.com`
- **DMARC:** Customer-owned

#### Mailgun
- **SPF include:** `include:mailgun.org`
- **DKIM:** `mailo._domainkey.yourdomain.com` (or custom)
- **DMARC:** Customer-owned

#### Generic SMTP Relay
- **SPF include:** Depends on relay IP
- **DKIM:** Custom selector (relay provides)
- **DMARC:** Customer-owned

---

## Error Handling & Troubleshooting

| Error | Cause | Resolution |
|-------|-------|-----------|
| `NXDOMAIN` | Record doesn't exist | Verify domain spelling; check if published to all nameservers |
| `SERVFAIL` | Resolver error | Retry with `1.1.1.1`; check DNS propagation time |
| `connection timed out` | Network/firewall block | Run command locally or from unrestricted network |
| `no servers could be reached` | DNS not accessible in environment | Provide command for customer to run in their terminal |
| Multiple SPF records | Invalid configuration | Consolidate into single record |
| Multiple DMARC records | Invalid configuration | Keep only one; aggregate policies if needed |

---

## Tools & Quick Reference

### CLI Commands Reference

```bash
# SPF lookup
nslookup -type=TXT example.com 8.8.8.8 | grep "v=spf1"

# DKIM lookup (known selector)
nslookup -type=TXT selector1._domainkey.example.com 8.8.8.8

# DKIM auto-discovery
for SEL in selector1 google s1 k1 mail default; do
  nslookup -type=TXT ${SEL}._domainkey.example.com 8.8.8.8 | grep -q "v=DKIM1" && echo "✅ $SEL"
done

# DMARC lookup
nslookup -type=TXT _dmarc.example.com 8.8.8.8

# Check all three (one command)
echo "=== SPF ===" && nslookup -type=TXT example.com 8.8.8.8 | grep "v=spf1" && \
echo "=== DKIM ===" && nslookup -type=TXT selector1._domainkey.example.com 8.8.8.8 | grep "v=DKIM1" && \
echo "=== DMARC ===" && nslookup -type=TXT _dmarc.example.com 8.8.8.8 | grep "v=DMARC1"
```

### Key RFCs & Standards

- **SPF:** RFC 7208
- **DKIM:** RFC 6376
- **DMARC:** RFC 7489
- **Email Authentication:** RFC 6125 (general)

---

## Project Checklist

Use this checklist for each customer investigation:

```
[ ] Phase 1: Discovery
    [ ] Domain identified
    [ ] DKIM selector known or to be discovered
    [ ] Platform identified
    [ ] Recent changes documented

[ ] Phase 2: Pre-Check
    [ ] nslookup available
    [ ] DNS resolver selected (default: 8.8.8.8)

[ ] Phase 3: Lookups
    [ ] SPF record retrieved & parsed
    [ ] DKIM record retrieved & parsed (selector identified if needed)
    [ ] DMARC record retrieved & parsed

[ ] Phase 4: Analysis
    [ ] Root cause identified
    [ ] Severity assessed
    [ ] Alignment checked (if DMARC present)

[ ] Phase 5: Remediation
    [ ] Customer-facing summary drafted
    [ ] Actionable steps ranked by priority
    [ ] DNS changes specified (if needed)

[ ] Phase 6: Escalation
    [ ] DNS-only issue? Proceed.
    [ ] Requires ISP reputation / ISP-specific action? Escalate.

[ ] Phase 7: Follow-up
    [ ] Re-check scheduled (Week 1, 2, 4)
    [ ] DMARC reporting setup confirmed
    [ ] Customer educated on monitoring
```

---

## Success Criteria

**Investigation complete when:**

- ✅ All three records (SPF, DKIM, DMARC) verified live
- ✅ Root cause(s) identified with evidence
- ✅ Customer has clear, actionable remediation steps
- ✅ Timeline & expectations set for follow-up
- ✅ Escalation path clear (if needed)

**Customer success criteria:**

- ✅ Mail delivery restored/improved within 7 days
- ✅ No false positives in bounce logs
- ✅ ISP filtering reduced (Gmail Postmaster / Outlook shows improvement)
- ✅ DMARC reports show > 95% alignment

---

## Document Version

| Version | Date | Changes |
|---------|------|---------|
| 1.0 | 2026-06-05 | Initial workflow |

---

*Last Updated: June 5, 2026*
