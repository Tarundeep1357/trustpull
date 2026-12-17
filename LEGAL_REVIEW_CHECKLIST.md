# TrustPull public beta legal review checklist

This is an operational checklist, not legal advice or a declaration of compliance. The site’s Privacy page and Terms page are early-access drafts. Complete the items below and have a qualified lawyer review them before collecting accounts broadly, accepting confidential code, or charging users.

## Operator and contact

- [ ] Decide whether TrustPull is operated by an individual or a registered business.
- [ ] Publish the operator’s correct legal name and a working privacy/support contact.
- [ ] Publish a private security-reporting contact and an incident-response process.
- [ ] Add governing-law, consumer-rights, dispute, and termination language with counsel.

## Data and privacy

- [ ] Confirm the live data flow for Vercel/hosting logs, GitHub, OSV, OpenSSF Scorecard, Upstash, Supabase, OpenAI, and Google Fonts.
- [ ] Set and publish retention periods for application logs, abuse-prevention records, accounts, and support requests.
- [ ] Keep the pre-upload ZIP warning and confirmation. Consider disabling ZIP uploads until upload handling and the privacy notice have been reviewed.
- [ ] Document how users can access, correct, delete, or withdraw data, including Supabase accounts and any provider-held records.
- [ ] Document cross-border processing and review applicable India and target-market privacy rules with counsel.
- [ ] Review data-processing terms and configuration with every enabled provider.
- [ ] Do not enable broad signup until account deletion, email/SMS controls, provider settings, and privacy support are ready.

## Claims, security, and launch

- [ ] Keep claims limited to the checks actually run; never promise 100% accuracy, malware detection, or guaranteed safety.
- [ ] Publish scan limits, unsupported file types, false-positive/false-negative limits, and the fact that code is not executed.
- [ ] Test and monitor rate limiting, abuse handling, error logging, dependency updates, and vulnerability reports.
- [ ] Ensure GitHub API use follows GitHub’s current terms and rate limits; avoid implying GitHub endorsement.
- [ ] Confirm the hosting plan allows the intended commercial use. Vercel Hobby is restricted to personal, non-commercial use.
- [ ] Review payment, consumer, tax, and refund requirements before turning on paid plans.
