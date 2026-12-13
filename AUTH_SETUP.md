# Supabase authentication setup

TrustPull delegates sign-in to Supabase Auth. The browser SDK uses PKCE, and the app never sends passwords or SMS codes to the TrustPull API. The browser receives only a Supabase URL and a public anon/publishable key. The `/api/config` endpoint rejects keys that look like Supabase service-role or secret keys.

Authentication is optional: public repository scans do not require an account. Signing in currently does not unlock paid plans, enforce scan quotas, or protect scan history. History is local to the browser; do not treat client-side login as authorization for private data or paid features.

## Configure a project

1. Create a Supabase project. Set its production **Site URL** to the exact TrustPull HTTPS origin. Add only exact local and production callback URLs under Auth URL Configuration. Avoid broad wildcard redirects in production. See [Supabase redirect URL guidance](https://supabase.com/docs/guides/auth/redirect-urls).
2. In Vercel, set `SUPABASE_URL` and `SUPABASE_ANON_KEY` for the relevant environments. The key must be an `sb_publishable_` key or a legacy JWT whose role is `anon`. **Never use a `service_role` or `sb_secret_` key in these variables.** The API will return blank browser config if the key does not validate.
3. Enable only the sign-in methods you intend to support. For Google and Apple, configure each provider's client ID, secret, and Supabase callback URL from that provider's developer console.
4. For email/password, require email confirmation, set password policy and Auth rate limits, and configure a trusted SMTP sender before opening signup broadly. TrustPull requires 12 characters on new passwords; Supabase must enforce a compatible policy server-side.
5. For SMS, connect a real provider, configure country restrictions and rate limits, and enable CAPTCHA/bot protection where supported. SMS can incur provider charges. See Supabase's [production security checklist](https://supabase.com/docs/guides/security/production-checklist) and [Auth configuration](https://supabase.com/docs/guides/auth/general-configuration).
6. Set provider callback and redirect allow-lists to the exact deployed domains, configure email templates, then test signup, email verification, OAuth, phone OTP, password reset, password update, and sign-out on the production domain.

After setting Vercel variables, redeploy and open `/api/config`. It should return the expected Supabase project URL and public key. If either value is blank, recheck the environment variables. `/api/config` is intentionally public; it must contain only the anon/publishable key.

## Password recovery

The modal supports reset-link requests and new-password updates after Supabase returns the user to the site. The same deployed URL used by `authRedirect()` must be permitted in Supabase's redirect allow-list. Reset requests intentionally show a generic message so the page does not confirm whether an email is registered.

## Before enabling accounts

- Do not assume a visible signed-in state means an API call is authorized. Current scan APIs remain public and do not verify Supabase access tokens.
- Do not store billing entitlements in browser local storage or trust client-side plan labels. Add server-side authorization and database policies before adding paid or private features.
- Configure backups, account deletion, privacy and retention terms, and a support/contact path before collecting real user accounts.
