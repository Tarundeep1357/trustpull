# Security policy

## Reporting a vulnerability

Please report vulnerabilities in TrustPull itself through GitHub's **private vulnerability reporting** for this repository (Security → Report a vulnerability) when it is enabled. If private reporting is unavailable, contact the maintainer through the GitHub profile and ask for a private reporting channel. Do not post exploit details, credentials, or private user data in a public issue.

Include the affected version or commit, a concise impact description, and reproducible steps that do not access another person's data. Please allow time for triage and a fix before public disclosure.

## Scope and limits

TrustPull is an early-access static review aid. It does not execute scanned repository code and does not provide a malware verdict or guarantee of safety. Do not send private code or secrets to the public preview. Reports and scan history are currently stored in the user's browser; account sign-in does not protect scans or reports, and paid features are not active.

The project has no service-level agreement or guaranteed response time. This policy is a reporting path, not a promise of a particular remediation deadline.

## Repository owner setup

In GitHub repository settings, enable private vulnerability reporting, Dependabot alerts/security updates, and secret scanning with push protection where available. The repository includes weekly Dependabot checks and CI, but these settings are managed by GitHub and are not activated by the files in this project.
