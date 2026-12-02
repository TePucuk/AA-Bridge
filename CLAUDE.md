# CLAUDE.md

This fork is being used to bring Android Auto to a Toyota Raize whose head unit only speaks
JVCKenwood T-Link (VNC Automotive). The user works from two PCs and writes in Indonesian.

- Before starting, read `docs/raize-tlink/PROGRESS.md`. It holds the findings, the history,
  and the next steps.
- After every meaningful step (a commit, a car-test result, a decision), update `PROGRESS.md`
  and commit and push it together with the code, so the other PC has the same context:
  push to `fork raize-tlink-sniffer` and fast-forward `fork main`, because CI only builds
  `main`.
- Commit as `TePucuk <TePucuk@users.noreply.github.com>`, never with the global work email.
- Never commit the T-Link APK, bug reports, or AA Bridge log ZIPs.
