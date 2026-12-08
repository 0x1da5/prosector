# Security

prosector is meant to read files nobody should trust. It reads their bytes and never runs, loads or emulates them;
every offset and size from a header is bounds-checked, and the walk and the models are capped, so a crafted file
should produce `errors[]` and `limits[]` entries, never a crash, a hang or unbounded memory.

## The app
`prosector app` is a server on 127.0.0.1 (a random port), so the threats are other users of the machine and websites
open in the same browser. The launch token (single use) is never in a command line or on stdout, only in a private
launch page (0600, in a 0700 folder) and the URL fragment; it is traded for a session secret kept in the page's
`sessionStorage` and sent as the `X-Prosector-Session` header (no cookie, since cookies ignore ports). Every request
must name the server in `Host` and, when the browser sends an `Origin`, the server's own; every POST carries
`X-Prosector: 1`. Uploads are capped (512 MiB; 2 reports at a time; the last 8 pages, at most 256 MiB, kept in
memory), nothing from an upload is written to disk, and the server stops by itself after about 150 s without its
window. The report is shown in a sandboxed frame. It does not defend against a process of your own user, which can
read your session and the launch page.

## What counts as a security problem
- Any way a file makes prosector run, load or emulate its content, or anything else.
- In the app: another user or a website reaching a page or an upload, or the launch token or session secret reaching
  a command line, stdout or a log.
- A crash, an exception escaping the tools, a hang, or memory or output out of proportion to the input.
- Text from a file that reaches your terminal as control sequences, or the report page as markup or script (the page
  must load nothing and run only its own script).
- A wrong fact that hides something (a region, a mapping or a reached instruction left out without a note in
  `errors[]` or `limits[]`).

## Reporting
Please report privately, not in a public issue: use GitHub's "Report a vulnerability" on this repository (Security →
Advisories). Say what you ran, the version (`prosector --version`), and how to make the file: a script that builds it
is better than the file itself. Do not attach a file that is harmful when run.

You get an answer within 14 days. A fix is released with a changelog entry, crediting you if you wish.

## Supported versions
The latest release.
