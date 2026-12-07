# Security

prosector is meant to read files nobody should trust. It reads their bytes and never runs, loads or emulates them;
every offset and size from a header is bounds-checked, and the walk and the models are capped, so a crafted file
should produce `errors[]` and `limits[]` entries, never a crash, a hang or unbounded memory.

## What counts as a security problem
- Any way a file makes prosector run, load or emulate its content, or anything else.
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
