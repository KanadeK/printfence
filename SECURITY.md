# Security policy

## Supported versions

Security fixes are applied to the latest released minor version.

| Version | Supported |
| --- | --- |
| 0.1.x | Yes |

## Reporting a vulnerability

Please use GitHub's **Report a vulnerability** private advisory form for this
repository. Do not open a public issue containing an exploit, a bypassing G-code
sample, credentials, or printer-identifying data.

Include the affected PrintFence version, profile, minimum reproducer, expected
result, actual result, and impact. Remove proprietary models and personal paths.
You should receive acknowledgement within seven days.

## Scanner safety

PrintFence never sends G-code to a printer. Keep scanning and printing as
separate, explicitly reviewed steps. Treat generated HTML reports as sensitive
when a source filename itself is confidential.
