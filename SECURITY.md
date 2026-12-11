# Security

Treat release assets as untrusted. The tool reads and parses local files, without extracting them, invoking payloads or contacting a network. Use a trusted manifest and an isolated, immutable artifact directory; the tool is not a sandbox. Do not use it as a signature, malware, archive-integrity, runtime, or provenance verifier.

Report suspected security defects using GitHub's private vulnerability reporting where enabled. If unavailable, open an issue with a non-sensitive summary and request a private channel. Do not publish exploit details, secrets, or private paths in issues.
