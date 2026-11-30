Class: cryptography, secrets and configuration.

A hard-coded credential is a TRUE_POSITIVE when the application or its deployment would actually use it: a password or token in application config (including a fallback used when an environment variable is unset), in seed or bootstrap code that creates accounts, in a compose or manifest file that configures a running service, or in source that compares against it. It stays a TRUE_POSITIVE when the value looks like a demo, development or "not for prod" value, because nothing stops it being used.

It is a FALSE_POSITIVE when the value never authenticates anything: a test fixture, documentation, an example or template file meant to be copied, an unresolved reference such as ${VAR}, an empty value, or a public identifier (client ID, publishable key, key name).

A weak algorithm is a TRUE_POSITIVE when it protects passwords, signatures, tokens or confidentiality, and a FALSE_POSITIVE when it only computes a checksum, cache key or non-security identifier.
