# Architecture

ReconX separates operator input, orchestration, source adapters, and report serialization.

```text
CLI
 └── ReconEngine
      ├── DNSResolver
      ├── RDAPClient
      └── CertificateTransparencyClient
             |
          ReconReport
             |
          JSON output
```

## Design principles

- **Scope first:** the operator supplies one DNS domain; validation occurs before collection.
- **Passive-first:** collection uses DNS resolution and public registration/certificate datasets. It does not probe ports or attempt authentication.
- **Fault isolation:** a failed provider is recorded as an error without discarding successful source results.
- **Small attack surface:** runtime dependencies are limited to the Python standard library.
- **Testability:** providers are isolated and can be replaced with deterministic test doubles.

## Extension points

New sources should implement a small lookup(domain) interface, normalize output into JSON-compatible values, apply explicit timeouts, and never silently expand the target scope.
