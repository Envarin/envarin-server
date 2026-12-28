# Envarin Community server

This repository will host the independently self-hostable Community backend. It will consume the public protocol from the Envarin client repository.

- `core/` holds the API, authorization and workflow logic.
- `migrations/` holds database changes.
- `distribution/`, `examples/` and `packaging/` support self-hosting with public dependencies and synthetic examples.

No server is implemented yet. Community builds must work without private modules or vendor credentials.
