# pare-py

Deterministic, zero-config structural hygiene for **Python**—part of the [`pare`](https://github.com/pare-dev/pare-spec) tool family.

- **Spec Contract:** See [`docs/SPEC-CONTRACT.md`](docs/SPEC-CONTRACT.md) and [`pare-spec`](https://github.com/pare-dev/pare-spec).
- **Capabilities:** `dag, dedup, hygiene, coverage`

## Quick Start (Zero Config)

```bash
pare-py check
```

## Implemented Rules

| Namespace | Rules |
| :--- | :--- |
| `dag` | `dag/import-cycle`, `dag/layer-violation`, `dag/import-budget` |
| `dedup` | `dedup/exact-ast-clone`, `dedup/near-ast-clone`, `dedup/similar-signature`, `dedup/duplicate-symbol` |
| `hygiene` | `hygiene/assertionless-test`, `hygiene/tautological-check`, `hygiene/untargeted-test`, `hygiene/tracker-test-name`, `hygiene/ad-hoc-bypass` |
| `coverage` | `coverage/project-floor`, `coverage/file-floor` |
| `python` | `python/global-os-name-monkeypatch`, `python/killpg-without-create`, `python/unstubbed-termios-tty`, `python/invalid-dunder-all` |

## Inline Suppressions

```text
# pare: ignore dedup/similar-signature -- distinct domain operation
```

- Silencing **without** `-- <reason>` emits a **Strong Warning**.
- Silencing **with** `-- <reason>` emits a **Weak Warning** with your rationale attached so debt is never silently buried.

## License

MIT — see [`LICENSE`](LICENSE).
