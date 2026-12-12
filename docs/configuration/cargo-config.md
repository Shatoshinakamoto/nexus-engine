# `.cargo/config.toml` (workspace Cargo settings)

Added 2026-12-12.

## Location, format, precedence and reload

- **Location:** `.cargo/config.toml` at the repository root.
- **Format:** Cargo's TOML config ([official reference](https://doc.rust-lang.org/cargo/reference/config.html)).
- **Precedence:** Cargo merges it with `~/.cargo/config.toml`, and settings closer to the build win. An environment
  variable that is already set wins over `[env]` entries marked `force = false`.
- **Reload:** read on every `cargo` command.

## Keys

| Key | Type | Default | Allowed | Required | Description | Security impact |
|---|---|---|---|---|---|---|
| `env.RUST_MIN_STACK` | `{ value, force }` | `67108864`, `force = false` | bytes (string) | no | Stack size for rustc's threads. Windows release builds crashed rustc with `0xC0000005` while compiling `candle-transformers` 0.11.1. On the owner's PC (2026-12-12) a 64 MiB stack fixed it, repeatably. | None. A build-time memory setting only: it does not affect the built binaries and holds no secrets. |

## Example

```toml
[env]
RUST_MIN_STACK = { value = "67108864", force = false }
```

## Troubleshooting

If rustc still crashes, set a larger value in the shell (`RUST_MIN_STACK=134217728`), which wins over the file. Or
lower that crate's optimisation for one build with
`--config "profile.release.package.candle-transformers.opt-level=1"`.
