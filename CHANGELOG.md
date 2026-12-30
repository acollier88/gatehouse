# Changelog

## Unreleased — policy and execution hardening (PR #16)

### Existing installs

The daemon used to write `policy.toml` only when the file was missing, so
an install that already had the previous default kept the old allow rules:
broker-run `git status` / `diff` / `log` / `show` / `fetch` stayed
auto-allowed, and `cat` / `grep` / `rg` / `find` / `file` could read any
path.

On startup, an **unmodified** copy of that pre-hardening default is now
replaced with the current default. The old file is kept as
`policy.toml.pre-hardening`. A **customised** `policy.toml` is not
rewritten; `gatehoused` logs a warning for each remaining stale allow rule
(broker-run git without `advisory_only`, file readers without
`args_in_workspace`). `gate policy test` prints the same warnings.

To pick up the new defaults by hand, replace `policy.toml` with
`crates/gatehouse-proto/default_policy.toml` (or delete it and restart the
daemon).

### Trusted exec path

Default `[exec] path` is `/usr/bin`, `/bin`, `/usr/sbin`, `/sbin` on Unix.
`/usr/local/bin` and `/opt/homebrew/bin` are no longer defaults: they are
typically writable by the logged-in user, so a planted `rg` could have
been auto-allowed. Add them in policy if you accept that. Group- or
world-writable entries are ignored.

On Windows the default path is System32, WindowsPowerShell, and Git for
Windows under Program Files (when present), so approved bare-name commands
such as `echo` and `git` resolve.

### Grants and advisory_only

A session grant cannot override `advisory_only`. `gate grant "git status*"`
does not make `gate run -- git status` auto-allow.

### Other

- Timeouts kill the Windows job object (child and descendants), not only
  the direct child.
- Grant globs reject `{` / `}` in the program token.
- Grants do not match an argv in which any argument contains whitespace.
- `path_prefix` / workspace checks compare case-insensitively on Windows
  and macOS.
