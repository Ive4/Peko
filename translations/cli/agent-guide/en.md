# Peko · Agent Guide

Peko is a proxy client powered by Mihomo. On Windows, macOS, and Linux, the desktop app, terminal UI, and `peko-cli` share subscriptions, settings, and a backend. Run commands as the account that uses the desktop app. If the user runs a separate instance, use its `--data-dir PATH` consistently.

## Start with the installed version

Run `peko-cli --version`, `peko-cli help all`, and `peko-cli help <command>` to confirm what the installed version supports. `peko-cli` and `peko-cli ui` open the terminal interface in an interactive terminal. For automation, call the specific subcommand and use `--json` for a single result or `--jsonl` for a stream. Check both the exit code and the relevant result fields.

## Diagnose before changing settings

```sh
peko-cli status --json
peko-cli proxy --json
peko-cli profile list --json
peko-cli diagnose --offline --json
```

These commands inspect the current instance without starting the core. Check whether it is running, which subscription is active, and whether System Proxy or TUN is enabled. When an active network probe is appropriate, `peko-cli network check https://example.com --json` reports DNS results and the route observed for that request. To save local diagnostics, run `peko-cli diagnose --offline --output peko-diagnose.json` with a fresh output path.

## Make only the requested changes

Use the CLI to change subscriptions, rules, and settings. Identify subscriptions by ID when names are ambiguous. If Claude Protection blocks an operation, report that state to the user. Confirm the intended proxy mode before changing System Proxy or TUN, and let the user handle any operating-system authorization prompt. Some commands that need network access may start the core and restore its saved proxy mode. After a timeout or interruption during a change, check the current state before retrying.

Keep the default credential redaction. Review reports before sharing them, including URLs, domains, IP addresses, and local identifiers. Keep subscription URLs and `control.json` private.

## Project links

- [GitHub repository](https://github.com/Ive4/Peko)
- [Documentation index](https://github.com/Ive4/Peko/blob/main/docs/README.md)
- [CLI reference](https://github.com/Ive4/Peko/blob/main/docs/cli.md)
- [Issue forms](https://github.com/Ive4/Peko/issues/new/choose)
