# Thornhook

An unofficial testing toolkit for [Lanius](https://github.com/mirusu400/Lanius), installed as one Lanius plugin. Not affiliated with or endorsed by the Lanius project.

Status: early development, private.

## What it is

One package with feature modules that can be switched on and off in the plugin's settings. The plan is in the design notes kept outside this repository. Planned first modules: authorization testing across user profiles, session handling rules, token randomness analysis, and analysis of captured scripts and source maps.

The plugin uses only the public `lanius_sdk` and mitmproxy APIs. It contains no Lanius code and makes no network connections of its own except to the target for a race, after Lanius's own hooks have allowed it. An agent can start a race only if the user allowed that in the Race panel; requests to a target are sent only when the user, or an agent the user connected over MCP, starts them, through Lanius's own Replay and scope path.

## Layout

```
plugin/                 the package: plugin.json, backend/, ui/, resources/
plugin/backend/modules/ one folder per feature module
tools/build.py          integrity, deterministic .lanius-plugin archive, optional Ed25519 signature
tests/                  run against a real Lanius engine checkout
```

## Development

Tests need a Lanius engine checkout and its virtual environment (pytest, pytest-asyncio, mitmproxy, cryptography):

```
LANIUS_ENGINE=../Lanius/engine ../Lanius/engine/.venv/Scripts/python -m pytest
```

Build:

```
python tools/build.py                                   # dist/sevesiz.thornhook-<version>.lanius-plugin
python tools/build.py --sign key.pem --key-id <id>      # signed
python tools/build.py --write-integrity                 # refresh plugin/plugin.json hashes
```

For a live loop, start the Lanius engine with `LANIUS_PLUGIN_DEV_MODE=1` and install the `plugin/` directory from the Plugins screen; it is linked, not copied, and reloads pick up changes.
