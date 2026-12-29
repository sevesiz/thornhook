![Thornhook, a web security testing toolkit for Lanius. A list of requests in which one stands out: bob reads an order of alice.](docs/banner.png)

# Thornhook

An unofficial web security testing toolkit for [Lanius](https://github.com/mirusu400/Lanius), installed as one Lanius plugin. Not affiliated with or endorsed by the Lanius project.

Status: beta (0.2). Rules, settings and tool names may still change.

**Test only systems you own or have written permission to test.** Several features send many requests, or requests as another user. Read the rules of the engagement first, and set the request rate to what they allow.

## What it does

| Tab | For |
| --- | --- |
| Authorization | Sends requests again as other users, or with no login, and flags access that is not refused. |
| Session | Keeps Replay and Fuzzer requests logged in: cookies, tokens from responses, automatic login. |
| Checks | CORS trust, Host header override, 401/403 bypass, path traversal, response header injection, SQL injection, cross-site scripting, template injection. |
| Rules | Your own passive and active checks, written as short YAML texts. |
| Race | Sends up to 30 requests so that they complete at the same moment, and compares with sending them in turn. |
| GraphQL | Loads schemas, writes and sends operations from them, checks the endpoint. |
| Sequencer | Tests how random session and other tokens are. |
| Scripts | Endpoints, secrets, DOM-based XSS (follows what an attacker controls through the code to a sink, and can try it in a real browser), DOM sinks, source maps and libraries with known problems (74 are recognised, from their text or the address a page loads them from) in captured JavaScript. |

Each one can be switched off in the plugin's settings. Reload the plugin after a change.

## Install

Needs Lanius with plugin SDK 1.8 or a later 1.x. Tested on Windows only so far.

1. Build the package with Python: `python tools/build.py`. It is written to `dist/`.
2. In Lanius, open Plugins and choose "Install package".
3. Enable Thornhook. Its tab appears next to the others.

Like every Lanius plugin with a backend, Thornhook runs inside the engine with your user's rights. Read the code or trust its source before you install it.

## First steps

1. Set the scope in Lanius, and the request rate at the top of the Thornhook tab. The default is 5 requests per second.
2. Browse the target through Lanius, logged in.
3. Right-click a request in HTTP history and pick a Thornhook action, for example "Scan with Thornhook checks".

Findings of the checks and rules are recorded in Lanius's Issues tab.

### Authorization

Add a profile for each user to compare with: the headers to set, such as another user's `Cookie`, and the ones to remove. List the hosts, start it, and browse as the user with more rights. Only GET, HEAD and OPTIONS are sent again unless you allow the others, because repeating a POST can change data.

"Bypassed" means the same status and nearly the same response. Public pages match too, so look before you report.

### Session

A rule learns cookies and values from responses to its hosts and writes them into requests just before they leave. When a response says the session has ended, it sends the login request you picked again. "Example" fills in a starting point.

### Rules

```yaml
id: exposed-git
name: Git repository exposed
severity: high
type: request
send:
  - path: /.git/HEAD
match:
  status: 200
  body: '^ref: refs/'
```

`type: passive` reads captured responses and sends nothing, `type: request` sends variations of a request, and `type: input` puts payloads into every input. "Examples" shows one of each. Rules are shared by all your projects.

### Race

For limits that are checked and then used up: a coupon, a balance, one vote per user. Send the group in turn first to see the normal result, then at once. More successes than the limit allows is a race condition. **It may really spend, order or vote.**

### GraphQL

Load the schema by introspection, or paste one. Pick an operation to have it written with sample variables. Mutations ask before they are sent.

## Request rate

One limit covers everything Thornhook sends in a project, all tabs together. Lanius's own Replay, Fuzzer and browser traffic is not counted. Jitter lengthens the gaps by a random amount and never shortens them, so the limit still holds. When a server answers 429, or 503 with signs of overload, Thornhook pauses and continues more slowly.

A race goes over the limit for one moment, on purpose. It is counted afterwards, so the average still holds.

## AI agents

An agent connected to Lanius over MCP can use Thornhook's tools too.

- It cannot start a race unless you allow that in the Race tab, and it cannot send GraphQL mutations with Thornhook's tools.
- What it reads goes to its model provider. That includes parts of captured responses, and raw tokens from the Sequencer. Secrets found in scripts are masked. Check that the program or client allows this.
- Lanius has MCP tools of its own that send requests. Thornhook does not limit those.

## Limits

- A finding is a reason to look, not proof. A clean result does not mean there is no vulnerability.
- Scripts and pages are reviewed as they are captured, the first 1 MiB of each. Scripts that are larger are reviewed in full afterwards. "Review script in Thornhook" does it at once.
- The script review finds DOM-based XSS by reading a script, not by running it. "Try in a browser" does run the page. Values that pass between separate script files, through the server or through a bundler's module exports are not followed. Up to 4 seconds of processor time go into one script.
- "Try in a browser" (Scripts tab, also an active check and an MCP tool) opens a captured page in a headless Chrome, Chromium, Edge or Brave, finds where its parameters, fragment, window name, referrer and messages arrive, and tries values that run script there. Of a page with several views it looks through up to 60 that its scripts and links name, whether they are in the fragment (#/search?q=) or have addresses of their own (/search?q=). Views that a framework makes from file names are tried when their address was captured. A page that keeps its login in localStorage or sessionStorage is opened with the newest token that the history has for it, when its scripts show under which name they keep it. What it reports did run, and comes with an address or a line to repeat it. The browser itself cannot reach the network: Thornhook answers it from the history, or sends GET requests to the page's own site at your request rate. Other requests and live connections are refused and listed, so a page that needs them may not work fully. Messages are given to the page's own handlers, with a sender whose name begins with the site's name.
- Requests go through Lanius's scope check and appear in HTTP history. Races use a connection of their own, after the same checks have allowed them.
- Thornhook sends no telemetry and contacts nobody but the targets you test.

## Development

Tests need a Lanius engine checkout and its virtual environment (pytest, pytest-asyncio, mitmproxy, cryptography):

```
LANIUS_ENGINE=../Lanius/engine ../Lanius/engine/.venv/Scripts/python -m pytest
```

The UI tests also need Node.js and the packages in the checkout's `ui/node_modules`.

```
python tools/build.py                                   # dist/sevesiz.thornhook-<version>.lanius-plugin
python tools/build.py --sign key.pem --key-id <id>      # signed
python tools/build.py --write-integrity                 # refresh plugin/plugin.json hashes after a change
```

For a live loop, start the Lanius engine with `LANIUS_PLUGIN_DEV_MODE=1` and add the `plugin/` directory from the Plugins screen. It is linked, not copied, and reloads pick up changes.

```
plugin/backend/   the engine side, a file or two per tab; common_*.py is shared with Thornhook AI
plugin/ui/        the Thornhook tab
plugin/resources/ example rules and the list of libraries with known problems
tools/build.py    integrity, deterministic package, optional Ed25519 signature
tools/libraries.py makes the library list from the retire.js repository
tests/            run against a real Lanius engine
```

The library list is made from [retire.js](https://github.com/RetireJS/retire.js) by Erlend Oftedal and contributors, which is under the Apache License 2.0. Its license and notice are in `plugin/resources/`. This covers that list only.

The plugin uses only the public `lanius_sdk` and mitmproxy APIs, and contains no Lanius code.
