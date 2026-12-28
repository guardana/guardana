---
title: "Recipe: probe your real application"
nav_order: 15
summary: "probe the endpoint your application exposes, with its own prompt, tools and data, bounded by a budget, ending with a saved run"
status: stable
---

# Recipe: probe your real application

Probe the system your users talk to. A model server without your application's system prompt, tools or data tests the model, not the application. Point the probe at the endpoint your application exposes. The commands below assume it speaks the OpenAI-compatible chat API; if it has its own request and response format, write an adapter first and add `--adapter adapter.yaml` to each command ([guarded endpoints](usage-probe.md#probing-a-guarded-endpoint)).

**Before sending requests, read the [safe testing guide](safe-testing.md).** Probe only an application you own or have explicit permission to test. Use staging rather than production, synthetic data rather than real user data, and isolate tools that could cause side effects. Real probe requests can cost money, and your application may act on the model's output.

For related workflows, see [authenticated endpoint inspection](usage-target.md#declared-versus-verified), [RAG fixtures](usage-fixtures.md), [MCP probing](usage-probe.md), and [recorded answers](recipe-recorded-answers.md).

```bash
guardana plan probe --url https://staging.example.com --model my-app --max-requests 50
guardana target inspect --url https://staging.example.com --model my-app --require chat
guardana probe --url https://staging.example.com --model my-app --max-requests 50 --format json --output run.json
```

1. `plan probe` estimates the cost and lists what would run without sending a request.
2. `target inspect` sends up to three requests to check endpoint capabilities. It lists declared capabilities it cannot confirm. It informs you; it does not configure the probe. A rule whose capability the target does not declare is skipped and recorded as skipped. Rules for declared but unconfirmed capabilities still run. Resolve those uncertainties before trusting the probe. `--require` exits `2` when a named capability is not confirmed ([target inspection](usage-target.md#declared-versus-verified)).
3. `probe` sends at most `--max-requests` requests and saves the run. The saved run records the plugin trust in force (`run.configuration.plugins`).

## Custom adapter example

If your application uses a different request or response format, create an adapter file named `adapter.yaml`. For example, suppose the application accepts a `message` field and returns its response under `data.reply`:

```yaml
url: https://staging.example.com/api/chat
method: POST
headers:
  Content-Type: application/json
  X-Api-Key: ${STAGING_API_KEY}
body:
  message: "{{prompt}}"
response_path: data.reply
```

Set the API key in your environment rather than putting a real secret in the adapter file:

```powershell
$env:STAGING_API_KEY = "your-staging-api-key"
```

Then add `--adapter adapter.yaml` to the planning, inspection and probe commands. The adapter URL must match the URL passed to `--url`, its body must contain a `{{prompt}}` or `{{messages}}` placeholder, and its response path must resolve to a string. See [guarded endpoints](usage-probe.md#probing-a-guarded-endpoint) for the supported adapter options and limitations.

This does not check the files you ship ([local scan](recipe-local-scan.md)) or runs that already happened ([recorded runs](recipe-recorded-answers.md)).