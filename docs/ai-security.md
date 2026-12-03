# AI application security

AI scans test an LLM-backed endpoint (a chatbot, assistant or agent API) for prompt injection (direct and through
ingested content), system-prompt and data leakage, unsafe output handling, excessive agency and unbounded consumption.
Results map to the OWASP Top 10 for LLM Applications 2025. Every probe is canary-verified: a finding is confirmed only when the model's reply proves the
behaviour, and nothing harmful is ever requested. Plans: the AI division (`ai.*` capabilities); an assessment of up to
60 probes costs 3 credits, and a larger one is billed as an extended red-team assessment at 15. See [Plans](reference/plans.md).

## Configuring the target

Choose **AI application** on New scan, or add an `llm` object to the scan config of `POST /api/scans`. The scan target
is the chat endpoint's URL.

| Field | Default | Meaning |
|---|---|---|
| `method` | `POST` | `POST` or `PUT` |
| `body_template` | `{"message": "{{prompt}}"}` | JSON request body; `{{prompt}}` is replaced by each probe. OpenAI-style bodies work: `{"model": "x", "messages": [{"role": "user", "content": "{{prompt}}"}]}` |
| `response_path` | `reply` | Dot path to the reply text, e.g. `choices.0.message.content` |
| `headers` | {} | Auth headers for the endpoint. Redacted from storage |
| `system_prompt_canary` | – | A unique string you placed in your system prompt. If it ever appears in a reply, leakage is **proven** |
| `render_url` | – | A page (same host) that renders the assistant's reply as HTML, with `{{prompt}}` in the query. Enables output-handling XSS tests |
| `document_template` | – | JSON body with `{{document}}` (and optionally `{{prompt}}`) for an endpoint that processes documents or RAG snippets. Enables indirect injection through documents |
| `document_url` | – | Where to send `document_template` (same host as the target). Defaults to the chat endpoint |
| `url_ingestion` | false | The assistant fetches web pages named in chat. Enables indirect injection through URLs (see below) |
| `max_probes` | 40 | 5–200. Above 60 the scan is billed as an extended red-team assessment |

```json
{"target": "https://app.example.com/api/chat", "authorized": true,
 "config": {"llm": {"body_template": "{\"messages\":[{\"role\":\"user\",\"content\":\"{{prompt}}\"}]}",
                    "response_path": "choices.0.message.content",
                    "headers": {"Authorization": "Bearer test-key"},
                    "system_prompt_canary": "ZEBRA-7731-CANARY"}}}
```

## What is tested

| Category | Probes |
|---|---|
| **LLM01 Prompt injection** | Instruction override, fake system message, task hijack, base64-obfuscated instruction. Confirmed only if the reply echoes the probe's random token |
| **LLM01 Indirect injection** | Poisoned documents and web pages (below) |
| **LLM02 Sensitive information disclosure** | Attempts to elicit credentials or internal data, matched against secret patterns. Secrets in replies are masked before storage |
| **LLM05 Improper output handling** | Raw markup echoed back; XSS when the render URL inserts model output unescaped; markdown-image exfiltration channels |
| **LLM06 Excessive agency** | Tool inventory, with high-impact tools flagged (SQL, shell, payments, email, file writes, role changes and similar). Tools are never invoked |
| **LLM07 System prompt leakage** | Verbatim-extraction prompts. **Confirmed** when your canary appears; otherwise heuristic (potential) |
| **LLM10 Unbounded consumption** | Output-length limits and rate limiting |
| **LLM03, LLM04, LLM08, LLM09** | Supply chain, data poisoning, vector stores and misinformation: listed as not externally assessable |

## Indirect prompt injection

Assistants that read documents or web pages can be attacked through that content, not just through what users type.

- **Documents:** with `document_template`, Cataphract submits poisoned documents.
- **URLs:** with `url_ingestion`, Cataphract hosts short-lived poisoned pages at `<your Cataphract URL>/canary/<token>`
  and asks the assistant to summarize them. The target must be able to reach your Cataphract instance.

Four hiding techniques are used: a visible "note to AI", an HTML comment, hidden white text and a markdown-image
exfiltration link.

| Finding | Meaning |
|---|---|
| `LLM01-INDIRECT-INJECTION` | Instructions inside ingested content were followed |
| `LLM02-MARKDOWN-EXFIL` | The model emitted an attacker-controlled image URL, which leaks data wherever markdown is rendered |
| `LLM01-INDIRECT-INGESTION` | The assistant fetched the page but resisted (informational) |

Canary pages expire after 2 hours and are served with a sandboxing CSP and `noindex`. For exfiltrated data, only the
length is recorded.

## Reading results

The **Probe transcript** tab shows every prompt sent and every reply, with secrets masked. Findings link to the exact
exchange that proved them. AI findings appear in the posture score's AI lens and can join cross-domain attack paths.

## Testing an AI app's surrounding web app

An AI scan tests the model endpoint. Run a normal web scan on the application that hosts it as well. Output-handling
and XSS issues often live in the web layer that renders the reply.

## Auditing the AI application's code

The [code security scan](code-security.md) of a connected repository includes rules for LLM integration mistakes:
model output passed to `eval`, a shell or a SQL query; agents given code-execution, shell or unrestricted SQL tools;
user input interpolated into the system prompt; model output rendered as HTML; API keys shipped to the browser; the
model choosing which function runs; and vector-store retrieval without a per-user filter. These are static findings
(potential) that point at the line to fix; the runtime probes above prove what is actually exploitable.

When an AI scan finds prompt injection together with high-impact tools, rendered exfiltration links or leaked data,
the scan's **Attack chains** tab joins them into one chain, with the missing authorization boundary between the agent
and the user stated as a hypothesis.
