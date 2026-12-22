# OWASP categories

Always write the ID with its edition. Each finding takes one primary ID and may add others. Use the web list by default, the API list for endpoint authorization, the LLM list when a model is a component, and the Agentic list when the model acts through tools.

## Web: Top 10:2025

Index: https://owasp.org/Top10/2025/. IDs from 2021 are out of date.

| 2025 | Name | Spec | 2021 cousin (do not use as ID) |
|------|------|------|--------------------------------|
| A01:2025 | Broken Access Control | [A01](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/) | A01:2021 same name |
| A02:2025 | Security Misconfiguration | [A02](https://owasp.org/Top10/2025/A02_2025-Security_Misconfiguration/) | A05:2021 |
| A03:2025 | Software Supply Chain Failures | [A03](https://owasp.org/Top10/2025/A03_2025-Software_Supply_Chain_Failures/) | A06:2021 known-vulnerable components — **scope is now the whole chain** |
| A04:2025 | Cryptographic Failures | [A04](https://owasp.org/Top10/2025/A04_2025-Cryptographic_Failures/) | A02:2021 |
| A05:2025 | Injection | [A05](https://owasp.org/Top10/2025/A05_2025-Injection/) | A03:2021 |
| A06:2025 | Insecure Design | [A06](https://owasp.org/Top10/2025/A06_2025-Insecure_Design/) | A04:2021 |
| A07:2025 | Authentication Failures | [A07](https://owasp.org/Top10/2025/A07_2025-Authentication_Failures/) | A07:2021 identification and auth |
| A08:2025 | Software or Data Integrity Failures | [A08](https://owasp.org/Top10/2025/A08_2025-Software_or_Data_Integrity_Failures/) | A08:2021 |
| A09:2025 | Security Logging and Alerting Failures | [A09](https://owasp.org/Top10/2025/A09_2025-Security_Logging_and_Alerting_Failures/) | A09:2021 logging and monitoring |
| A10:2025 | Mishandling of Exceptional Conditions | [A10](https://owasp.org/Top10/2025/A10_2025-Mishandling_of_Exceptional_Conditions/) | **new in 2025** |

## LLM applications: Top 10 2026

Index: https://genai.owasp.org/top-10-for-llm-applications-2026/. Most items were renumbered from 2025, so check the number against this table.

| ID | Name |
|---|---|
| LLM01:2026 | [Prompt Injection](https://genai.owasp.org/llm2026/llm012026-prompt-injection/) |
| LLM02:2026 | [Sensitive Information Disclosure](https://genai.owasp.org/llm2026/llm022026-sensitive-information-disclosure/) |
| LLM03:2026 | [Excessive Agency](https://genai.owasp.org/llm2026/llm032026-excessive-agency/) |
| LLM04:2026 | [Supply Chain](https://genai.owasp.org/llm2026/llm042026-supply-chain/) |
| LLM05:2026 | [Data and Model Poisoning](https://genai.owasp.org/llm2026/llm052026-data-and-model-poisoning/) |
| LLM06:2026 | [Unbounded Consumption](https://genai.owasp.org/llm2026/llm062026-unbounded-consumption/) |
| LLM07:2026 | [Misinformation](https://genai.owasp.org/llm2026/llm072026-misinformation/) |
| LLM08:2026 | [Hidden Context Exposure](https://genai.owasp.org/llm2026/llm082026-hidden-context-exposure/) |
| LLM09:2026 | [Vector and Embedding Weaknesses](https://genai.owasp.org/llm2026/llm092026-vector-and-embedding-weaknesses/) |
| LLM10:2026 | [Improper Output Handling](https://genai.owasp.org/llm2026/llm102026-improper-output-handling/) |

## Agentic applications: Top 10 2026

Index: https://genai.owasp.org/top-10-for-agentic-applications-2026/

| ID | Name |
|---|---|
| ASI01:2026 | [Agent Goal Hijack](https://genai.owasp.org/agentic-applications-2026/asi01-agent-goal-hijack/) |
| ASI02:2026 | [Tool Misuse and Exploitation](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/) |
| ASI03:2026 | [Identity and Privilege Abuse](https://genai.owasp.org/agentic-applications-2026/asi03-identity-and-privilege-abuse/) |
| ASI04:2026 | [Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/) |
| ASI05:2026 | [Unexpected Code Execution (RCE)](https://genai.owasp.org/agentic-applications-2026/asi05-unexpected-code-execution-rce/) |
| ASI06:2026 | [Memory & Context Poisoning](https://genai.owasp.org/agentic-applications-2026/asi06-memory-context-poisoning/) |
| ASI07:2026 | [Insecure Inter-Agent Communication](https://genai.owasp.org/agentic-applications-2026/asi07-insecure-inter-agent-communication/) |
| ASI08:2026 | [Cascading Failures](https://genai.owasp.org/agentic-applications-2026/asi08-cascading-failures/) |
| ASI09:2026 | [Human-Agent Trust Exploitation](https://genai.owasp.org/agentic-applications-2026/asi09-human-agent-trust-exploitation/) |
| ASI10:2026 | [Rogue Agents](https://genai.owasp.org/agentic-applications-2026/asi10-rogue-agents/) |

## APIs: Security Top 10 2023

Index: https://api-security.owasp.org/editions/2023/en/0x11-t10. Link findings to the index.

| ID | Name |
|---|---|
| API1:2023 | Broken Object Level Authorization |
| API2:2023 | Broken Authentication |
| API3:2023 | Broken Object Property Level Authorization |
| API4:2023 | Unrestricted Resource Consumption |
| API5:2023 | Broken Function Level Authorization |
| API6:2023 | Unrestricted Access to Sensitive Business Flows |
| API7:2023 | Server Side Request Forgery |
| API8:2023 | Security Misconfiguration |
| API9:2023 | Improper Inventory Management |
| API10:2023 | Unsafe Consumption of APIs |

The OWASP MCP Top 10 is still in beta, so map MCP findings to the LLM or Agentic list.
