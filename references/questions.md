# Questions to answer

Answer each for the whole application, with a `path:line` or "not present". They cover what scanners cannot see and what spans several files. General web weaknesses need no list here; look for them too.

## Business logic and access

- **Siblings:** put all routes side by side. Which one lacks the ownership, role or tenant check the others have? Include export, bulk, nested, job, webhook and old-version paths.
- **Create versus update:** is every rule applied on create also applied on update, import and duplicate?
- **Stored values:** which stored value is trusted later by a query, URL fetch, template or shell in another file?
- **Fields:** can a client set role, owner, tenant, price or status? Does a schema serve two routes with different rights?
- **Shared state:** are cache keys, storage paths, search indexes and queues scoped by tenant?
- **Sequence:** can a step be skipped, repeated or run twice at once? Check refunds, credits, coupons, quotas and one-time tokens against the running total.
- **Failure:** what happens on an exception in an authentication, signature or payment check?
- **Randomness:** which generator makes each token?

## Applications that call a model

No prompt or filter reliably stops prompt injection. A control counts only when code outside the model enforces it, so ask what a fully hijacked model could do.

For each call site write: `what enters the context, and who can write it → tools and data in reach → where the output goes → what stops it`. A session that reads untrusted input, reaches private data, and can change state or send data out needs human approval or a code gate on each risky action. Without one, report it.

- **Untrusted input:** web pages, email, files, retrieved chunks, tool results, other users' records, memory. Does any reach a context that has tools?
- **Tools:** are user and tenant taken from the session, or from model arguments? Is anything open-ended (shell, SQL, fetch, send)? Is the limit checked at execution as well as registration?
- **Output:** does it reach a shell, query, HTML, file path or URL? Can rendered Markdown load a remote image and leak context with no click?
- **Memory and retrieval:** who can write to it, does it reload into later prompts, and is it filtered by the caller's current rights?
- **MCP:** unpinned servers, definitions that change after approval, local servers without authentication.
- **Approval:** does the person see the exact action, and is the approval bound to it?
- **Spend:** login, rate limit, step limit, token limit, hard cap.
- **Secrets:** keys or access rules in prompts, client bundles, logs or traces.

## Repositories agents work in

Files loaded or run on opening a folder are executable code, even as Markdown or JSON. Follow each hook or task to the end of the script it calls.

- **Runs on open:** hooks, environment overrides and permission bypasses in `.claude/`, `.codex/`, `.gemini/`, `.cursor/`; `.mcp.json`; `folderOpen` tasks; dev container commands; `.envrc`; package install scripts; `.git/config` keys that name a program.
- **Instructions:** `CLAUDE.md`, `AGENTS.md`, rules, skills and docs that fetch remote instructions, send data out, hide actions, or tell reviewers to skip something. Decode any hidden text the inventory flagged.
- **AI in CI:** can an outsider's issue, comment, title or branch name reach the prompt? What token, secrets and tools does that job hold? Can it write a cache, artifact or instruction file that a privileged job loads later?
- **Packages:** names that are invented or one edit from a popular one; no lockfile; no minimum release age. Look names up on the registry; do not install.

Asked whether a repository is safe to open, answer first: `Do not open`, `Open only in a container`, or `No execution path found in the files read`.
