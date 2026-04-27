Hey @killvxk 👋

I ran your skills through `tessl skill review` at work and found some targeted improvements. Here's the full before/after:

![Score Card](score_card.png)

| Skill | Before | After | Change |
|-------|--------|-------|--------|
| testing-for-xss-vulnerabilities-with-burpsuite | 69% | 90% | +21% |
| implementing-beyondcorp-zero-trust-access-model | 72% | 90% | +18% |
| hunting-for-dns-tunneling-with-zeek | 78% | 90% | +12% |

<details>
<summary>What changed</summary>

**All 3 skills:**
- Added explicit "适用于..." (Use when) clause to frontmatter descriptions — this is the #1 factor for skill discoverability
- Converted descriptions to quoted string format (standard frontmatter style)
- Added validation checkpoints between workflow steps with clear gating criteria

**testing-for-xss-vulnerabilities-with-burpsuite** (biggest improvement, +21%):
- Removed redundant 核心概念 table (Claude already knows XSS types, sinks, sources, CSP)
- Removed 常见场景 section (restated the workflow without adding new info)
- Replaced verbose 工具与系统 table with concise 补充工具 list (Burp Suite tools already referenced in workflow)
- Trimmed payload lists to representative examples (11 → 5 Intruder payloads, 6 → 5 reflected XSS contexts)
- Condensed DOM XSS sink/source lists to essential entries
- Reduced PoC payloads from 4 verbose examples to 1 representative example
- Folded 适用场景 section into frontmatter description

**implementing-beyondcorp-zero-trust-access-model** (+18%):
- Removed 核心概念 table and 工具与系统 section (duplicated workflow content)
- Added rollback commands for critical steps (IAP disable, access level deletion, connector removal)
- Added `gcloud` verification commands as validation checkpoints after each step
- Expanded tags with natural language triggers (zero-trust-architecture, vpn-replacement, device-trust)

**hunting-for-dns-tunneling-with-zeek** (+12%):
- Removed 核心概念 table (covered by existing reference files)
- Trimmed verbose explanatory text in workflow steps
- Added 3 validation checkpoints with multi-indicator correlation gate before escalation

</details>

I kept this PR focused on the 3 skills with the biggest improvements to keep the diff reviewable. Happy to follow up with the rest in a separate PR if you'd like. (The other 2 skills reviewed — performing-ransomware-incident-response and reverse-engineering-dotnet-malware-with-dnspy — improved from 77%→85% and 85%→90% respectively.)

Honest disclosure — I work at @tesslio where we build tooling around skills like these. Not a pitch - just saw room for improvement and wanted to contribute.

Want to self-improve your skills? Just point your agent (Claude Code, Codex, etc.) at [this Tessl guide](https://docs.tessl.io/evaluate/optimize-a-skill-using-best-practices) and ask it to optimize your skill. Ping me - [@yogesh-tessl](https://github.com/yogesh-tessl) - if you hit any snags.

Thanks in advance 🙏
