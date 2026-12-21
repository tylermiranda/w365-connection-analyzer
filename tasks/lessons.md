# Lessons Learned

## 2026-12-21 — Never Ask Users to Paste Secrets Into Plain Chat
- **Mistake**: Asked Tyler to paste an OpenBot webhook signing secret (`whsec_...`) directly into the chat prompt.
- **Rule**: NEVER ask the user to paste signing secrets, API keys, tokens, or passwords into plain chat messages.
- **Correct approach**: Use a secure out-of-band path — e.g., a native masked secret prompt if supported by the harness, direct `wrangler secret put` in a local terminal, Cloudflare Dashboard Secrets UI, or piping directly from 1Password (`op`) / Tower Memory Vault into the target CLI without printing or logging the secret.
