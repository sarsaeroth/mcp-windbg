# Patches for mcp-windbg

Changes made in the Agentic-RE platform, exported for review and upstream push.

- **Working copy:** `~/Agentic-RE/mcp-windbg` (git submodule)
- **Base commit these apply to:** `4f3305094d0b8f947c844d7cc8d7914aa1ad2b1b`
- **Upstream:** https://github.com/sarsaeroth/mcp-windbg

## Applying

```bash
cd ~/mcp-windbg
git checkout 4f3305094d0b8f947c844d7cc8d7914aa1ad2b1b
git am diff/*.patch
```

Patches are `git format-patch` mailboxes, so `git am` preserves the message
and authorship. Commit hashes will differ from the working copy — `git am`
rewrites the committer and date — but the tree content is identical.

If a patch does not apply, check you are on the base commit above rather than
on the branch tip; they are not always the same.
