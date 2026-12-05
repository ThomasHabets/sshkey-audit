# Agent Notes

* NEVER skip presubmits.
* Use imports at top of file should be separate sections in this order: std,
  third party crates, then this crate.

## Dependencies

Avoid adding dependencies. Ask the user if it truly is the best choice. Never
vendor dependencies.

## Commits

* Never commit paths from the local machine outside the git repo
* Only one logical change per commit

## Commit Messages

Use the existing project style:

```text
Area: imperative summary
```

Examples:

```text
Fir: reject zero filter_n decimation
Delay: wait for pending delay before EOF
workflows: Add --bench
```

Commit message rules:

- Keep the subject line at or below 72 characters.
- Wrap body text at 72 characters.
- Use a body when the fixed control flow or failure mode is not obvious
  from the subject line.
- Make one logical fix per commit.
- Do not use `--no-verify`.
- Preserve unrelated user changes and untracked files.
