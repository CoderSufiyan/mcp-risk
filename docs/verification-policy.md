# Verification policy

A verification policy controls which exact npm packages and GitHub repositories may be trusted, and which findings block an artifact. Policy violations are reported separately from scanner findings so a clean-looking report can still fail a strict policy.

## Enabling

Pass a policy file to the verify command:

```bash
mcp-risk verify npm:example-mcp@1.2.3 --policy verification-policy.json
mcp-risk verify github:owner/repository@v1.2.3 --policy verification-policy.json --json
```

When a policy fails, the CLI exits with code `4` and the JSON report includes the policy status and violations under `policy`.

## Example

```json
{
  "name": "strict",
  "allow": {
    "packages": ["@trusted/*"],
    "publishers": ["trusted-maintainer"],
    "repositories": ["trusted-org/*"],
    "hosts": ["registry.npmjs.org", "github.com"]
  },
  "requirePinned": true,
  "block": {
    "installScripts": true,
    "severity": "high"
  },
  "suppressions": [
    {
      "ruleId": "npm-install-script",
      "reason": "Reviewed by security on 2026-08-01",
      "expiresAt": "2026-09-01T00:00:00Z"
    }
  ]
}
```

See [`examples/verification-policy.json`](../examples/verification-policy.json).

## Rules

### allow

Approved identities. Each configured category must match at least one declared identity.

- `packages`: exact npm package names, with `*` wildcards such as `@trusted/*`. Only applies to npm targets.
- `publishers`: substring match against npm maintainer identities. Only applies to npm targets.
- `repositories`: `owner/name` for GitHub, or the owner/name parsed from an npm repository URL.
- `hosts`: exact hosts or `*` patterns, checked against the tarball/archive host and the declared repository host.

### requirePinned

When `true`, GitHub targets must use a full 40-character commit SHA. npm verification already requires an exact version.

### block

- `installScripts`: when `true`, install lifecycle script findings (`npm-install-script`, `package-install-script`) are policy violations unless suppressed.
- `severity`: findings at or above this severity are policy violations unless suppressed.

### suppressions

Suppress a blocked finding with a rule ID, location, or both.

- `ruleId`: finding rule ID.
- `location`: exact finding location, or a path-like prefix (matched at `:` or `/` boundaries).
- `reason`: required human-readable justification.
- `expiresAt`: optional ISO date. An expired suppression becomes a `suppression-expired` violation instead of suppressing the finding.

## Policy vs scanner findings

Scanner findings describe static risk evidence. Policy violations describe whether that evidence meets organizational rules. A policy can fail even when no severity threshold was reached, and scanner findings can remain present when a policy is not configured.

## Library usage

```ts
import { evaluateVerificationPolicy, parseVerificationPolicy, verifyNpmPackage } from 'mcp-risk'

const policy = parseVerificationPolicy(rawPolicyText, 'policy.json')
const result = await verifyNpmPackage('npm:example-mcp@1.2.3')
const policyResult = evaluateVerificationPolicy(policy, result)
```

Policy evaluation is deterministic. For reproducible tests, pass `now` through `EvaluateVerificationPolicyOptions` when a policy uses suppression expiry.
