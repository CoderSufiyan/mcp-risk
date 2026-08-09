import { describe, expect, it } from 'vitest'
import type { GitHubVerificationResult, NpmVerificationResult } from '../src/types.js'
import { createVerificationReport } from '../src/verify/model.js'
import { evaluateVerificationPolicy, parseVerificationPolicy } from '../src/verify/policy.js'

describe('verification policy rules', () => {
  it('reports not-configured when no policy is supplied', () => {
    expect(evaluateVerificationPolicy(undefined, npmResult())).toEqual({ status: 'not-configured', violations: [] })
  })

  it('passes an empty policy', () => {
    const result = evaluateVerificationPolicy({}, npmResult())
    expect(result.status).toBe('passed')
    expect(result.violations).toEqual([])
  })

  it('approves and rejects npm package names and publishers', () => {
    const approved = evaluateVerificationPolicy(
      { allow: { packages: ['@trusted/*'], publishers: ['trusted-maintainer'] } },
      npmResult(),
    )
    expect(approved.status).toBe('passed')

    const rejected = evaluateVerificationPolicy(
      { allow: { packages: ['@untrusted/*'], publishers: ['unknown-publisher'] } },
      npmResult(),
    )
    expect(rejected.status).toBe('failed')
    expect(rejected.violations.map((violation) => violation.id)).toEqual(['allow.package', 'allow.publisher'])
  })

  it('approves and rejects repositories by owner/name', () => {
    const github = githubResult('trusted-org/server')
    const approved = evaluateVerificationPolicy({ allow: { repositories: ['trusted-org/*'] } }, github)
    expect(approved.status).toBe('passed')

    const rejected = evaluateVerificationPolicy({ allow: { repositories: ['other-org/*'] } }, github)
    expect(rejected.status).toBe('failed')
    expect(rejected.violations.map((violation) => violation.id)).toEqual(['allow.repository'])
  })

  it('approves and rejects declared hosts', () => {
    const approved = evaluateVerificationPolicy({ allow: { hosts: ['registry.npmjs.org', 'github.com'] } }, npmResult())
    expect(approved.status).toBe('passed')

    const rejected = evaluateVerificationPolicy({ allow: { hosts: ['registry.other.test'] } }, npmResult())
    expect(rejected.status).toBe('failed')
    expect(rejected.violations.map((violation) => violation.id)).toEqual(['allow.host'])
  })

  it('requires a pinned commit SHA for GitHub refs', () => {
    const branch = evaluateVerificationPolicy({ requirePinned: true }, githubResult('trusted-org/server', 'main'))
    expect(branch.status).toBe('failed')
    expect(branch.violations.map((violation) => violation.id)).toEqual(['require-pinned'])

    const pinned = evaluateVerificationPolicy({ requirePinned: true }, githubResult('trusted-org/server'))
    expect(pinned.status).toBe('passed')
  })

  it('blocks install lifecycle scripts via findings and applies suppressions', () => {
    const blocked = evaluateVerificationPolicy({ block: { installScripts: true } }, npmResult())
    expect(blocked.status).toBe('failed')
    expect(blocked.violations.map((violation) => violation.id)).toEqual(['block-install-script'])

    const repo = evaluateVerificationPolicy({ block: { installScripts: true } }, githubResult('trusted-org/server'))
    expect(repo.status).toBe('failed')
    expect(repo.violations.map((violation) => violation.id)).toEqual(['block-install-script'])

    const suppressed = evaluateVerificationPolicy(
      { block: { installScripts: true }, suppressions: [{ ruleId: 'npm-install-script', reason: 'Reviewed.' }] },
      npmResult(),
    )
    expect(suppressed.status).toBe('passed')

    const expired = evaluateVerificationPolicy(
      { block: { installScripts: true }, suppressions: [{ ruleId: 'npm-install-script', reason: 'Reviewed.', expiresAt: '2026-01-01T00:00:00Z' }] },
      npmResult(),
      { now: '2026-08-01T00:00:00Z' },
    )
    expect(expired.status).toBe('failed')
    expect(expired.violations.map((violation) => violation.id)).toEqual(['suppression-expired'])
  })

  it('blocks findings at or above a configured severity', () => {
    const blocked = evaluateVerificationPolicy({ block: { severity: 'high' } }, npmResult())
    expect(blocked.status).toBe('failed')
    expect(blocked.violations.map((violation) => violation.id)).toEqual(['block-finding', 'block-finding'])

    const relaxed = evaluateVerificationPolicy({ block: { severity: 'critical' } }, npmResult())
    expect(relaxed.status).toBe('passed')
  })

  it('applies active suppressions and reports expired suppressions', () => {
    const active = evaluateVerificationPolicy(
      {
        block: { severity: 'high' },
        suppressions: [
          { ruleId: 'npm-install-script', reason: 'Reviewed.' },
          { ruleId: 'hardcoded-secret', reason: 'Reviewed.', expiresAt: '2099-01-01T00:00:00Z' },
        ],
      },
      npmResult(),
      { now: '2026-08-01T00:00:00Z' },
    )
    expect(active.status).toBe('passed')

    const expired = evaluateVerificationPolicy(
      {
        block: { severity: 'high' },
        suppressions: [
          { ruleId: 'npm-install-script', reason: 'Reviewed.' },
          { ruleId: 'hardcoded-secret', reason: 'Reviewed.', expiresAt: '2026-01-01T00:00:00Z' },
        ],
      },
      npmResult(),
      { now: '2026-08-01T00:00:00Z' },
    )
    expect(expired.status).toBe('failed')
    expect(expired.violations.map((violation) => violation.id)).toEqual(['suppression-expired'])
  })

  it('surfaces policy results in the verification report', () => {
    const policy = { name: 'strict', block: { severity: 'high' } }
    const policyResult = evaluateVerificationPolicy(policy, npmResult())
    const report = createVerificationReport(npmResult(), { generatedAt: '2026-08-01T00:00:00Z', policy: policyResult })
    expect(report.policy.status).toBe('failed')
    expect(report.policy.name).toBe('strict')
    expect(report.policy.violations.some((violation) => violation.id === 'block-finding')).toBe(true)
  })

  it('parses and validates policy files', () => {
    const policy = parseVerificationPolicy(JSON.stringify({
      name: 'strict',
      allow: { packages: ['@trusted/*'], hosts: ['registry.npmjs.org'] },
      requirePinned: true,
      block: { installScripts: true, severity: 'high' },
      suppressions: [{ ruleId: 'npm-install-script', reason: 'Reviewed.' }],
    }), 'policy.json')
    expect(policy.name).toBe('strict')
    expect(policy.allow?.packages).toEqual(['@trusted/*'])
    expect(policy.block?.severity).toBe('high')

    expect(() => parseVerificationPolicy('not json', 'policy.json')).toThrow('Invalid JSON')
    expect(() => parseVerificationPolicy(JSON.stringify({ allow: { packages: ['ok'] } }))).not.toThrow()
    expect(() => parseVerificationPolicy(JSON.stringify({ block: { severity: 'extreme' } }))).toThrow('severity must be')
    expect(() => parseVerificationPolicy(JSON.stringify({ suppressions: [{ reason: 'Reviewed.' }] }))).toThrow('ruleId or location')
    expect(() => parseVerificationPolicy(JSON.stringify({ suppressions: [{ ruleId: 'x', reason: 'Reviewed.', expiresAt: 'not-a-date' }] }))).toThrow('invalid expiresAt')
    expect(() => parseVerificationPolicy(JSON.stringify({ allow: { packages: [''] } }))).toThrow('non-blank strings')
    expect(() => parseVerificationPolicy(JSON.stringify({ allow: { publishers: ['  '] } }))).toThrow('non-blank strings')
  })

  it('rejects invalid policy now values', () => {
    expect(() => evaluateVerificationPolicy({ block: { severity: 'high' } }, npmResult(), { now: 'not-a-date' })).toThrow('valid date')
  })
})

function npmResult(): NpmVerificationResult {
  return {
    target: 'npm:@trusted/server@1.2.3',
    kind: 'npm',
    package: { name: '@trusted/server', version: '1.2.3' },
    metadata: {
      publishedAt: '2026-01-02T00:00:00.000Z',
      publishAgeDays: 211,
      createdAt: '2026-01-01T00:00:00.000Z',
      maintainers: ['trusted-maintainer <trusted@example.test>'],
      dependencyCount: 1,
      dependencies: [{ name: 'zulu', specifier: '^1.0.0', type: 'dependency' }],
      installScripts: ['postinstall'],
      license: 'MIT',
      repository: 'https://github.com/trusted-org/server',
      tarball: 'https://registry.npmjs.org/@trusted/server/-/server-1.2.3.tgz',
      tarballDigest: { algorithm: 'sha256', value: 'a'.repeat(64) },
      tarballSizeBytes: 1234,
      sourceFileCount: 3,
    },
    summary: { score: 40, grade: 'D', critical: 0, high: 1, medium: 0, low: 0 },
    findings: [
      {
        id: 'npm-install-script',
        severity: 'high',
        title: 'Package defines an npm install lifecycle script',
        message: 'Package defines "postinstall".',
        location: 'package:@trusted/server.scripts.postinstall',
        recommendation: 'Review the script.',
      },
      {
        id: 'hardcoded-secret',
        severity: 'high',
        title: 'Source contains a hardcoded secret',
        message: 'Hardcoded secret found.',
        location: 'package/src/server.js:1',
        recommendation: 'Remove the secret.',
      },
    ],
  }
}

function githubResult(ownerAndName: string, ref = '2'.repeat(40)): GitHubVerificationResult {
  const [owner, name] = ownerAndName.split('/')
  return {
    target: `github:${ownerAndName}@${ref}`,
    kind: 'github',
    repository: {
      owner,
      name,
      url: `https://github.com/${ownerAndName}`,
      ref,
      commit: '2'.repeat(40),
    },
    metadata: {
      archiveUrl: `https://api.github.com/repos/${ownerAndName}/tarball/2`.repeat(1),
      archiveDigest: { algorithm: 'sha256', value: 'c'.repeat(64) },
      archiveSizeBytes: 4567,
      sourceFileCount: 5,
      manifests: [{ path: 'package.json', name: `${name}-fixture`, version: '1.0.0', dependencies: [], installScripts: ['postinstall'] }],
    },
    summary: { score: 80, grade: 'B', critical: 0, high: 1, medium: 0, low: 0 },
    findings: [
      {
        id: 'package-install-script',
        severity: 'high',
        title: 'Package manifest defines an install lifecycle script',
        message: 'Manifest defines "postinstall".',
        location: 'package.json:scripts.postinstall',
        recommendation: 'Review the script.',
      },
    ],
  }
}
