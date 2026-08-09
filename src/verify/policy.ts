import { readFileSync } from 'node:fs'
import type {
  Finding,
  GitHubVerificationResult,
  NpmVerificationResult,
  Severity,
  VerificationPolicy,
  VerificationPolicyResult,
  VerificationPolicySuppression,
} from '../types.js'

const severityOrder: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
}

const installScriptFindingIds = new Set(['npm-install-script', 'package-install-script'])

export type EvaluateVerificationPolicyOptions = {
  now?: Date | string
}

export function loadVerificationPolicyFromFile(path: string): VerificationPolicy {
  return parseVerificationPolicy(readFileSync(path, 'utf8'), path)
}

export function evaluateVerificationPolicy(
  policy: VerificationPolicy | undefined,
  result: NpmVerificationResult | GitHubVerificationResult,
  options: EvaluateVerificationPolicyOptions = {},
): VerificationPolicyResult {
  if (!policy) return { status: 'not-configured', violations: [] }

  const violations: VerificationPolicyResult['violations'] = []
  evaluateAllow(policy, result, violations)
  if (policy.requirePinned) evaluatePinned(result, violations)
  if (policy.block?.installScripts) evaluateInstallScripts(policy, result, violations, options)
  evaluateBlockedFindings(policy, result, violations, options)

  return {
    status: violations.length > 0 ? 'failed' : 'passed',
    ...(policy.name ? { name: policy.name } : {}),
    violations,
  }
}

export function formatPolicySummary(policy: VerificationPolicyResult): string {
  if (policy.status === 'not-configured') return 'Policy: not configured'
  const lines = [`Policy: ${policy.status.toUpperCase()}${policy.name ? ` (${policy.name})` : ''}`]
  for (const violation of policy.violations) {
    lines.push(`  ${violation.id}: ${violation.message}`)
  }
  return lines.join('\n')
}

export function parseVerificationPolicy(raw: string, source = 'verification policy'): VerificationPolicy {
  let value: unknown
  try {
    value = JSON.parse(raw)
  } catch {
    throw new Error(`Invalid JSON in ${source}`)
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${source} must be a JSON object`)

  const input = value as Record<string, unknown>
  const policy: VerificationPolicy = {}

  if (input.name !== undefined) {
    if (typeof input.name !== 'string') throw new Error(`${source} name must be a string`)
    policy.name = input.name
  }
  if (input.version !== undefined) {
    if (typeof input.version !== 'number') throw new Error(`${source} version must be a number`)
    policy.version = input.version
  }
  if (input.requirePinned !== undefined) {
    if (typeof input.requirePinned !== 'boolean') throw new Error(`${source} requirePinned must be a boolean`)
    policy.requirePinned = input.requirePinned
  }
  if (input.allow !== undefined) policy.allow = parseAllow(input.allow, source)
  if (input.block !== undefined) policy.block = parseBlock(input.block, source)
  if (input.suppressions !== undefined) {
    if (!Array.isArray(input.suppressions)) throw new Error(`${source} suppressions must be an array`)
    policy.suppressions = input.suppressions.map((entry, index) => parseSuppression(entry, source, index))
  }
  return policy
}

function parseAllow(value: unknown, source: string): NonNullable<VerificationPolicy['allow']> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${source} allow must be an object`)
  const input = value as Record<string, unknown>
  const allow: NonNullable<VerificationPolicy['allow']> = {}
  for (const key of ['packages', 'publishers', 'repositories', 'hosts'] as const) {
    const entry = input[key]
    if (entry === undefined) continue
    if (!Array.isArray(entry) || entry.length === 0 || entry.some((item) => typeof item !== 'string' || item.trim().length === 0)) {
      throw new Error(`${source} allow.${key} must be a non-empty array of non-blank strings`)
    }
    allow[key] = entry as string[]
  }
  return allow
}

function parseBlock(value: unknown, source: string): NonNullable<VerificationPolicy['block']> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(`${source} block must be an object`)
  const input = value as Record<string, unknown>
  const block: NonNullable<VerificationPolicy['block']> = {}
  if (input.installScripts !== undefined) {
    if (typeof input.installScripts !== 'boolean') throw new Error(`${source} block.installScripts must be a boolean`)
    block.installScripts = input.installScripts
  }
  if (input.severity !== undefined) {
    if (typeof input.severity !== 'string' || !(input.severity in severityOrder)) {
      throw new Error(`${source} block.severity must be low, medium, high, or critical`)
    }
    block.severity = input.severity as Severity
  }
  return block
}

function parseSuppression(value: unknown, source: string, index: number): VerificationPolicySuppression {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new Error(`${source} has an invalid suppression at index ${index}`)
  }
  const input = value as Record<string, unknown>
  if (typeof input.reason !== 'string' || input.reason.length === 0) {
    throw new Error(`${source} suppression at index ${index} requires a non-empty reason`)
  }
  const suppression: VerificationPolicySuppression = { reason: input.reason }
  for (const key of ['ruleId', 'location', 'expiresAt'] as const) {
    if (input[key] !== undefined) {
      if (typeof input[key] !== 'string') throw new Error(`${source} suppression at index ${index} ${key} must be a string`)
      suppression[key] = input[key] as string
    }
  }
  if (suppression.ruleId === undefined && suppression.location === undefined) {
    throw new Error(`${source} suppression at index ${index} requires ruleId or location`)
  }
  if (suppression.expiresAt && Number.isNaN(Date.parse(suppression.expiresAt))) {
    throw new Error(`${source} suppression at index ${index} has an invalid expiresAt date`)
  }
  return suppression
}

function evaluateAllow(policy: VerificationPolicy, result: NpmVerificationResult | GitHubVerificationResult, violations: VerificationPolicyResult['violations']): void {
  const allow = policy.allow
  if (!allow) return

  if (allow.packages && result.kind === 'npm' && !allow.packages.some((pattern) => matchesPattern(result.package.name, pattern))) {
    violations.push({ id: 'allow.package', message: `Package "${result.package.name}" is not approved by the verification policy.` })
  }

  if (allow.publishers && result.kind === 'npm') {
    const approved = allow.publishers.some((publisher) => result.metadata.maintainers.some((maintainer) => maintainer.toLowerCase().includes(publisher.toLowerCase())))
    if (!approved) {
      violations.push({ id: 'allow.publisher', message: `No package publisher matches the approved publishers list.` })
    }
  }

  if (allow.repositories) {
    const identity = result.kind === 'github' ? `${result.repository.owner}/${result.repository.name}` : repositoryIdentity(result.metadata.repository)
    if (!identity || !allow.repositories.some((pattern) => matchesPattern(identity, pattern))) {
      violations.push({ id: 'allow.repository', message: `Repository "${identity ?? 'unknown'}" is not approved by the verification policy.` })
    }
  }

  if (allow.hosts) {
    const hosts = declaredHosts(result)
    const approved = allow.hosts.some((pattern) => hosts.some((host) => matchesPattern(host, pattern)))
    if (!approved) {
      violations.push({ id: 'allow.host', message: `None of the declared artifact hosts (${hosts.join(', ') || 'none'}) are approved.` })
    }
  }
}

function evaluatePinned(result: NpmVerificationResult | GitHubVerificationResult, violations: VerificationPolicyResult['violations']): void {
  if (result.kind === 'github' && !/^[a-f0-9]{40}$/i.test(result.repository.ref)) {
    violations.push({ id: 'require-pinned', message: `Repository ref "${result.repository.ref}" is not a pinned commit SHA.` })
  }
}

function evaluateInstallScripts(
  policy: VerificationPolicy,
  result: NpmVerificationResult | GitHubVerificationResult,
  violations: VerificationPolicyResult['violations'],
  options: EvaluateVerificationPolicyOptions,
): void {
  const now = resolveNow(options.now)
  for (const finding of result.findings) {
    if (!installScriptFindingIds.has(finding.id)) continue
    evaluateFinding(policy.suppressions, finding, now, violations, 'block-install-script', `Install script "${finding.id}" is blocked.`)
  }
}

function evaluateBlockedFindings(
  policy: VerificationPolicy,
  result: NpmVerificationResult | GitHubVerificationResult,
  violations: VerificationPolicyResult['violations'],
  options: EvaluateVerificationPolicyOptions,
): void {
  const threshold = policy.block?.severity
  if (!threshold) return
  const now = resolveNow(options.now)

  for (const finding of result.findings) {
    if (severityOrder[finding.severity] < severityOrder[threshold]) continue
    evaluateFinding(policy.suppressions, finding, now, violations, 'block-finding', `${finding.severity} finding "${finding.id}" violates the policy threshold of ${threshold}.`)
  }
}

function resolveNow(value: Date | string | undefined): number {
  const now = value === undefined ? Date.now() : new Date(value).getTime()
  if (!Number.isFinite(now)) throw new Error('Verification policy now must be a valid date')
  return now
}

function evaluateFinding(
  suppressions: VerificationPolicySuppression[] | undefined,
  finding: Finding,
  now: number,
  violations: VerificationPolicyResult['violations'],
  violationId: string,
  violationMessage: string,
): void {
  const suppression = matchingSuppression(suppressions, finding)
  if (suppression && suppression.expiresAt && Date.parse(suppression.expiresAt) <= now) {
    violations.push({ id: 'suppression-expired', message: `Suppression for "${finding.id}" expired on ${suppression.expiresAt}.` })
  } else if (!suppression) {
    violations.push({ id: violationId, message: violationMessage })
  }
}

function matchingSuppression(suppressions: VerificationPolicySuppression[] | undefined, finding: Finding): VerificationPolicySuppression | undefined {
  if (!suppressions) return undefined
  return suppressions.find((suppression) => {
    const ruleMatches = suppression.ruleId === undefined || suppression.ruleId === finding.id
    const locationMatches = suppression.location === undefined
      || finding.location === suppression.location
      || finding.location.startsWith(`${suppression.location}:`)
      || finding.location.startsWith(`${suppression.location}/`)
    return ruleMatches && locationMatches
  })
}

function declaredHosts(result: NpmVerificationResult | GitHubVerificationResult): string[] {
  if (result.kind === 'npm') {
    return [hostOf(result.metadata.tarball), hostOf(result.metadata.repository)].filter((host): host is string => Boolean(host))
  }
  return [hostOf(result.repository.url), hostOf(result.metadata.archiveUrl)].filter((host): host is string => Boolean(host))
}

function hostOf(url: string | undefined): string | undefined {
  if (!url) return undefined
  try {
    return new URL(url).host
  } catch {
    return undefined
  }
}

function repositoryIdentity(repositoryUrl: string | undefined): string | undefined {
  if (!repositoryUrl) return undefined
  const match = /github\.com\/([^/]+)\/([^/.]+)/i.exec(repositoryUrl)
  return match ? `${match[1]}/${match[2]}` : undefined
}

function matchesPattern(value: string, pattern: string): boolean {
  const escaped = pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*')
  return new RegExp(`^${escaped}$`, 'i').test(value)
}
