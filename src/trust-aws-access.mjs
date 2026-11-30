import assert from 'node:assert/strict';
import { identifier, requireShape } from './release-state.mjs';

export const rolePattern = /^arn:(aws|aws-cn|aws-us-gov):iam::([0-9]{12}):role\/[A-Za-z0-9+=,.@_/-]{1,256}$/;
export const regionPattern = /^(?:af|ap|ca|cn|eu|il|me|mx|sa|us)-[a-z]+(?:-[a-z]+)?-[1-9][0-9]?$/;
export const partition = region => region.startsWith('us-gov-') ? 'aws-us-gov' : region.startsWith('cn-') ? 'aws-cn' : 'aws';
const hostname = (service, region) => 'https://' + service + '.' + region + '.amazonaws.com' + (partition(region) === 'aws-cn' ? '.cn' : '');
export const clientConfig = (service, region) => ({ region, endpoint: hostname(service, region), maxAttempts: 2,
  requestHandler: { connectionTimeout: 4000, requestTimeout: 10_000, throwOnRequestTimeout: true } });

export function configuredRoles(encoded, service) {
  const targets = new Map();
  const configuration = encoded ? JSON.parse(encoded) : {};
  assert.ok(configuration && typeof configuration === 'object' && !Array.isArray(configuration), 'Set ' + service + ' roles by target');
  for (const [target, roles] of Object.entries(configuration)) {
    assert.match(target, identifier);
    assert.ok(Array.isArray(roles) && roles.length <= 16, 'Choose up to sixteen AWS roles per target');
    const allowed = new Map();
    for (const entry of roles) {
      requireShape(entry, ['roleArn', ...(entry && Object.hasOwn(entry, 'externalId') ? ['externalId'] : [])]);
      assert.match(entry.roleArn, rolePattern, 'Expected the full IAM role ARN');
      assert.ok(!allowed.has(entry.roleArn), 'Duplicate ' + service + ' role on a target');
      if (entry.externalId !== undefined) assert.match(entry.externalId, /^[A-Za-z0-9+=,.@:/_-]{2,1224}$/, 'Invalid STS external ID');
      allowed.set(entry.roleArn, entry.externalId ?? null);
    }
    targets.set(target, allowed);
  }
  return targets;
}

export function awsRoleContext(roles, roleArn, region) {
  const role = rolePattern.exec(roleArn);
  assert.ok(role && roles?.has(roleArn), 'Choose an AWS role approved for this Trustspan target');
  assert.ok(typeof region === 'string' && regionPattern.test(region) && role[1] === partition(region) && !/^us-iso/.test(region),
    'Choose an AWS Region in the enrolled role’s partition');
  return { account: role[2], externalId: roles.get(roleArn) };
}
