import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { digest, readJson } from './operator-evidence.mjs';
import { approveDeployment, deploymentScope, prepareDeploymentReport, proposeDeployment, sealDeploymentCheck,
  verifyDeployment } from './trust-certificate-deployment.mjs';
import { certificateBundle, linuxConfiguration, probeLinuxListener, runLinuxDeployment } from './trust-linux-deployment.mjs';
import { bigipBinding, inspectBigipCandidate, runBigipDeployment } from './trust-bigip-deployment.mjs';
import { azureGatewayBinding, inspectAzureGatewayCandidate, runAzureGatewayDeployment } from './trust-azure-gateway-deployment.mjs';

try {
  const [operation, ...args] = process.argv.slice(2);
  let result;
  switch (operation) {
    case 'bundle':
      assert.equal(args.length, 1);
      result = certificateBundle(args[0]);
      break;
    case 'configuration': {
      assert.equal(args.length, 2);
      const [identity, local] = args.map(readJson);
      if (identity.adapter === 'bigip') {
        result = { bindingSha256: bigipBinding(local) };
        break;
      }
      if (['azure-app-gateway', 'azure-apim'].includes(identity.adapter)) {
        result = { bindingSha256: azureGatewayBinding(identity.adapter, local) };
        break;
      }
      const config = linuxConfiguration(identity, local.directory, local.upstreamPort);
      result = { config, bindingSha256: digest(config) };
      break;
    }
    case 'propose':
    case 'approve': {
      assert.equal(args.length, 3);
      const enrollment = readJson(args[0]);
      const document = readJson(args[1]);
      const key = readFileSync(args[2]);
      result = operation === 'propose' ? proposeDeployment(enrollment, document, key) : approveDeployment(enrollment, document, key);
      break;
    }
    case 'candidate': {
      assert.equal(args.length, 3);
      const [enrollment, local] = args.slice(0, 2).map(readJson);
      const inspect = enrollment.adapter === 'bigip' ? inspectBigipCandidate : inspectAzureGatewayCandidate;
      result = await inspect(enrollment, local, args[2]);
      break;
    }
    case 'apply':
    case 'inspect': {
      assert.equal(args.length, 4);
      const [enrollment, local, input] = args.slice(0, 3).map(readJson);
      const run = enrollment.adapter === 'bigip' ? runBigipDeployment :
        ['azure-app-gateway', 'azure-apim'].includes(enrollment.adapter) ? runAzureGatewayDeployment : runLinuxDeployment;
      result = await run(operation, enrollment, local, input, readFileSync(args[3]));
      break;
    }
    case 'probe': {
      assert.equal(args.length, 5);
      const [enrollmentFile, observer, caFile, receiptFile, keyFile] = args;
      const enrollment = readJson(enrollmentFile);
      deploymentScope(enrollment);
      const actor = enrollment.observers.find(item => item.id === observer);
      assert.ok(actor, 'Select an enrolled observer');
      const receipt = readJson(receiptFile);
      const observation = await probeLinuxListener(enrollment, actor.address, readFileSync(caFile));
      result = sealDeploymentCheck(enrollment, receipt, observer, observation, readFileSync(keyFile));
      break;
    }
    case 'report':
      assert.ok(args.length >= 3 && args.length <= 5);
      result = prepareDeploymentReport(...args.slice(0, 3).map(readJson), args.slice(3).map(readJson));
      break;
    case 'verify':
      assert.equal(args.length, 2);
      result = verifyDeployment(...args.map(readJson));
      break;
    default:
      throw new Error('Choose bundle, configuration, candidate, propose, approve, apply, inspect, probe, report or verify');
  }
  process.stdout.write(JSON.stringify(result) + '\n');
} catch (error) {
  process.stderr.write(error.message.split('\n')[0] + '\n');
  process.exitCode = 2;
}
