import { restorationCLI } from './release-restore.mjs';

try {
  await restorationCLI(process.argv.slice(2));
} catch (error) {
  console.error(error.cmd ? 'Failed to read the enrolled Argo CD application' : error.message.split('\n')[0]);
  process.exitCode = 2;
}
