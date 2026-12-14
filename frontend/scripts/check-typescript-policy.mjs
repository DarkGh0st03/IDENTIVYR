// Verifies that the TypeScript compatibility policy (typescript-policy.json) still matches the
// installed Angular toolchain. Fails when Angular changes major version or its TypeScript peer
// range changes, so that the Dependabot ignore rule for typescript is reconsidered (ADR-031).
import { readFileSync } from 'node:fs';

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));

const policy = read('../typescript-policy.json');
const pkg = read('../package.json');
const build = read('../node_modules/@angular/build/package.json');
const compilerCli = read('../node_modules/@angular/compiler-cli/package.json');
const typescript = read('../node_modules/typescript/package.json');

const failures = [];
const angularMajor = Number(pkg.dependencies['@angular/core'].replace(/^[^0-9]*/, '').split('.')[0]);

if (angularMajor !== policy.reviewedForAngularMajor) {
  failures.push(`Angular major is ${angularMajor}, but the policy was reviewed for ${policy.reviewedForAngularMajor}.`);
}
for (const [name, manifest] of [['@angular/build', build], ['@angular/compiler-cli', compilerCli]]) {
  const range = manifest.peerDependencies?.typescript;
  if (range !== policy.angularTypescriptPeerRange) {
    failures.push(`${name} requires typescript "${range}", policy records "${policy.angularTypescriptPeerRange}".`);
  }
}
if (!typescript.version.startsWith(`${policy.allowedTypescriptMinor}.`)) {
  failures.push(`Installed typescript ${typescript.version} is outside the allowed ${policy.allowedTypescriptMinor}.x line.`);
}

if (failures.length > 0) {
  console.error('TypeScript compatibility policy must be reviewed:');
  failures.forEach((f) => console.error(`- ${f}`));
  console.error('Update frontend/typescript-policy.json, the typescript ignore rule in .github/dependabot.yml and ADR-031 together.');
  process.exit(1);
}
console.log(`TypeScript policy OK: Angular ${angularMajor}, typescript ${typescript.version}, peer range "${policy.angularTypescriptPeerRange}".`);
