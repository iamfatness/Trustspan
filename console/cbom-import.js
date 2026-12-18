const maxImports = 8;
const maxSelection = 24;

function selectableAssets(bom) {
  const pending = [...(Array.isArray(bom.components) ? bom.components : []), bom.metadata?.component];
  const references = new Map();
  while (pending.length) {
    const component = pending.pop();
    const ref = component?.['bom-ref'];
    for (const child of Array.isArray(component?.components) ? component.components : []) pending.push(child);
    if (typeof ref !== 'string' || !ref || ref.length > 512) continue;
    if (references.has(ref)) {
      references.set(ref, null);
      continue;
    }
    const crypto = component.cryptoProperties;
    const certificate = crypto?.assetType === 'certificate' && /^(?:x\.509|x509)$/i.test(crypto.certificateProperties?.certificateFormat ?? '');
    const publicKey = crypto?.assetType === 'related-crypto-material' && crypto.relatedCryptoMaterialProperties?.type === 'public-key';
    const fingerprints = new Set((Array.isArray(component.hashes) ? component.hashes : [])
      .filter(item => item?.alg === 'SHA-256').map(item => typeof item.content === 'string' ? item.content.toLowerCase() : ''));
    const [digest] = fingerprints;
    references.set(ref, component.type === 'cryptographic-asset' && (certificate || publicKey) &&
      fingerprints.size === 1 && /^[a-f0-9]{64}$/.test(digest) ?
      { ref, name: typeof component.name === 'string' && component.name ? component.name : ref,
        kind: certificate ? 'X.509 certificate' : 'Public key', digest } : null);
  }
  return [...references.values()].filter(Boolean);
}

export function mountCbomImport(form, paths, workflow, put) {
  const panel = put(form, 'details', '', 'trust-draft trust-cbom-import');
  put(panel, 'summary', 'CycloneDX declarations');
  put(panel, 'p', 'Declare X.509 certificates and public keys for required paths. Signed probes record observed use separately.', 'meta');

  const descriptions = new Map(paths.map(({ id, name }) => [id, name]));
  const kept = (workflow?.cbomDeclarations ?? []).map(({ path, bomSha256, assets }) => {
    const choice = put(panel, 'label', 'Keep ' + (descriptions.get(path) ?? 'path ' + path.slice(0, 12)) +
      ' · ' + bomSha256.slice(0, 12), 'trust-field');
    const check = put(choice, 'input', '');
    check.type = 'checkbox';
    check.checked = true;
    const item = put(panel, 'ul', '', 'trust-paths trust-cbom-assets');
    for (const { kind, digest } of assets) put(item, 'li', (kind === 'certificate' ? 'X.509 certificate' : 'Public key') +
      ' · ' + digest, 'meta');
    return { path, bomSha256, check };
  });
  const queued = put(panel, 'ul', '', 'trust-paths');
  const pathChoice = put(put(panel, 'label', 'Required path', 'trust-field'), 'select', '');
  const pathStatus = put(panel, 'p', '', 'meta');
  const file = put(put(panel, 'label', 'CycloneDX 1.6 JSON file', 'trust-field'), 'input', '');
  file.type = 'file';
  file.accept = '.json,application/json';
  const choices = put(panel, 'fieldset', '', 'trust-cbom-assets');
  put(choices, 'legend', 'Components to declare');
  choices.hidden = true;
  const candidates = put(choices, 'div', '');
  const actions = put(panel, 'div', '', 'trust-cbom-actions');
  const add = put(actions, 'button', 'Add declaration', 'plain');
  add.type = 'button';
  add.disabled = true;
  const clear = put(actions, 'button', 'Clear file', 'plain');
  clear.type = 'button';
  clear.hidden = true;
  const status = put(panel, 'p', '', 'meta');
  status.setAttribute('role', 'status');

  const staged = new Map();
  for (const { check } of kept) check.addEventListener('change', () => {
    status.textContent = staged.size || kept.some(({ check }) => !check.checked && !check.disabled) ?
      'Declaration changes pending. Confirm required paths to save.' : '';
  });
  let inventory;
  let checkboxes = [];
  function showSelectedPath() {
    pathStatus.textContent = descriptions.get(pathChoice.value) ?? 'Select a required workflow path to add an inventory.';
  }
  function availablePaths() {
    const selection = pathChoice.value;
    const available = paths.filter(({ check }) => check.checked);
    pathChoice.replaceChildren();
    for (const { id, destination } of available) {
      put(pathChoice, 'option', destination).value = id;
    }
    if (available.some(entry => entry.id === selection)) pathChoice.value = selection;
    pathChoice.disabled = !available.length;
    file.disabled = !available.length;
    for (const entry of kept) entry.check.disabled = !available.some(({ id }) => id === entry.path);
    add.disabled = !available.length || !inventory || !checkboxes.some(({ check }) => check.checked);
    showSelectedPath();
  }
  pathChoice.addEventListener('change', showSelectedPath);
  for (const { check } of paths) check.addEventListener('change', availablePaths);
  availablePaths();

  function clearChoices() {
    inventory = undefined;
    checkboxes = [];
    candidates.replaceChildren();
    choices.hidden = true;
    add.disabled = true;
  }

  clear.addEventListener('click', () => {
    file.value = '';
    clear.hidden = true;
    clearChoices();
    status.textContent = 'File cleared.';
    (file.disabled ? panel.querySelector('summary') : file).focus();
  });

  file.addEventListener('change', async () => {
    clearChoices();
    status.textContent = '';
    const selected = file.files[0];
    clear.hidden = !selected;
    if (!selected) return;
    status.textContent = 'Reading the inventory…';
    try {
      if (selected.size > 512 * 1024) throw new Error('Choose a JSON inventory under 512 KiB.');
      const raw = await selected.text();
      if (file.files[0] !== selected) return;
      let bom;
      try { bom = JSON.parse(raw); } catch { throw new Error('Choose a valid JSON inventory.'); }
      if (bom?.bomFormat !== 'CycloneDX' || bom.specVersion !== '1.6') throw new Error('Choose a CycloneDX 1.6 inventory.');
      const assets = selectableAssets(bom);
      if (!assets.length) throw new Error('Choose an inventory with an X.509 certificate or public key that has a SHA-256 fingerprint.');
      inventory = bom;
      checkboxes = assets.map(({ ref, name, kind, digest }) => {
        const label = put(candidates, 'label', '', 'trust-field');
        const check = put(label, 'input', '');
        check.type = 'checkbox';
        check.value = ref;
        const description = put(label, 'span', '');
        put(description, 'strong', name);
        put(description, 'span', kind + ' · ' + digest.slice(0, 12), 'meta');
        return { check, name, kind, digest };
      });
      choices.hidden = false;
      status.textContent = 'Select up to 24 components, then add the declaration.';
    } catch (error) {
      if (file.files[0] !== selected) return;
      file.value = '';
      clear.hidden = true;
      status.textContent = error.message;
    }
  });
  choices.addEventListener('change', availablePaths);

  add.addEventListener('click', () => {
    const selected = checkboxes.filter(({ check }) => check.checked);
    const componentRefs = selected.map(({ check }) => check.value);
    if (componentRefs.length > maxSelection || staged.size >= maxImports) {
      status.textContent = componentRefs.length > maxSelection ?
        'Select up to 24 components per declaration.' : 'Remove a pending declaration before adding another.';
      return;
    }
    const path = pathChoice.value;
    const item = put(queued, 'li', '', 'trust-path');
    put(item, 'p', file.files[0].name + ' · ' + descriptions.get(path), 'meta');
    const components = put(item, 'ul', '', 'trust-paths');
    for (const { name, kind, digest } of selected) {
      put(components, 'li', name + ' · ' + kind + ' · ' + digest.slice(0, 12), 'meta');
    }
    const remove = put(item, 'button', 'Remove pending declaration', 'plain');
    remove.type = 'button';
    remove.addEventListener('click', () => {
      staged.delete(item);
      item.remove();
      status.textContent = 'Pending declaration removed.';
      (file.disabled ? panel.querySelector('summary') : file).focus();
    });
    staged.set(item, { path, bom: inventory, componentRefs });
    file.value = '';
    clear.hidden = true;
    clearChoices();
    status.textContent = 'Declaration pending. Confirm required paths to save.';
    remove.focus();
  });

  return requiredPaths => {
    if (file.files.length) {
      panel.open = true;
      file.focus();
      throw new Error('Add the selected inventory as a declaration or clear the file before confirming.');
    }
    const add = [...staged.values()];
    if (add.some(entry => !requiredPaths.includes(entry.path))) {
      panel.open = true;
      throw new Error('Include the paths for pending CycloneDX declarations or remove those declarations before confirming.');
    }
    if (!add.length && kept.every(entry => entry.check.checked || entry.check.disabled)) return undefined;
    const keep = kept.filter(entry => entry.check.checked && requiredPaths.includes(entry.path))
      .map(({ path, bomSha256 }) => ({ path, bomSha256 }));
    return { revision: workflow?.version ?? null, keep, add };
  };
}
