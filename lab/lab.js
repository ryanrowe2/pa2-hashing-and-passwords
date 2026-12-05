'use strict';
const get = id => document.getElementById(id);
const selector = get('message');
const reference = EXAMPLES.find(example => example.id === 'abc');
function countDifferentBits(a, b) {
  let count = 0;
  for (let i = 0; i < a.length; i += 2) {
    let xor = Number.parseInt(a.slice(i, i + 2), 16) ^ Number.parseInt(b.slice(i, i + 2), 16);
    while (xor) { count += xor & 1; xor >>>= 1; }
  }
  return count;
}
function render() {
  const example = EXAMPLES.find(item => item.id === selector.value) || reference;
  const diff = countDifferentBits(example.digest, reference.digest);
  get('literal').textContent = example.message === '' ? '∅ (empty)' : example.message.replace('\n', '␊');
  get('note').textContent = example.note;
  get('bytes').replaceChildren();
  for (const value of example.bytes) {
    const element = document.createElement('span');
    element.className = 'byte';
    element.textContent = value.toString(16).toUpperCase().padStart(2, '0');
    get('bytes').append(element);
  }
  if (!example.bytes.length) get('bytes').textContent = 'No input bytes';
  get('length').textContent = `${example.bytes.length} byte${example.bytes.length === 1 ? '' : 's'} · ${example.bytes.length * 8} bits`;
  get('digest').replaceChildren();
  for (let offset = 0; offset < example.digest.length; offset += 8) {
    const group = document.createElement('span');
    group.textContent = example.digest.slice(offset, offset + 8);
    get('digest').append(group);
  }
  get('difference').textContent = String(diff);
  get('percent').textContent = (diff / 256 * 100).toFixed(1) + '%';
  const matrix = get('matrix');
  matrix.replaceChildren();
  for (let i = 0; i < 64; i++) {
    const xor = Number.parseInt(example.digest[i], 16) ^ Number.parseInt(reference.digest[i], 16);
    for (let bit = 3; bit >= 0; bit--) {
      const cell = document.createElement('span');
      const changed = Boolean(xor & (1 << bit));
      cell.className = changed ? 'changed' : 'same';
      cell.title = 'Bit ' + (i * 4 + 4 - bit) + ': ' + (changed ? 'different' : 'same');
      matrix.append(cell);
    }
  }
  get('progress').setAttribute('aria-valuenow', String(diff));
  get('bar').style.width = `${diff / 256 * 100}%`;
  get('comparison-note').textContent = ({abc: 'Choose another message to compare its hash with abc.', abb: 'One input bit changes, yet 124 output bits differ (48.4%).', ABC: 'Changing the case of three ASCII letters changes three input bits and 126 output bits.', empty: 'An empty message still has a 256-bit SHA-256 digest.', unicode: 'SHA-256 hashes the UTF-8 bytes of é, not its visual appearance.', newline: 'Adding a single newline changes the digest even though the visible letters are the same.'})[example.id];
  get('announcement').textContent = `${example.label}. ${example.bytes.length} input bytes. ${diff} digest bits differ from abc.`;
}
selector.addEventListener('change', render);
render();
