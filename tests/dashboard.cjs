// Optional DOM test against the embedded frontend and a real isolated kernel.
const {JSDOM} = require('jsdom');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const url = 'http://127.0.0.1:51821/';
const credentials = Buffer.from('admin:' + fs.readFileSync(process.argv[2], 'utf8')).toString('base64');
const requests = [];
async function api(path, options = {}) {
  requests.push(path);
  return fetch(new URL(path, url), {...options, headers: {...options.headers, Authorization:'Basic ' + credentials}});
}
async function wait(test, label) {
  for (let n = 0; n < 150; n++) {
    if (test()) return;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  throw Error('Timed out waiting for ' + label);
}
async function main() {
  const html = await (await api('/')).text();
  const dom = new JSDOM(html, {url, runScripts:'dangerously', pretendToBeVisual:true,
    beforeParse(w) {
      w.fetch = api;
      w.AbortController = AbortController;
      w.HTMLDialogElement.prototype.showModal = function () {this.open = true;};
      w.HTMLDialogElement.prototype.close = function () {this.open = false; this.dispatchEvent(new w.Event('close'));};
    }
  });
  const el = id => dom.window.document.getElementById(id);
  const click = id => el(id).click();
  const action = name => dom.window.document.querySelector('[data-action="'+name+'"]').click();
  try {
    await wait(() => el('wizard-dialog').open, 'first peer setup');
    click('wizard-next');
    el('wizard-name-input').value = 'alpha';
    click('wizard-create');
    await wait(() => !el('wizard-step-3').hidden, 'created peer');
    click('wizard-finish');
    action('rename');
    el('rename-input').value = 'office';
    click('rename-save');
    await wait(() => dom.window.document.querySelector('.peer-name')?.textContent === 'office', 'renamed peer');
    action('rotate');
    click('rotate-submit');
    await wait(() => !el('rotate-dialog').open, 'rotation');
    click('settings-btn');
    el('settings-listen').value = '52000';
    click('settings-save');
    await wait(() => el('iface-listen').textContent === '52000', 'listen port');
    click('backup-create');
    await wait(() => el('backup-result').textContent.startsWith('backup-'), 'backup');
    assert(!requests.includes('/config') && !requests.includes('/qr'));
    assert(dom.window.document.querySelector('#traffic-chart polyline'));
    console.log('PASS onboarding, rename, rotation, settings, backup, chart and no automatic secret exports');
  } finally {dom.window.close();}
}
main().catch(e => {console.error(e.message);process.exitCode=1;});
