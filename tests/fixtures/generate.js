'use strict';
/**
 * Maakt testgegevens voor het PHP-pakket met de simulatorkaart van de app.
 * Gebruik (vanuit de root van de repository): node packages/php/tests/fixtures/generate.js
 */
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { CardManager } = require('../../../../src/main/card/manager');
const { Broker } = require('../../../../src/main/bridge/broker');
const { PermissionStore } = require('../../../../src/main/bridge/permissions');
const { BelgianEid } = require('../../../../src/main/card/beid');
const pseudonym = require('../../../../src/main/crypto/pseudonym');
const { fakeUi } = require('../../../../test/helpers/fake-ui');

class Mon extends EventEmitter { start() {} stop() {} }
const pem = (der) => new crypto.X509Certificate(der).toString();
const keyPem = (k) => k.export({ type: 'pkcs8', format: 'pem' });

(async () => {
  const out = { note: 'Gemaakt met de simulatorkaart van eIDtail; fictieve gegevens en een test-PKI.', cards: {} };
  for (const keyType of ['rsa', 'ec']) {
    const cards = new CardManager({ monitor: new Mon() });
    cards.start();
    cards.insertDemoCard({ keyType });
    await cards.waitForCard(5000);
    const sim = cards.readers.get('eIDtail demolezer (SPECIMEN)').transport;
    const broker = new Broker({ cards, permissions: new PermissionStore(null), ui: fakeUi(), version: 'fixture' });
    const challenge = crypto.randomBytes(24).toString('base64url');
    const auth = await broker.handle({ id: 1, method: 'authenticate', params: { challenge }, origin: 'https://login.voorbeeld.be' });
    const read = await new BelgianEid(sim).read({ identity: true, nationalNumber: true, address: true, raw: true });
    const content = Buffer.from(`Testdocument ${keyType}\n`);
    const hashName = keyType === 'ec' ? 'SHA-384' : 'SHA-256';
    const signed = await broker.handle({ id: 2, method: 'sign', params: { digest: crypto.createHash(hashName.replace('-', '').toLowerCase()).update(content).digest('base64'), hashAlgorithm: hashName, format: 'cms' }, origin: 'https://docs.voorbeeld.be' });
    const nn = read.person.nationalNumber;
    out.cards[keyType] = {
      root: pem(sim.rootCertificate),
      ca: pem(sim.testPki.caCertificate),
      caKey: keyPem(sim.testPki.caKey),
      authentication: { challenge, response: auth.result },
      identity: { raw: read.raw, expected: { surname: read.person.surname, firstNames: read.person.firstNames, nationalNumber: nn, zipCode: read.address.zipCode, dateOfBirth: read.person.dateOfBirth } },
      cms: { content: content.toString('base64'), signature: signed.result.cms },
      pseudonym: { origin: 'https://login.voorbeeld.be', nationalNumber: nn, value: (await pseudonym.derive({ nationalNumber: nn, country: 'BE', origin: 'https://login.voorbeeld.be' })).value },
    };
    cards.stop();
  }
  fs.writeFileSync(path.join(__dirname, 'simulator.json'), `${JSON.stringify(out, null, 2)}\n`);
  console.log('testgegevens geschreven');
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
