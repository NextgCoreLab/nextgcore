'use strict';
// node webui/server/lib/models.check.js  -- exits non-zero on failure (#3961). Unlike the other
// checks here it needs the packages: run `npm ci` in webui first. It needs no database.
const assert = require('assert');
const fs = require('fs');
const path = require('path');

const dir = path.join(__dirname, '../models');
const files = fs.readdirSync(dir).filter(f => f.endsWith('.js'));
assert(files.length > 0);
const models = {};
for (const file of files) models[path.basename(file, '.js')] = require(path.join(dir, file));

const session = more => ({ slice: [{ sst: 1, session: [Object.assign({ name: 'office' }, more)] }] });
const owner = { subscriber: { imsi: '001010000000001' }, profile: { title: 'office' } };

// #3947: a session keeps its secondary_auth, and one that is no answer is not made into one.
for (const name of ['subscriber', 'profile']) {
  for (const value of [undefined, true, false, null, 'true', 'no', '', 0, 1]) {
    const more = value === undefined ? {} : { secondary_auth: value };
    const record = new models[name](Object.assign(session(more), owner[name]));
    const kept = record.toObject().slice[0].session[0];
    assert.strictEqual(kept.secondary_auth, value, `${name} ${value}`);
    assert.strictEqual('secondary_auth' in kept, value !== undefined, name);
    const right = value == null || typeof value === 'boolean';
    const error = record.validateSync();
    assert.strictEqual(error === undefined, right, `${name} ${value}: ${error}`);
    assert(right || /secondary_auth must be true or false/.test(error.message), error);
  }
}

// #3961: the members of a CagInfo.
const cag = list => new models.subscriber(Object.assign({
  cag_infos: { '001-01': { allowedCagList: list, cagOnlyIndicator: true } }
}, owner.subscriber));
const info = JSON.parse(JSON.stringify(cag(['0000000A']))).cag_infos;
assert.deepStrictEqual(info, { '001-01': { allowedCagList: ['0000000A'], cagOnlyIndicator: true } });
assert.strictEqual(cag(['0000000A']).validateSync(), undefined);
assert(cag(['A']).validateSync());

// #3865: a subscriber keeps the SMS service, and one without it does not get an empty one.
const sms = value => new models.subscriber(Object.assign(value && { sms: value }, owner.subscriber));
const service = { mo: true, mt: true, mt_barred: false };
assert.deepStrictEqual(JSON.parse(JSON.stringify(sms(service))).sms, service);
assert.strictEqual(JSON.parse(JSON.stringify(sms({}))).sms, undefined);
assert(sms({ mo: 'sometimes' }).validateSync());

// #3866: the same for the IMS.
const ims = value => new models.subscriber(Object.assign(value && { ims: value }, owner.subscriber));
assert.deepStrictEqual(JSON.parse(JSON.stringify(ims({ enabled: true }))).ims, { enabled: true });
assert.strictEqual(JSON.parse(JSON.stringify(ims({}))).ims, undefined);
assert(ims({ enabled: 'sometimes' }).validateSync());
console.log('models: ok');
