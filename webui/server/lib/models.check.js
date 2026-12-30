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

const owner = { subscriber: { imsi: '001010000000001' } };

// #3961: the members of a CagInfo.
const cag = list => new models.subscriber(Object.assign({
  cag_infos: { '001-01': { allowedCagList: list, cagOnlyIndicator: true } }
}, owner.subscriber));
const info = JSON.parse(JSON.stringify(cag(['0000000A']))).cag_infos;
assert.deepStrictEqual(info, { '001-01': { allowedCagList: ['0000000A'], cagOnlyIndicator: true } });
assert.strictEqual(cag(['0000000A']).validateSync(), undefined);
assert(cag(['A']).validateSync());
console.log('models: ok');
