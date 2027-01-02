'use strict';
// node webui/server/lib/subscriber-delete.check.js  -- exits non-zero on failure (#3866). It needs
// the packages, as models.check.js does, and no database.
const assert = require('assert');
const http = require('http');
const express = require('express');
const mongoose = require('mongoose');
const routes = require('../routes/db');

// The store: one subscriber, and what is deleted beside it.
const IMSI = '001010000000001';
let subscribers, deleted, fails;
mongoose.Query.prototype.exec = async function () {
  const { imsi } = Object.assign({}, ...(this.getFilter().$and || [{}]));
  return subscribers.delete(imsi) ? { imsi } : null;
};
mongoose.connection.collection = name => ({
  deleteOne: async filter => {
    deleted.push([name, filter]);
    if (fails) throw new Error(IMSI);
  }
});
const warnings = [];
console.warn = line => warnings.push(line);

const app = express();
app.use(routes);
const server = app.listen(0, '127.0.0.1', async () => {
  const remove = imsi => new Promise((resolve, reject) => {
    const { port } = server.address();
    const path = `/Subscriber/${imsi}`;
    http.request({ host: '127.0.0.1', port, path, method: 'DELETE' }, res => {
      res.resume();
      resolve(res.statusCode);
    }).on('error', reject).end();
  });
  try {
    for (fails of [false, true]) {
      subscribers = new Set([IMSI]);
      deleted = [];
      assert.strictEqual(await remove(IMSI), 204);
      assert.deepStrictEqual(deleted, [['ims_registrations', { _id: `imsi-${IMSI}` }]]);
      assert.strictEqual(warnings.length, fails ? 1 : 0);
      // One that is not there.
      assert.strictEqual(await remove('001010000000002'), 404);
      assert.strictEqual(deleted.length, 1);
    }
    assert(!warnings[0].includes(IMSI), warnings[0]);
    console.log('subscriber-delete: ok');
  } catch (e) {
    console.error(e);
    process.exitCode = 1;
  }
  server.close();
});
