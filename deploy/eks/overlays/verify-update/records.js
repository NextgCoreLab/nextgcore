// Every value of every subscriber as `IMSI PATH HASH`, a line each. The value itself is not printed, as
// keys are among them, but the SQN is: it goes on with each authentication.
const {createHash} = require('crypto');
const walk = (v, path, out) => {
  const inner = v && typeof v === 'object' && !v._bsontype && !(v instanceof Date) ? Object.keys(v) : [];
  inner.forEach((k) => walk(v[k], path ? `${path}.${k}` : k, out));
  if (!inner.length) out(path, EJSON.stringify({v}));
};
db.getSiblingDB('nextgcore').subscribers.find().sort({imsi: 1}).forEach((s) => walk(s, '', (path, v) =>
  print(s.imsi, path, path === 'security.sqn' ? String(s.security.sqn) : createHash('sha256').update(v).digest('hex').slice(0, 16))));
