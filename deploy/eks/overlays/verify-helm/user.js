// Run by the image of MongoDB at its first start, as root: the user that the NFs have.
db.getSiblingDB('nextgcore').createUser({
  user: 'nextgcore',
  pwd: process.env.DB_PASSWORD,
  roles: [{role: 'readWrite', db: 'nextgcore'}],
});
