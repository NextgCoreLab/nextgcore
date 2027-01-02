const express = require('express');
const router = express.Router();

const restify = require('express-restify-mongoose')

const Subscriber = require('../models/subscriber');

// What the HSS keeps about the registration of a deleted subscriber in the IMS (#3866). The
// subscriber is gone already, so a failure here is a line in the log only.
function forgetImsRegistration(req, res, next) {
  if (!req.params.id) return next();
  Subscriber.db.collection('ims_registrations')
    .deleteOne({ _id: `imsi-${req.params.id}` })
    .catch(e => console.warn(`The IMS registration of a deleted subscriber is left: ${e.name}`))
    .then(() => next());
}

restify.serve(router, Subscriber, {
  prefix: '',
  version: '',
  idProperty: 'imsi',
  postDelete: forgetImsRegistration
});

const Profile = require('../models/profile');
restify.serve(router, Profile, {
  prefix: '',
  version: ''
});

const Account = require('../models/account');
restify.serve(router, Account, {
  prefix: '',
  version: '',
  idProperty: 'username'
});

module.exports = router;