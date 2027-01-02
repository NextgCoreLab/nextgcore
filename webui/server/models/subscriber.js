const mongoose = require('mongoose');
const Schema = mongoose.Schema;
require('mongoose-long')(mongoose);

const Subscriber = new Schema({

  schema_version: {
    $type: Number,
    default: 1  // Current Schema Version
  },

  imsi: { $type: String, unique: true, required: true },

  msisdn: [ String ],
  imeisv: [ String ],
  mme_host: [ String ],
  mme_realm: [ String ],
  purge_flag: [ Boolean ],

  security: {
    k: String,
    op: String,
    opc: String,
    amf: String,
    rand: String,
    sqn: Schema.Types.Long,
    // TS 29.505 nswoAllowed (#2657): an edit keeps it.
    nswoAllowed: Boolean
  },

  ambr: {
    downlink: { value: Number, unit: Number },
    uplink: { value: Number, unit: Number }
  },

  slice: [{
    sst: { $type: Number, required: true },
    sd: String,
    default_indicator: Boolean,
    session: [{
      name: { $type: String, required: true }, // DNN or APN
      type: Number,
      qos: {
        index: Number, // 5QI or QCI
        arp: {
          priority_level: Number,
          pre_emption_capability: Number,
          pre_emption_vulnerability: Number,
        }
      },
      ambr: {
        downlink: { value: Number, unit: Number },
        uplink: { value: Number, unit: Number }
      },
      ue: {
        ipv4: String,
        ipv6: String
      },
      smf: {
        ipv4: String,
        ipv6: String
      },
      pcc_rule: [{
        flow: [{
          direction: Number,
          description: String
        }],
        qos: {
          index: Number, // 5QI or QCI
          arp: {
            priority_level: Number,
            pre_emption_capability: Number,
            pre_emption_vulnerability: Number,
          },
          mbr: {
            downlink: { value: Number, unit: Number },
            uplink: { value: Number, unit: Number }
          },
          gbr: {
            downlink: { value: Number, unit: Number },
            uplink: { value: Number, unit: Number }
          },
        },
      }],

      lbo_roaming_allowed: Boolean,
      // Networks behind the UE, "192.0.2.0/24" and "2001:db8::/32" (TS 23.501 5.6.14).
      ipv4_framed_routes: { $type: [String], default: undefined },
      ipv6_framed_routes: { $type: [String], default: undefined },
      // Limits of an Ethernet session (type 5): "02-00-00-00-00-0A", and VlanTagValue objects
      // of TS 29.503.
      allowed_mac_addresses: { $type: [String], default: undefined },
      allowed_vlan_tags: { $type: [Schema.Types.Mixed], default: undefined },
      // A DN-AAA server authenticates the UE (DnnConfiguration.secondaryAuth, TS 29.503).
      // Not Boolean, which would make true or false of other values in silence.
      secondary_auth: {
        $type: Schema.Types.Mixed,
        validate: {
          validator: v => v == null || typeof v === 'boolean',
          message: 'secondary_auth must be true or false'
        }
      },
      // nextgcore #264: DnnInfo.defaultDnnIndicator (TS 29.503). Which DNN a UE
      // gets inside this slice when it requests none (TS 23.501 5.6.1). Distinct
      // from the slice-level `default_indicator` above, which picks the slice.
      default_dnn_indicator: Boolean

    }]
  }],

  access_restriction_data: {
    $type: Number,
    default: 32 // Handover to Non-3GPP Access Not Allowed
  },
  subscriber_status: {
    $type: Number,
    default: 0  // Service Granted
  },
  operator_determined_barring: {
    $type: Number,
    default: 0 // Bit of TS 29.272 7.3.30, used when subscriber_status is 1
  },
  network_access_mode: {
    $type: Number,
    default: 0 // Packet and Circuit
  },
  subscribed_rau_tau_timer: {
    $type: Number,
    default: 12 // minites
  },
  // User consent by purpose (TS 29.503 UcSubscriptionData). None is set by default.
  user_consent: ['ANALYTICS', 'MODEL_TRAINING', 'NW_CAP_EXPOSURE', 'EDGEAPP_UE_LOCATION', 'ENERGY']
    .reduce((purposes, purpose) => ({
      ...purposes,
      [purpose]: { $type: String, enum: ['CONSENT_GIVEN', 'CONSENT_NOT_GIVEN'] }
    }), {}),
  // Closed Access Groups by PLMN, '001-01' (TS 29.503 CagInfo). None is set by default.
  cag_infos: {
    $type: Map,
    // A schema of its own: mongoose would read a plain object without the typeKey.
    of: new Schema({
      allowedCagList: [{ $type: String, match: /^[A-Fa-f0-9]{8}$/ }],
      cagOnlyIndicator: Boolean
    }, { typeKey: '$type', _id: false })
  },
  // Short messages (#3865): may send (mo) and receive (mt), and each barred for now. None
  // without it.
  sms: {
    mo: Boolean,
    mt: Boolean,
    mo_barred: Boolean,
    mt_barred: Boolean
  },
  // The subscriber uses the IMS over Cx (#3866). None without it.
  ims: {
    enabled: Boolean
  },
  // Steering of roaming, { steeringContainer, ackInd } (TS 29.503 SorInfo), and UE parameters
  // update, { upuDataList, upuAckInd } (TS 29.503 UpuInfo). The UDR checks them.
  sor_info: Schema.Types.Mixed,
  upu_info: Schema.Types.Mixed,
  // More members of the am-data (TS 29.503 AccessAndMobilitySubscriptionData), for example
  // { forbiddenAreas: [{ tacs: ['000002'] }], rfspIndex: 3 }. The UDR checks them.
  am_data: Schema.Types.Mixed

}, { typeKey: '$type' });

module.exports = mongoose.model('Subscriber', Subscriber);
