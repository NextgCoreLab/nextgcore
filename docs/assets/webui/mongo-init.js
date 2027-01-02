// MongoDB initialization script for NextGCore
// Creates indexes and initial data for the nextgcore database

// Switch to nextgcore database
db = db.getSiblingDB('nextgcore');

// Create indexes for subscribers collection
db.subscribers.createIndex({ "imsi": 1 }, { unique: true });
db.subscribers.createIndex({ "msisdn": 1 });

// Create indexes for NF instances
db.nfInstances.createIndex({ "nfInstanceId": 1 }, { unique: true });
db.nfInstances.createIndex({ "nfType": 1 });
db.nfInstances.createIndex({ "nfStatus": 1 });

// Create indexes for sessions
db.sessions.createIndex({ "supi": 1 });
db.sessions.createIndex({ "pduSessionId": 1 });
db.sessions.createIndex({ "dnn": 1 });

// Create indexes for policy data
db.policyData.createIndex({ "supi": 1 });

// WebUI accounts collection.
//
// Issue #118: this used to seed an "admin" account with the well-known password
// 1423, unconditionally, in every deployment that mounts this script -- including
// the shipped docker-compose stack. TS 33.117 §4.2.3.4.2.2 and TR 33.926 §5.3.6.8
// forbid shipping a predefined credential that grants privileged access; with the
// WebUI that account can read and write every subscriber's permanent key.
//
// The index is still created so the collection has its uniqueness constraint. No
// account is seeded: create the first admin explicitly with
//   node server/bin/create-admin.js <username>
db.accounts.createIndex({ "username": 1 }, { unique: true });

// No subscriber here has SMS. One that should have it gets, for example,
//   sms: { mo: true, mt: true }
// (docs-book/src/configuration/udr.md, "Short messages").
// Nor does one use the IMS, for which it gets
//   ims: { enabled: true }
// (docs-book/src/configuration/hss.md, "Cx: the HSS of an IMS").

// Insert test subscriber matching nextgsim UE config (IMSI: 999700000000001, PLMN 999-70)
db.subscribers.insertOne({
    imsi: "999700000000001",
    msisdn: ["821000000001"],
    security: {
        k: "465B5CE8B199B49FAA5F0A2EE238A6BC",
        opc: "E8ED289DEBA952E4283B54E88E6D834D",
        amf: "8000"
    },
    ambr: {
        uplink: { value: 1, unit: 3 },
        downlink: { value: 1, unit: 3 }
    },
    slice: [
        {
            sst: 1,
            default_indicator: true,
            session: [
                {
                    name: "internet",
                    type: 3,
                    qos: {
                        index: 9,
                        arp: {
                            priority_level: 8,
                            pre_emption_capability: 1,
                            pre_emption_vulnerability: 1
                        }
                    },
                    ambr: {
                        uplink: { value: 1, unit: 3 },
                        downlink: { value: 1, unit: 3 }
                    }
                }
            ]
        }
    ],
    access_restriction_data: 32,
    subscriber_status: 0,
    network_access_mode: 0,
    subscribed_rau_tau_timer: 12,
    created: new Date()
});

// Insert MINT secondary subscriber (Rel-18, TS 23.761) for nextgsim multi-SUPI.
// Same home PLMN (999-70) as the primary so both register over one gNB. The UE
// routes its "enterprise" DNN to this SUPI (mint_config.dnn_subscription_map in
// config/ue.yaml); the SMF resolves THIS subscriber's session for SUPI-2.
db.subscribers.insertOne({
    imsi: "999700000000002",
    msisdn: ["821000000002"],
    security: {
        k: "465B5CE8B199B49FAA5F0A2EE238A6BC",
        opc: "E8ED289DEBA952E4283B54E88E6D834D",
        amf: "8000"
    },
    ambr: {
        uplink: { value: 1, unit: 3 },
        downlink: { value: 1, unit: 3 }
    },
    slice: [
        {
            sst: 1,
            default_indicator: true,
            session: [
                {
                    name: "internet",
                    type: 3,
                    qos: {
                        index: 9,
                        arp: {
                            priority_level: 8,
                            pre_emption_capability: 1,
                            pre_emption_vulnerability: 1
                        }
                    },
                    ambr: {
                        uplink: { value: 1, unit: 3 },
                        downlink: { value: 1, unit: 3 }
                    }
                },
                {
                    name: "enterprise",
                    type: 3,
                    qos: {
                        index: 9,
                        arp: {
                            priority_level: 8,
                            pre_emption_capability: 1,
                            pre_emption_vulnerability: 1
                        }
                    },
                    ambr: {
                        uplink: { value: 1, unit: 3 },
                        downlink: { value: 1, unit: 3 }
                    }
                }
            ]
        }
    ],
    access_restriction_data: 32,
    subscriber_status: 0,
    network_access_mode: 0,
    subscribed_rau_tau_timer: 12,
    created: new Date()
});

// Insert additional test subscriber (IMSI: 001010123456789)
db.subscribers.insertOne({
    imsi: "001010123456789",
    msisdn: ["821012345678"],
    security: {
        k: "465B5CE8B199B49FAA5F0A2EE238A6BC",
        opc: "E8ED289DEBA952E4283B54E88E6183CA",
        amf: "8000"
    },
    ambr: {
        uplink: { value: 1, unit: 3 },      // 1 Gbps
        downlink: { value: 1, unit: 3 }      // 1 Gbps
    },
    slice: [
        {
            sst: 1,                          // eMBB
            default_indicator: true,
            session: [
                {
                    name: "internet",
                    type: 3,                 // IPv4v6
                    qos: {
                        index: 9,
                        arp: {
                            priority_level: 8,
                            pre_emption_capability: 1,
                            pre_emption_vulnerability: 1
                        }
                    },
                    ambr: {
                        uplink: { value: 1, unit: 3 },
                        downlink: { value: 1, unit: 3 }
                    }
                }
            ]
        }
    ],
    access_restriction_data: 32,
    subscriber_status: 0,
    network_access_mode: 0,
    subscribed_rau_tau_timer: 12,
    created: new Date()
});

print("NextGCore MongoDB initialization completed.");
print("No admin account seeded (issue #118). Create one: node server/bin/create-admin.js <username>");
print("Test subscriber created (IMSI: 001010123456789)");
