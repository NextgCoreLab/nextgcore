db = db.getSiblingDB('nextgcore');
db.subscribers.createIndex({ "imsi": 1 }, { unique: true });
db.subscribers.createIndex({ "msisdn": 1 });
db.nfInstances.createIndex({ "nfInstanceId": 1 }, { unique: true });
db.nfInstances.createIndex({ "nfType": 1 });
db.nfInstances.createIndex({ "nfStatus": 1 });
db.sessions.createIndex({ "supi": 1 });
db.sessions.createIndex({ "pduSessionId": 1 });
db.sessions.createIndex({ "dnn": 1 });
db.policyData.createIndex({ "supi": 1 });
db.accounts.createIndex({ "username": 1 }, { unique: true });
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
    slice: [{
        sst: 1,
        default_indicator: true,
        session: [{
            name: "internet",
            type: 3,
            qos: { index: 9, arp: { priority_level: 8, pre_emption_capability: 1, pre_emption_vulnerability: 1 } },
            ambr: { uplink: { value: 1, unit: 3 }, downlink: { value: 1, unit: 3 } }
        }]
    }],
    access_restriction_data: 32,
    subscriber_status: 0,
    network_access_mode: 0,
    subscribed_rau_tau_timer: 12,
    created: new Date()
});
db.subscribers.insertOne({
    imsi: "001010123456789",
    msisdn: ["821012345678"],
    security: {
        k: "465B5CE8B199B49FAA5F0A2EE238A6BC",
        opc: "E8ED289DEBA952E4283B54E88E6183CA",
        amf: "8000"
    },
    ambr: {
        uplink: { value: 1, unit: 3 },
        downlink: { value: 1, unit: 3 }
    },
    slice: [{
        sst: 1,
        default_indicator: true,
        session: [{
            name: "internet",
            type: 3,
            qos: { index: 9, arp: { priority_level: 8, pre_emption_capability: 1, pre_emption_vulnerability: 1 } },
            ambr: { uplink: { value: 1, unit: 3 }, downlink: { value: 1, unit: 3 } }
        }]
    }],
    access_restriction_data: 32,
    subscriber_status: 0,
    network_access_mode: 0,
    subscribed_rau_tau_timer: 12,
    created: new Date()
});
print("NextGCore MongoDB initialization completed.");
