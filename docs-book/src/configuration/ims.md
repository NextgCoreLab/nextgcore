# Voice over IMS

Voice calls over the 5G core (#3866): Kamailio as the P-CSCF, the I-CSCF and the S-CSCF, an HSS for Cx, and a setting in the AMF, the SMF and the PCF.

## Voice on and off

Voice is **off** in every deployment until you switch it on:

| Deployment | With voice | Without voice |
|---|---|---|
| Docker Compose (`docker/rust`) | `docker compose -f docker-compose.yml -f docker-compose.ims.yml up -d` | `docker compose up -d` |
| Helm | `--set ims.enabled=true` | `--set ims.enabled=false`, or nothing |

- It is one switch for all parts. In Helm, anything but `true` and `false` is refused.
- It restarts the AMF, the SMF, the PCF and the UPF, in Helm the other NFs of the chart too. The PDU sessions of that time are lost.
- Helm removes the parts when you switch voice off. With Docker Compose give both files to `down` too; to switch voice off in a stack that runs, `docker compose up -d --remove-orphans`.
- Not for the 4G stack `docker-compose-epc.yml`, which has an HSS of its own with another database.

## The images

Nobody publishes the image of Kamailio, and no deployment pulls it: you build it.

```bash
docker build -t nextgcore-rust/kamailio:latest docker/kamailio   # needs the network
docker/rust/build.sh                                             # the NFs, the HSS among them
```

For Helm push both to your registry and name them in `ims.image` and `ims.hss.image`. Kamailio is GPL-2.0-or-later: see `docker/kamailio/README.md` before you pass the image on.

## What is switched on

| Part | What | More |
|---|---|---|
| AMF | `amf.ims_voice_over_ps: true`: the UE is told that there is voice | [AMF](amf.md) |
| SMF | `smf.ims`: a UE gets the address of the P-CSCF on the DNN `ims` | [SMF](smf.md#p-cscf-addresses-smfims) |
| PCF | `pcf.ims: true`, and a client certificate for the callbacks to the P-CSCF | [PCF](pcf.md) |
| HSS | `nextgcore-hssd` with `hss.cx`, for the I-CSCF and the S-CSCF alone, on the database of the UDR | [HSS](hss.md#cx-the-hss-of-an-ims) |
| UPF | the four containers of Kamailio beside it, and rules that keep the UEs away from Cx, the I-CSCF, the S-CSCF and the callbacks | below |
| NRF | the P-CSCF registers as an AF, with its own certificate (`pcscf`) | `docker/rust/certs/nf-identities.txt` |

The domain is `ims.mnc<MNC>.mcc<MCC>.3gppnetwork.org` (TS 23.003 §13.2): in Helm from `global.plmn`, or `ims.realm`. With another PLMN in Docker Compose change it in `docker-compose.ims.yml` and in `configs/5gc/hss-ims.yaml`. The files `amf-ims.yaml`, `smf-ims.yaml` and `pcf-ims.yaml` there are copies with the one setting more, so a change of `amf.yaml`, `smf.yaml` or `pcf.yaml` belongs in both.

## What a subscriber needs

The switch changes no subscriber. For voice, a record needs:

- `ims: {enabled: true}`;
- a number in `msisdn`, in international form;
- a session with the DNN `ims` in the slice, with the default 5QI 5 for the signalling;
- a USIM with MILENAGE.

For a subscriber who has a session on another DNN already, with `mongosh` in the container of MongoDB:

```js
const s = db.getSiblingDB("nextgcore").subscribers.findOne({imsi: "999700000000001"});
const one = s.slice[0].session[0];
s.slice[0].session.push({...one, name: "ims", qos: {...one.qos, index: 5}});
db.getSiblingDB("nextgcore").subscribers.updateOne({imsi: s.imsi},
  {$set: {ims: {enabled: true}, msisdn: ["15550100001"], slice: s.slice}});
```

The UE opens a session on the DNN `ims` and asks for the P-CSCF there.

## Why Kamailio is beside the UPF

The four containers share the network of the UPF: one pod in Helm, the network of the UPF's container in Docker Compose. So the P-CSCF sees the address of a UE and not that of the NAT, and the keys CK and IK do not leave the pod between the S-CSCF and the P-CSCF. What follows from it:

- There is one of each CSCF, and no second one takes over. Helm refuses `upf.replicas` above 1 and a UPF without data plane.
- When the UPF starts again, all calls end and the registrations are gone. The UEs need new sessions and have to register again.
  - In Helm the new pod has a new address. The SMF finds it itself, by the name of the Service `pcscf`, and the UEs get it with their new sessions.
  - In Docker Compose use `docker compose -f docker-compose.yml -f docker-compose.ims.yml restart upf`, which starts the four containers again too. `docker restart` does not.
- The vectors of a subscriber, CK and IK among them, go from the HSS to the S-CSCF without encryption. In Helm a NetworkPolicy lets only the pod of the UPF reach port 3868 of the HSS. It needs a network plugin that enforces NetworkPolicies; without one, allow that port only from there by other means. `ims.networkPolicy.enabled=false` leaves it out, if you have a policy of your own. In Docker Compose the HSS takes Cx only from the address of the UPF's container.
- In Helm the Service of the P-CSCF has the name `pcscf`, without the release, as in its certificate. So one release with voice fits in a namespace.

## Limits

- No IPsec between the UE and the P-CSCF, and SIP between the CSCFs is not encrypted.
- In these deployments the P-CSCF has an IPv4 address only.
- No SMS over IMS and no presence. A subscription to the registration event is refused with 405.
- When the PCF refuses the QoS of a call, the call goes on in the default flow.
- Calls go to subscribers of the same domain only, and there are no emergency calls.
- The HSS starts no request itself, so a change of a subscriber reaches the S-CSCF with the next registration.

More on the CSCFs is in `docker/kamailio/README.md`.
