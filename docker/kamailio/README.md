# Kamailio for voice

The P-CSCF, the I-CSCF and the S-CSCF of an IMS, for voice calls over the 5G core (#3866), and the TLS proxy that the
P-CSCF needs for the SBI. `docker/rust/docker-compose.ims.yml` and `ims.enabled` of the Helm chart run it: see
[Voice over IMS](../../docs-book/src/configuration/ims.md).

```bash
docker build -t nextg-kamailio docker/kamailio   # needs the network
docker/kamailio/test.sh                                   # builds and tests it
```

The image is not published. Kamailio is GPL-2.0-or-later: the build fetches its source at one commit, checks that it is
that commit, and builds the modules that are used here. This repository holds none of its source and none of its example
configurations. The commit is newer than the last release, because no release has the module `ims_qos_n5` (N5) yet.

## The four parts

One image, and the argument says which part runs: `pcscf`, `icscf`, `scscf` or `proxy`. Each runs as a normal user and
needs one directory to write to (`VOICE_RUN_DIR`).

| Part | Listens on | Speaks to |
|---|---|---|
| `pcscf` | SIP 5060, UDP and TCP, for the UEs and the S-CSCF; `127.0.0.1:8090` for the callbacks | I-CSCF, S-CSCF, `proxy` |
| `proxy` | `127.0.0.1:9001` and `:9002` for the P-CSCF; 8443 with TLS for the callbacks of the PCF | NRF, PCF |
| `icscf` | SIP 4060 | HSS (Cx), S-CSCF |
| `scscf` | SIP 6060 | HSS (Cx), I-CSCF, P-CSCF |

`proxy` and `pcscf` share one network namespace, so they are two containers of one pod. Whoever reaches ports 9001 and
9002 acts as this AF, so nothing else belongs in that namespace.

The settings are variables of the environment. They are listed at the top of [`entrypoint.sh`](entrypoint.sh), which
refuses a value that is missing or wrong, fills in the templates, and has Kamailio or haproxy check the result.
`VOICE_CHECK=true` ends after that.

- `VOICE_UE_NETS` is the pool of the DNN for voice. Only from there the P-CSCF takes calls and registrations of UEs,
  and only there it sends calls for UEs. There must be no NAT between the UEs and the P-CSCF.
- `VOICE_CORE_NETS` is where the three CSCFs are. They take SIP from no other place.
- `VOICE_SCSCF_HOST` with port 6060 is the Server-Name that the HSS must give: `sip:<host>:6060`.
- `VOICE_DIAMETER_ID` is the Origin-Host of the I-CSCF and of the S-CSCF, `icscf.<realm>` and `scscf.<realm>` if it is
  not set. An HSS that takes Cx only from peers that it knows must have both names.
- The certificate of `proxy` is of type AF (TS 33.310 clause 6.1.3c.3), and its URI-ID names `VOICE_AF_INSTANCE_ID`.
  The row `pcscf` of `docker/rust/certs/nf-identities.txt` gives one for the dev PKI.

## What to know before it is used

- **Protect the network between the CSCFs.** The S-CSCF sends CK and IK to the P-CSCF in the 401, as TS 24.229 has it,
  and SIP between the CSCFs is not encrypted here. The P-CSCF makes the challenge for the UE new, without them.
- SIP between the UE and the P-CSCF is not protected by IPsec. Voice is off in phones that insist on it.
- The registrations are in memory. After a restart of the P-CSCF or the S-CSCF the UEs must register again.
- One NRF and one PCF, by their URL. The names are resolved at the start.
- With an IPv6 address for the callbacks (`VOICE_SBI_ADDR`) the AF registers at the NRF without an address, as the
  module can give an IPv4 address only.
- When the PCF refuses the QoS for a call, the call goes on in the default flow, and there is a line in the log.
- A UE may send REGISTER, INVITE, ACK, CANCEL, BYE, PRACK and UPDATE. There is no SMS over IMS, no presence and no
  subscription to the registration event.
- A UE sends one Contact, as `<address>` with a name and parameters or as an address alone. Anything else gets 403.

## Logs

Kamailio writes whole SIP messages into some of its lines. So `entrypoint.sh` shows of a line of Kamailio only the level
and the place in its source, for example `pcscf: ERROR <core> core/parser/msg_parser.c:902`. The lines of our own
configuration have fixed text and codes. There is no setting to show more.
