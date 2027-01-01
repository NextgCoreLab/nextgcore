# SMSF Configuration

The SMSF (Short Message Service Function, `nextgcore-smsfd`, TS 23.501 §6.2.13) carries SMS over NAS (TS 23.502 §4.13.3). It serves `Nsmsf_SMService` (TS 29.540) to the AMF.

The SMSF is optional. Without one the AMF allows no UE to use SMS over NAS, and everything else works as before. Run **one** SMSF for the whole core: two of them do not hand messages to each other.

## SMS on and off

SMS over NAS is **off** in every deployment until you switch it on:

| Deployment | With SMS | Without SMS |
|---|---|---|
| Docker Compose (`docker/rust`) | `docker compose --profile sms up -d` | `docker compose up -d` |
| Helm | `--set smsf.enabled=true` | `--set smsf.enabled=false`, or nothing |
| EKS and OpenShift | `SMSF=true ./deploy-eks.sh` | `SMSF=false ./deploy-eks.sh`, or without it |
| kind | `SMSF=true k8s/deploy.sh` | `SMSF=false k8s/deploy.sh`, or without it |
| Your own kustomize overlay | the component `k8s/components/smsf` | no component |

- Say it on every run. Only Helm removes an SMSF that runs when you switch SMS off; for the other ways:
  - Docker Compose: `docker compose --profile sms rm -sf smsf`. Use `--profile sms` with `down` too.
  - EKS, OpenShift and kind: `kubectl delete -n <namespace> deployment/smsf service/smsf configmap/smsf-config`.
- The volume with the waiting messages stays until you delete it. With Helm it is deleted with the SMSF, unless you set `smsf.durableState.persistence.existingClaim`.
- On a cluster without a volume provisioner use `SMSF=emptydir`, the component `smsf-emptydir`, or `smsf.durableState.type=emptyDir` in Helm. See "The state file" for what that loses.
- More: "SMSF" in `deploy/eks/README.md` and in `deploy/helm/nextgcore/README.md`.

## Example configuration

From `docker/rust/configs/5gc/smsf.yaml`, without its comments:

```yaml
logger:
  level: info

smsf:
  sbi:
    server:
      - address: 172.23.0.41
        port: 7777
  nrf:
    uri: https://172.23.0.10:7777
  plmn_id:
    mcc: "999"
    mnc: "70"
  service_centre: "+15550100000"
```

## YAML parameters

Only the **first** entry of `server` is read.

| Parameter | Default | Description |
|---|---|---|
| `smsf.sbi.server[0].address` | `127.0.0.1` | SBI bind address, after `--sbi-addr`. |
| `smsf.sbi.server[0].port` | `7777` | SBI port, after `--sbi-port`. |
| `smsf.sbi.server[0].advertise` | the bind address | The host told to the NRF, after `--sbi-advertise` and `NEXTGCORE_SBI_ADVERTISE`. With a wildcard bind and none of the three the SMSF refuses to start. |
| `smsf.nrf.uri` | `http://127.0.0.1:7777` | NRF base URI, after `--nrf-uri`. |
| `smsf.plmn_id` | `mcc: "999"`, `mnc: "70"` | The PLMN of the SMSF, in quotes. Another form than 3 and 2 or 3 digits stops the start. |
| `smsf.service_centre` | none | The number of the service centre, which each UE gets with a message: 3 to 15 digits, with or without a leading `+`, in quotes. Without it the SMSF does not start. `--service-centre` overrides it. The files here have the number of nextgsim; put your own. |
| `smsf.limits.per_receiver` | `50` | How many messages wait for one receiver. |
| `smsf.limits.per_sender` | `50` | How many messages of one sender wait. |
| `smsf.limits.total` | `10000` | How many messages wait in all. |
| `smsf.limits.default_validity_hours` | `24` | How long a message waits that names no time. |
| `smsf.limits.max_validity_hours` | `168` | How long a message waits at most. |
| `smsf.sbi.oauth2.require` | `false` | Requests need an access token of the NRF for an SMSF, after `--oauth2-require`. |

Under `limits`, a `0`, a default validity above the maximum, or an unknown key stops the start.

The log level is `-e/--log-level`, else `logger.level`, else `info`; `RUST_LOG` overrides all three. A file that does not parse stops the start.

Under the `production` SBI profile (`NEXTGCORE_SBI_PROFILE`, the default) the listener serves mutually-authenticated TLS and requires a token, whatever the file says. `--tls`, `--tls-cert` and `--tls-key` are for the `dev` profile.

## Numbers

Give the receiver's number in international form, with the country code. The SMSF looks it up as `msisdn-<digits>`, as the core has no country setting. It takes a national number, or one with `0` or `00` in front, as it stands, and so does not find the receiver. The message is then refused, not stored.

The number must have 5 to 15 digits and nothing else but a leading `+`. Short codes of 3 or 4 digits do not work.

## A receiver that does not answer

The message waits. The SMSF tries again after 1, 5 and 15 minutes and then every hour, and also:

- at once when the receiver registers with SMS again, or sends an SMS itself;
- at once when the receiver can be reached again. When it does not answer, the SMSF asks the UDM to be told of that (`Nudm_EventExposure`, event `UE_REACHABILITY_FOR_SMS`). The UDM or the AMF then sends a notification to `/nsmsf-callback/v1/` at the SMSF, so both must reach its SBI address.

With a UDM or an AMF without this event only the attempts by time are left.

## The state file

`NEXTGCORE_SMSF_STATE_FILE`, or `--state-file`, names the file with the UEs that use SMS and the messages that wait for a receiver who cannot be reached. Every deployment here sets it to `/var/lib/nextgcore/smsf-state.json`, on a volume.

- The file has the **text and the numbers** of the messages, **not encrypted**, mode 0600. Protect the volume as you protect the subscriber database. A backup or a snapshot of it has the messages too.
- On an `emptyDir` the messages survive a restart of the container only. A pod that is deleted, evicted, rescheduled or replaced by a rollout **loses them**, and neither sender nor receiver is told. Use a claim where that matters.
- One process writes the file. Do not scale the SMSF.

## Metrics endpoint

`SMSF_METRICS_PORT` (default `9090`) and `NEXTGCORE_METRICS_BIND` (default `127.0.0.1`) place the unauthenticated Prometheus `/metrics` endpoint. The compose file and the manifests set `0.0.0.0` inside the private container or pod network and publish no host port.

Besides the families that every NF shares ([Observability](../observability.md)) the SMSF has these. None has a number, a SUPI or a text in it.

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `smsf_activations_total` | counter | `result` | Activations of SMS for a UE. `created`; `updated`: the UE had a context; `refused`: the UDM does not know the UE or its subscription does not allow SMS; `timed_out`: the AMF had ended the request already, or a newer one came first; `failed`: no usable answer of the UDM. |
| `smsf_messages_total` | counter | `result` | Messages that UEs sent. `stored`; `repeated`: it was stored before, and is not stored again; `refused`. |
| `smsf_deliveries_total` | counter | `result` | Messages to UEs, status reports among them. `delivered`; `refused`: by the UE; `too_old`: its validity ended; `given_up`: the sender wanted one attempt only, and it failed; `failed`: one attempt failed. |
| `smsf_messages_waiting` | gauge | | Messages that wait for their receiver, status reports among them. Right again after a restart with the state file. |
| `smsf_ue_contexts` | gauge | | UEs with SMS activated at this SMSF. |

- `failed` counts attempts, and the other results of `smsf_deliveries_total` count messages. A message that is tried three times and then delivered adds 2 to `failed` and 1 to `delivered`; one that is given up adds 1 to both `failed` and `given_up`.
- A counter has no line for a `result` that has not happened since the start. The gauges are always there, also with 0.
- `smsf_messages_waiting` that stays near `smsf.limits.total` means that the SMSF is about to refuse messages.
