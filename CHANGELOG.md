# Changelog

All notable changes to **nextgcore** are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and the project aims to follow [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Scope of validation.** nextgcore is a research/interop implementation, **not a
> production-certified 5G core.** Conformance is verified against 3GPP spec text,
> hand-derived golden byte-vectors, strict-peer tests (one NF driving another NF's
> real handler), and the matched-simulator end-to-end suite. It has **not** been run
> against a TTCN certification suite or an independent third-party gNB/UE/core.

## [Unreleased]

### Upgrade notes
- **From 0.1.0: the NFs do not start with the old deployment files** (#3991). Stop the core, back up
  MongoDB and the state files, take the deployment files of this release and put your own values into
  them. What the files of 0.1.0 lack:
  - `NEXTGCORE_SBI_PROFILE`. Without it the profile is `production`, and an NF without certificates
    refuses to start. For a lab set `dev` for every NF (cleartext h2c, no token verification). For
    production give each NF its certificate, key and CA; the message at the start names the
    variables.
  - TLS at the NRF, under `dev` too: `nrf.sbi.server[0].tls`, `https` NRF URIs, and for each NF
    `NEXTGCORE_NRF_TLS_CA`, `NEXTGCORE_NRF_TLS_CLIENT_CERT`, `NEXTGCORE_NRF_TLS_CLIENT_KEY` and
    `NEXTGCORE_<NF>_INSTANCE_ID`, the ID that its certificate names. Without them the NRF refuses the
    registration with 400 `INVALID_CLIENT`.
  - Quotes around every `mcc` and `mnc`. The AMF, the MME and the NRF (`nrf.serving`, #3992) do not
    start with a number, because its leading zeros are lost.
  - `nssf.sbi.oauth2.require: false` for a lab. The NSSF asks for access tokens under `dev` too, and
    answers an AMF without one with 401.
  - The peers of the UPF: `UPF_PFCP_ALLOWED_PEERS` or `--pfcp-allowed-peers`. Without it the UPF
    refuses every PFCP association. For the SGW-U it is `SGWU_PFCP_ALLOWED_PEERS`.
  - An address to advertise where an NF listens on 0.0.0.0: `NEXTGCORE_SBI_ADVERTISE` or
    `<nf>.sbi.server[0].advertise`. The AMF and the SMF refuse to start without it, the others do not
    register.

  A session then has its subscribed Session-AMBR, where 0.1.0 with its compose files gave the built-in
  100 Mbit/s. Update the gNB and UE simulators with the core.

  Docker Compose: use the `docker-compose.yml` of this release, whose service `sbi-tls` issues
  development certificates. Kubernetes manifests: `k8s/deploy.sh`, or `k8s/nf-tls-secrets.sh` for the
  Secrets and then the manifests. Helm: uninstall the old release and install the new chart with
  `global.siteId` and `global.nrfTls.secretVersion` (`deploy/helm/nextgcore/README.md`); a
  `helm upgrade` cannot make a Service headless. **The MongoDB of the new chart starts empty.** Keep
  the volume claim of your database, and set `mongodb.enabled=false` and `mongodb.uriSecret.name` for
  a database of your own, or restore the backup.
- **Helm: values that only the 0.1.0 chart had fail the render** (#3995): `amf.config.plmn`,
  `amf.config.guami`, `smf.config.subnet`, `smf.config.dnn`, `upf.config.tunIp`,
  `upf.config.tunPrefix` and `mongodb.auth`. The message names the new keys. `mongodb.enabled=false`
  now needs `mongodb.uriSecret.name` or `mongodb.externalUri`.
- **scpd has no `--max-assoc` any more**, and an unknown option stops the start: remove it.
- **scpd checks who the consumer of a Model D request is before it requests an access token** (TS
  33.501 §13.4.1.3.2). The instance ID and NF type in `3gpp-Sbi-Discovery-requester-nf-instance-id`
  and `-requester-nf-type` must be shown by the client certificate of the connection or by the
  consumer's `3gpp-Sbi-Client-Credentials` assertion, on every request. Otherwise the answer is 403
  `ACCESS_TOKEN_DENIED`; without the instance ID it is 400 `MISSING_ACCESS_TOKEN_INFO`. scpd no
  longer requests tokens for itself, and keeps cached tokens apart by NF type too. New setting
  `scp.sbi.oauth2.cca_trust_anchors`: the CAs scpd verifies assertions with; set it where requests
  arrive through another SCP. A Model D consumer must now send its instance ID, and without a client
  certificate an assertion too. No shipped NF sends Model D requests unless
  `NEXTGCORE_SBI_SCP_DISCOVERY=scp` is set. The client certificate that
  scpd verified on the consumer's connection goes with the token request in
  `x-forwarded-client-cert`; an NRF that trusts this SCP as a terminator
  (`nrf.sbi.oauth2.trusted_xfcc_terminators`) authenticates the consumer by it.
- **nrfd accepts a token request that an SCP relays for a consumer** (TS 33.501 §13.4.1.3.2). When
  the certificate of the connection has the NF type `SCP` and names another instance than the
  request, the consumer's client credentials assertion decides, if nrfd verified it itself
  (`cca_verify_signature` on, and an `exp` in it). Before, every such request was refused. A
  certificate of any other NF type still speaks only for its own instance, and
  `require_client_cert_binding` still needs a certificate of the consumer.
- **seppd gives a consumer NF only a verified answer in PRINS mode** (TS 33.501 §5.9.3.3). Any other
  answer of the peer SEPP is `502` without a cause, with the detail that the request may have been
  processed. In TLS mode too, a request that was sent and got no answer is this `502`;
  `TARGET_NF_NOT_REACHABLE` now means that the request was not sent. An answer needs the message ID of
  its request (TS 33.501 §13.2.4.3.1.2), so in PRINS mode upgrade both SEPPs: one without this
  change answers with an ID of its own and is refused.
- **seppd verifies a peer SEPP against its own CA** (TS 33.501 §13.1.2) when `--peer-ca <fqdn>=<path>`
  gives one. A peer without it is verified against the common bundle, as before. Under `production`
  with several peers a start-up warning lists those peers; give each its own CA.
- **seppd needs the PLMN IDs of every peer SEPP** (TS 33.501 §5.9.3.2). Under the `production` SBI
  profile, give each peer `--peer-plmn <fqdn>=<mcc>:<mnc>`, repeated per PLMN ID, before upgrading.
  seppd does not start while a `--peer-sepp` has none, and refuses the handshake of any other peer
  that has none. A peer whose `plmnIdList` has a PLMN ID beyond its list is refused. Two peers with
  one PLMN ID, or a peer with a `--serving-plmn`, fail startup in every profile. Under `dev` a peer
  without `--peer-plmn` is still accepted, with a warning.
- **seppd checks the PLMN of every message on N32** (TS 33.501 §5.9.3.2, §13.4.1.2.2). A received
  request whose access token has a `consumerPlmnId`, or whose `3gpp-Sbi-Originating-Network-Id` has a
  PLMN ID, that is not one of the sending peer is refused 403. A request of a home NF gets the header
  when it has none. A SEPP with several `--serving-plmn`, or with none, needs `--originating-plmn` for
  that; under `production` it refuses a request without the header otherwise.
- **seppd answers N32 failures with the status codes of TS 29.573**. No common security capability is
  403 `NEGOTIATION_NOT_ALLOWED` and no common cipher suite 409 `REQUESTED_PARAM_MISMATCH`; both were
  400. In PRINS mode an unknown context is 403 `CONTEXT_NOT_FOUND`, a policy error 403
  `POLICY_MISMATCH` and any other failed verification 403 `UNSPECIFIED`; they were 400 with the N32-f
  error type, which is now only in the `n32f-error` report. A report is accepted only from the peer
  whose context it is about.
- **seppd's log lines name a message by its method, service, `n32fContextId` and message ID**
  (#2961). They have no URL, path, query, header value, `Location` or body, at any log level (lines
  of the shared SBI library are not covered). An error text has none of these either, but may name
  the scheme, host and port of a target NF. The details of a received `n32f-error` report are
  counted in the log, not quoted.
- **seppd verifies a dialled peer's certificate against the FQDN of its `--peer-sepp`**, not against
  the host of the apiroot. A peer whose certificate names only the host or IP address that is dialled
  needs a certificate with its SEPP FQDN as a DNS name (TS 33.310 §6.1.4a). The log has the expected
  FQDN and the names in the certificate.
- **seppd takes the sender of an N32-f message in TLS mode from the client certificate** (TS 29.573
  §5.3.3.2.1). Under `production` a peer must present a client certificate with its SEPP FQDN on
  N32-f too, as it already must on N32-c.
- **Upgrade both SEPPs of a pair together when N32-f uses TLS mode** (#2938). seppd now sends the
  HTTP request itself, as TS 29.573 §5.3.3.1 says; it used a JSON object of its own on
  `/n32f-forward/v1/n32f-process`. There is no fallback. A request in the old form is refused 400
  `INVALID_MSG_FORMAT`, with a WARN that names the peer SEPP to upgrade. An older seppd answers the
  request of a new one with 404 `RESOURCE_NOT_FOUND`, and the consumer NF gets that error. It can read
  it as "not found" from the target NF, for example an unknown subscriber, so upgrade both SEPPs in
  one maintenance window.
- **amfd gives up a gNB that stopped answering** (#2673). With the default SCTP backend
  (`userspace`) amfd now sends HEARTBEATs and closes the association of a gNB at the sixth in a
  row that stays unanswered; its UEs become CM-IDLE. The new `amf.ngap.sctp` changes the times. A
  gNB must answer a HEARTBEAT, as RFC 9260 §8.3 requires; nextgsim's does.
- **The default SCTP backend holds at most 1024 associations** (#2674), in amfd (N2) and in mmed (S1
  and SBc). The next peer is refused with an ABORT, "Out of Resource". amfd reads another limit from
  `amf.ngap.sctp.max_associations` and counts the refusals in `amf_sctp_handshakes_refused_total`.
  At the limit an association that has left 2 probes in a row unanswered ends for a new peer.
- **amfd ends an SCTP association without a successful NG Setup after 30 s** (#3141). The new
  `amf.ngap.setup_timeout_ms` changes the time. An additional association of a gNB, which amfd did
  not use (#2689), ends too, with its own log text and the label `setup="additional"`.
- **nrfd grants a token through `allowedOperationsPerNfInstance` only to a client that proved its NF
  instance ID** (NextgCoreLab/nextgsim#485). With `nrf.sbi.oauth2.require_client_auth: false`, a
  client that only names an instance no longer gets what a producer grants to that instance, and an
  entry with `allowedOperationsPerNfInstanceOverrides` does not fall back to the NF type's rule:
  both are refused `unauthorized_client`. `allowedNfTypes` and `allowedOperationsPerNfType` decide
  as before. With client authentication on, the default, nothing changes.
- **smfd refuses to start with an instance ID that is not a UUID** (#2331 → PR #2386, #2412). An
  smfd whose `NEXTGCORE_SMF_INSTANCE_ID` or `NEXTGCORE_NF_INSTANCE_ID` is set to anything but a UUID
  version 4 (TS 29.571 §5.3.2 `NfInstanceId`), such as `smf-1`, now exits at startup, naming the
  value and the variable. Before, it registered that value and sent it as its producer ID. Set a
  UUID v4, or unset both variables to let smfd generate one, before upgrading; otherwise the SMF
  crash-loops.
- **eesd relocates EEC contexts only with the EESs listed in `ees.peer_ees`** (TS 29.558 §5.10). The
  list is empty by default. EESs that exchange contexts must each list the other (`ees_id`,
  `api_root`, `nf_instance_id`) before the upgrade, over https. Without an entry a registration
  still succeeds, without the relocated context, and a pull or push from that EES is answered 403.
- **The first EKS deploy of PROFILE=6g or demo after this change restarts every NF in the
  namespace** (#2331 → PR #2386, #2412). Each namespace's SMF now has its own instance ID, so the
  first `deploy-eks.sh` run issues a new nf-tls CA version for that namespace (the SMF's
  certificate names its `urn:uuid`) and stamps it into every NF's pod template, so every NF rolls
  onto it, once. The old version's Secrets stay until `k8s/nf-tls-secrets.sh --prune`.
- **eesd's subscriptions and UE identifiers are for the caller's own EASes and clients** (TS 29.558
  §5.5, §5.7, TS 24.558 §5.4). AC information needs the caller's registration of `easId` and reports
  only the AC profiles naming that EAS; ACR events need the caller's EEC registration; UE
  identifiers need a registered EAS with that UE as a client. An `eecId` registered by one consumer
  is refused to another with 403.
- **eesd's ACR operations check whose UE it is** (TS 24.558 §5.5, TS 29.558 §5.9, §5.11, §5.13).
  Determine, Initiate, Declare, EEL-managed ACR and ACR parameters are answered 403 unless the
  caller's own EEC or EAS registration covers the UE; ACR parameters are also taken from an EES in
  `ees.peer_ees`. An EEC must register with `ueId`, and with an AC profile naming the EAS if that
  EAS is to act for the UE.
- **eesd needs `ees.eas_policy`, the list of which consumer may register which EAS** (TS 29.558
  §5.2.2.2.2). Under the `production` SBI profile set it before upgrading: per consumer its NF
  instance ID, its `easId`s, and the addresses its EASes may have (IP addresses, prefixes, FQDNs). A
  registration, PUT or PATCH that the list does not cover is answered 403, and without a list that
  is every one. Under `dev` without a list nothing changes but a start-up warning. The configs of
  demos D443A, D443B and D443F set the list.
- **eesd needs `ees.eec_policy`, the list of which consumer may register an EEC for which UE** (TS
  24.558 §5.2.2.2). Under the `production` SBI profile set it before upgrading: per consumer its NF
  instance ID and the `ueId`s of its EECs. An EEC registration, PUT or PATCH with a `ueId` that the
  list does not cover is answered 403, and without a list that is every one with a `ueId`. Without
  a `ueId` nothing changes. Under `dev` without a list nothing changes but a start-up warning.
- **nefd needs `nef.af_policy`, the list of what each AF may monitor** (TS 33.501 §12.4). Under the
  `production` SBI profile set it before upgrading: per AF its verified identity, the `scsAsId`s, the
  event types, and the subscribers (external identifier domains, external identifiers, MSISDNs, or
  `allow_supi`). A monitoring request that the list does not cover is answered 403, and without a
  list that is every request. Restored subscriptions that it does not cover are removed at start-up
  and the AF is told. Under `dev` without a list nothing changes but a start-up warning.
- **Upgrade the AMFs of an AMF set together** (#2385 → PR #2437). An upgraded amfd sends a PDU
  session's `smContextRef` in a UE context transfer as the SM context's URI, apiRoot included, as
  TS 29.518 `PduSessionContext` defines it. An amfd from before #2385 reads that value as a bare
  reference and appends it to its SMF's `sm-contexts` path, so its later requests for the session
  go to a resource that does not exist and fail. An upgraded amfd reads both forms. Upgrade every
  AMF that can take UE contexts from an upgraded one (in practice, every AMF of the set) in one
  step.
- **upfd checks the `demo:` block of its config file** (nextgsim#458, #2322). upfd registers no
  demo, so a UPF config with any `demo.<key>` entry, or a config that is not YAML but has a
  top-level `demo:` key, now fails startup with a named error; before, upfd ignored the file. No
  shipped UPF or PGW-U config has a `demo:` block.
- **upfd reads `UPF_MAX_SESSIONS` when `--max-sessions` is not given** (nextgsim#476). The flag
  still wins; with neither, the ceiling is 1024 as before. A value that is not a non-negative
  integer (`ten`, `-1`) now fails startup, naming the variable and the value. Nothing shipped sets
  it, so this matters only where an environment already carries a `UPF_MAX_SESSIONS` upfd used to
  ignore.
- **pcfd answers app sessions with the `AppSessionContext` of TS 29.514, and reports allocated
  resources only when the SMF does** (#2845, #2846). `appSessionId`, `notifUri` and `suppFeat` are no
  longer at the top level of a create, PATCH or GET answer: the id is in the create's `Location`, the
  rest in `ascReqData` and `ascRespData`. `SUCCESSFUL_RESOURCES_ALLOCATION` used to be sent, under
  another name, as soon as pcfd had made a rule. It now needs an SMF that reports `SUCC_RES_ALLO`,
  which smfd does not yet (#3155), so no AF gets it until then.
- **The SBI listener of every NF closes connections that are not used** (#2911). A peer has 10 s for
  the TLS handshake and again for the HTTP/2 preface, and 30 s for a request body (then 408). A
  connection without a request for 10 minutes gets a GOAWAY, and a peer silent for 60 s is sent a
  PING that it must answer within 20 s, as TS 29.500 §5.2.6 requires. A listener holds at most 4096
  connections and 2048 from one address, fewer where the open-file limit is low. Clients that keep a
  connection open must open a new one after a GOAWAY; nextgcore's and nextgsim's do. An SCP or a NAT
  that needs more than 2048 connections to one NF needs `NEXTGCORE_SBI_MAX_CONNECTIONS_PER_PEER`.
- **While the NRF cannot be reached, an NF goes on using the token keys it holds, for up to an hour**
  (#2914). A key that the NRF withdraws just before such an outage is therefore accepted for up to an
  hour instead of 5 minutes. A fetch that succeeds replaces the keys at once.
  With `NEXTGCORE_SBI_KEY_MAX_AGE_SECS=0` no key is used past the 5 minutes, as before.
- **mbsmfd checks how many TMGIs a consumer asks for and holds.** A TMGI Allocate whose `tmgiNumber`
  is not 1 to 255 (TS 29.532 §6.1.6.2.2), 0 included, gets 400 `MANDATORY_IE_INCORRECT`. One
  consumer may hold at most `--max-tmgis-per-consumer` TMGIs at a time, 1024 by default, counting
  those its MBS sessions use; a request that would pass that gets 500 `INSUFFICIENT_RESOURCES` and
  allocates nothing, and a `tmgiList` longer than that gets 400. An MBS session create that fails
  gives back the TMGI it allocated. Raise the limit for a consumer that needs more.
- **nefd refuses a T8 `LOCATION_REPORTING` accuracy that 5G does not use** (#2433). A monitoring
  subscription create whose `accuracy` is not `CGI_ECGI`, `TA_RA`, `GEO_AREA` or `CIVIC_ADDR` (TS
  29.522 §4.4.2), such as `ENODEB`, `PLMN` or `TWAN_ID`, now gets 400 `OPTIONAL_IE_INCORRECT` with
  `invalidParams` naming `/accuracy`; before, it was subscribed at TA level and echoed as asked.
  `GEO_AREA` and `CIVIC_ADDR` are still subscribed, and the 201 now says the accuracy applied
  (`CGI_ECGI` for an AF on `nef.cell_location_afs`, else `TA_RA`). Requests without `accuracy`, or
  with `TA_RA`, are unchanged.
- **nefd's T8 location reports have the TS 29.122 form** (#2636). `locationInfo` was the AMF's
  `UserLocation` (`{"nrLocation": ...}`). It is now a `LocationInfo`: `cellId`, `trackingAreaId`,
  `plmnId` and `ageOfLocationInfo`, or `{"userLocation": ...}` for an AF that offers the feature
  `enNB1` in `supportedFeatures`. A subscription at TA level no longer gets the cell; before, every
  report named it, whatever accuracy the 201 said. An AF that read `locationInfo.nrLocation` must
  offer `enNB1` and read `locationInfo.userLocation.nrLocation`, or read the attributes. The 201 now
  carries the common `supportedFeatures` instead of echoing the offer.
- **nefd refuses a monitoring request whose access token does not verify, also when no token is
  required** (#2637). Before, a listener without OAuth2 enforcement ignored the token. An AF that
  sends none is served as before.
- **lmfd reports `velocityEstimate` speeds in km/h** (#2467). The `hSpeed` of the velocity lmfd
  derives from two fixes (DetermineLocation with `velocityRequested`) is now in kilometres per hour,
  as TS 29.572 §6.1.6.2.18 defines it; before, it was metres per second, so 3.6 times too low. The
  non-standard `velocityType` member is gone: the estimate is a plain `HorizontalVelocity`
  (`hSpeed`, `bearing`). amfd passes the LMF's `LocationData` through unchanged in Namf_Location
  ProvidePosInfo, so a GMLC or other consumer that scaled lmfd's `hSpeed` by 3.6, or read
  `velocityType`, must stop doing so.
- **bsfd keeps a PDU session binding until its PCF removes it** (#3009), not for 3600 s. A PCF that
  crashes and comes back with another NF instance ID leaves its bindings at the BSF. Set
  `NEXTGCORE_PCF_INSTANCE_ID` to a UUID v4 of its own for each PCF, and the BSF cleans them up.
  Watch `bsf_pcf_bindings_unanswered`.
- **lmfd reads `velocityRequested` where TS 29.572 puts it** (#2471). It is a top-level
  DetermineLocation `InputData` member holding the `VelocityRequested` enumeration (§6.1.6.3.11):
  `"VELOCITY_IS_REQUESTED"` asks for a `velocityEstimate`, and `"VELOCITY_IS_NOT_REQUESTED"`, any
  other string, or no member does not. Before, lmfd read a boolean inside `locationQoS`, which has
  no such member, so a request in the TS 29.572 form never got a velocity. A boolean inside
  `locationQoS` is now ignored like any other unknown member; a top-level boolean is answered 400
  `INVALID_MSG_FORMAT`. The boolean form was never in a tagged release: it came with #104, after
  0.1.0. A consumer that sent `"locationQoS": {"velocityRequested": true}` must send
  `"velocityRequested": "VELOCITY_IS_REQUESTED"` instead.
- **amfd reads a GMLC's ProvidePositioningInfo under the TS 29.518 names** (#2474). The
  DetermineLocation amfd sends the LMF now takes its QoS from `RequestPosInfo.lcsQoS`, its shapes
  from `lcsSupportedGADShapes` followed by `additionalLcsSuppGADShapes`, and, new,
  `velocityRequested`, so a GMLC can now get a velocity through the AMF. Before, amfd read
  `locationQoS` and `supportedGADShapes` (the LMF's `InputData` names) and `lcsCorrelationId`,
  none of which `RequestPosInfo` defines. A conformant GMLC's QoS and shapes therefore never
  reached the LMF. Those names were never in a tagged release (amfd started calling the LMF with
  #74, after 0.1.0). They are no longer read: amfd logs a WARN naming them, and the LMF uses its
  defaults. A GMLC that sent them must use the TS 29.518 names.
- **tsctsf reports a QoS/TSC session only to the consumer that created it.** A subscription on
  `/ntsctsf-qos-tsctsf/v1/subscriptions` without a `transactionRefId` covers the sessions of the
  consumer that subscribed. One that names a transaction is checked as a read of it is: 404 when it
  does not exist, 403 when another consumer created it. The owner is compared again when a
  notification is sent. Create the session before subscribing to it by `transactionRefId`. Under the
  `dev` profile, sessions created with no verified identity are notified as before.
- A consumer of Nmbsmf_MBSSession that checks for 400 `CREATION_FAILED` must check for 403
  `MBS_SESSION_ALREADY_CREATED` and 500 `INSUFFICIENT_RESOURCES`. One that puts its own base URI in
  front of `Location` must take the URI as it is; it has the address of `--sbi-advertise`.
- AMF before UDM: an AMF from before #3494 refuses the notification with steering or UE parameters.
  They then go with the next registration (#2790)
- amfd: another AMF must send the protected Registration Request when it asks for a UE context. An
  older amfd gets a 403 and identifies the UE by its SUCI (#2818).
- An smfd with `SMF_PGW_FQDN` set registers only the EPS interworking slice (`SMF_IWK_SNSSAI`, by
  default SST 1) unless `smf.served_slices` names the others. amfd selects the SMF by its registered
  slices now, so set `smf.served_slices` before the upgrade of amfd when the SMF serves more than
  that slice. smfd logs a warning at the start when the setting is missing (#2813, #3507)
- helm: `mongodb.externalUri` and `amf.ueContextStore.dbUri` with a user or a password no longer
  render. Before the upgrade put the URI in a Secret (`kubectl create secret generic mongodb-uri
  --from-file=uri=<file>`), remove the value and set `mongodb.uriSecret.name` (or
  `amf.ueContextStore.uriSecret.name`). Then change the password: the Helm history of the release
  still holds the old one. The PCF image must be of this release, because older ones do not read
  `DB_URI`. Do not upgrade with `--reuse-values`: it lacks the new values.
- **nrfd:** upgrade the other NFs before the NRF: a token may name the instance IDs of the producers
  instead of the NF type. `nrf.serving` is read with quoted digits. The `allowedXxx` lists of
  registered NFs now have an effect (#2709).
- **nrfd:** a registration with more than 64 `pattern`s in its TAC ranges, or with one longer than
  512 bytes, is refused. A status subscription for an area also reports the NFs that name no TAIs.
  The AMF finds an LMF only if it serves the TAI of the UE, or by `LMF_SBI_ADDR` (#3514).
- nrfd: a token request with a `targetPlmn` outside `nrf.serving` is refused until `nrf.sepp_uri` or
  `nrf.other_nrf` is set. nssfd sends one for the NSSF of a home PLMN. Without `nrf.serving` every
  `targetPlmn` is outside it, and consumers of other PLMNs are refused too. The log line of the
  refusal names the missing setting (`not set: ...`).
- nrfd: upgrade the AMF before the NRF, or the UDM does not find `namf-evts` (#2707).
- nrfd: upgrade the other NFs first and the NRF last. A consumer of status notifications that read
  only `profileChanges` must read `nfProfile` (#2696).
- nrfd: a client credentials assertion without an `exp`, or one that lives longer than
  `nrf.sbi.oauth2.cca_max_lifetime` (600 s by default), gets no token. The NFs of nextgcore and
  nextgsim are not affected (#2704).
- Pin the NF instance ID of an AMF, SMF or SMSF that keeps its state over a restart, or put its
  instances in one NF set. The shipped manifests pin it.
- scpd: `NEXTGCORE_SBI_OVERLOAD_SHED=off` in the environment of the scpd switches off the reduction
  of requests to an overloaded producer (#2931)
- scpd: a consumer that looks for 404 or for 502 `NF_DISCOVERY_FAILURE` on delegated discovery has
  to look for 400 `NF_DISCOVERY_FAILURE` and 502 `NF_DISCOVERY_ERROR` (#3067)
- scpd: set `scp.plmn_ids` (`--plmn-id`, `SCP_PLMN_IDS`) under the `production` SBI profile. Without
  it a request with `3gpp-Sbi-Discovery-requester-plmn-list`, and one from a SEPP without a client
  credentials assertion, is refused with the name of the setting. An FQDN of the SCP with the PLMN
  in it does the same (#2931)
- scpd: `3gpp-Sbi-Discovery-requester-*` headers must fit the certificate of the consumer. If not,
  the answer is 403 `ACCESS_TOKEN_DENIED` or, when no token is needed, 400 `INVALID_CLIENT` (#2931)
- scpd: the certificate that signs a client credentials assertion must name the NF type, and the
  assertion may be valid for at most 600 s (#2931)
- seppd under the `production` SBI profile needs `--n32-crl`: a file or a directory with a current
  revocation list of the CA of every peer SEPP. Without it seppd does not start. A peer whose CA has
  no list there, or an expired one, is refused.
- **seppd, PRINS mode:** upgrade both SEPPs of a pair in one maintenance window. Requests,
  credentials and the bodies of answers are encrypted now and the form of the N32-f messages has
  changed, so a SEPP with this version refuses the messages of an older one (#3270).
- **seppd:** a malformed `--peer-sepp`, two entries for one peer, or more peers than `--max-node`
  stop the start (#3270).
- seppd: topology hiding is off until it is configured; under the `production` SBI profile the start
  then logs a WARN (#2954)
- Set `sor_info` and `upu_info` only when every UDM has this version (#2790)
- smfd now selects an EASDF by the slices and DNNs in its NF profile. A listener of easdfd with
  `dnn` and no `s_nssai` cannot be there, so with other listeners in the profile its sessions get no
  DNS context: set both.
- smfd: an entry of `smf.pdu_session_types` that allows IPv6 for a DNN and has no `s_nssai` now
  counts for the APN in EPS too, for every subscriber. A request for one IP type that the APN does
  not allow is refused with cause 83; an APN without an entry has IPv4 only (#3542).
- smfd: a subscription with `secondaryAuth: true` for a DNN without an entry in
  `smf.secondary_authentication` is refused, with 5GSM cause #29. Set a server for the DNN, or take
  `secondaryAuth` out of the subscription. Set `smf.emergency_dnns` if the emergency APN is not
  `sos` (#2670).
- The AMF and the UE simulator (nextgsim) are to be updated together. The AMF no longer reads the
  private elements 0xA6, 0xA7 and 0xA9 of the REGISTRATION REQUEST; an SNPN, disaster roaming or
  RedCap registration of an older simulator is rejected with 5GMM cause #96. With
  `AMF_SNPN_ALLOWED_NIDS` set, the gNB has to send the NID (#2936, #2937)
- udmd: after the upgrade, SDM subscriptions in the state file whose NF is not registered for the UE
  end within a day (#2770).
- UEs now get the 5GSM cause of the SMF (#8, #27, #28, #29, #33, #50, #51, #68, #69, #70, #82 ...)
  and follow its own rules, and no longer #26 with a back-off timer of 10 s for every refused PDU
  session. Some of these rules last until the UE is switched off, others 10 or 12 minutes: after a
  subscription or a DNN is corrected, a UE that was refused may need a restart to ask again. Upgrade
  smfd before amfd, so that #38 has its timer (#3518)
- Update smfd before amfd. An smfd from before #3506 cannot read the `ueEpsPdnConnection` that amfd
  sends now, so a move from EPS to 5GS fails.
- Update the UDR before the UDM: an older UDR refuses the condition that the UDM now puts on a new
  SQN, and then no UE can be authenticated (#2782).
- Update the SMF before the UDM. The UDM looks an SMF up at the NRF when it calls through an SCP or
  with a token only, and finds it only with the new SMF profile.
- upfd before smfd: an older upfd does not read the request for an End Marker in the FAR (#2757).
- upfd: with a data plane, `--gtpu-addr 0.0.0.0` without `--gtpu-advertise-addr` is refused at the
  start (#2742).
- #3786 (mmed): mmed asks the HSS for each UE that moves from 5GS to EPS. A UE that the HSS does not
  know, or does not allow in EPS, is refused with a TAU REJECT. Check that such UEs have an EPS
  subscription in the HSS too.
- #3787 (hssd, mmed): nothing changes without an NRF in the configuration of hssd. Update the MMEs
  before you set it: an MME that does not send the Dual-Registration-5G-Indicator would, without
  N26, end the 5GS registration of a UE that uses both systems.
- #3791 (mmed): a subscriber that the HSS does not know now gets EMM cause #8 and not #2. The UE
  does not try again until it is switched off and on or T3245 expires. That also holds for a
  subscriber that is missing by mistake: add it before its first attach, or restart the UE
  afterwards.
- #3707 (smfd, sgwcd, mmed): for the move of a PDU session to EPS without N26 update smfd first,
  then sgwcd, then mmed.
- #3682 (smfd): the Session-AMBR, the address, the framed routes and the policy reference in the
  Access-Accept of a DN-AAA server had no effect before. Check what the server sends.
- #3799 (smfd): an MME or SGW of another vendor gets Update Bearer Requests that did not come
  before.
- #3811 (mmed, sgwcd): with an SGW-C of another vendor that does not pass on EPCOSI in the Modify
  Bearer Request, the UE gets a PCO and not an extended PCO.
- #3836 (deploy): with `PROFILE=epc` on OpenShift the EPC pods are no longer bound to nodes with the
  label `nextg.io/dataplane=true`. Set `OPENSHIFT_DATAPLANE_NODE_LABELLED=true` to keep them there.
- #3807 (amfd): amfd asks SMFs to give EPS bearer identities back (`revokeEbiList`). Set
  `AMF_EBI_REVOCATION=0` with an SMF of another vendor that ignores the list but answers with
  success: two sessions would have the same identity. An older smfd needs no setting: amfd sees in
  its answer that it does not know the request, and the session keeps its identity.
- #3853 (amfd, mmed): with N26 on, configure all MMEs in `AMF_N26_MME_ADDR` and all AMFs in
  `mme.n26.client.amf`, by the addresses that they send from or by host names; in Kubernetes use a
  headless Service. Without a configured peer an NF takes no N26 message, and it warns at the start.
- #3818 (smfd): give an APN the same IP versions in the EPS subscription as in 5GS, or an IPv4v6
  session does not go to EPS. The SGW-C has to pass on the Dual Address Bearer Flag: upgrade an
  sgwcd that is older than #3542 first.
- #3811 (smfd): the QFI of a dedicated bearer from EPS is a number from 63 down and no longer its
  EPS bearer identity.
- #3860 (amfd): a policy, a tariff or a UDM that looks at the RAT type sees `EUTRA` and `NR_REDCAP`
  where it saw `NR` or nothing before.
- #3896 (sbi): producers of another vendor that share their contexts must name their common NF set
  (`nfSetIdList`) in the NRF profile. Without it another one is not asked for a context of the
  first.
- #3849 (pcrfd): `--max-sess` is a limit now. Take it out, or check its value.
- #3232 (smfd): smfd rewrites its state file in a new format at the first start. It reads the file
  of an earlier version and keeps the sessions; 0.1.0 had no state file. An earlier smfd does not
  start with the new file, and leaves it as it is. To go back with the sessions, copy the state file
  before the upgrade, while the SMF is stopped, and give that copy to the earlier smfd; it has the
  sessions of that time. Or start the earlier smfd without the file: the sessions are lost. The
  volume needs room for about three times the state plus 8 MiB. Read the file with `cut -c18- FILE |
  jq -c '.[]'`; it is no longer one JSON document.
- #3911 (udrd, amfd, smfd): update the AMF and the SMF before the UDR. A new AMF or SMF reads the
  slice keys of an older UDR; an older one does not find a slice under the new keys: such an SMF
  finds no default DNN, and such an AMF leaves the DNN to the SMF. While the UDR is still the old
  one, a subscriber whose slices all have an SST of 16 or more that is two decimal digits in
  hexadecimal (for example only SST 128, `80`) is read as if the keys were new: that slice is not
  found, and a subscriber with SST 128 and SST 80 (`80`, `50`) has the DNNs of SST 128 for SST 80.
  Update the UDR soon after the AMF and the SMF if you have such subscribers. Scripts that read
  these maps, or that PATCH the SM policy data with a slice in the path or in a merge patch, need
  the new keys (`1`, not `01`). SM policy data that is stored keeps its keys.
- #3910 (udrd, hssd): check the `type` of the sessions in the subscriber records before the upgrade
  of the UDR and the HSS. 1, 2 and 3 and a record without `type` are served as before. A `type`
  stored as a double or a long, for example by the mongo shell, counted as absent (IPv4v6) and is
  now read: 1.0 is IPv4. 4 and 5 are now Unstructured and Ethernet. With any other value (0, a
  string, another number) the UDR leaves the DNN out, and the wildcard DNN of that slice, and the
  SMF refuses its sessions with cause #27; on S6a sessions of 4, 5 and any other value are no APN.
  The UDR warns of such a record at each read of its sm-data. `db.subscribers.find({"slice.session":
  {$elemMatch: {type: {$exists: true, $nin: [1, 2, 3, null]}}}}, {imsi: 1})` finds them. It does not
  show a double or a long that equals 1, 2 or 3; `db.subscribers.find({"slice.session": {$elemMatch:
  {type: {$type: ["double", "long"]}}}}, {imsi: 1})` does.
- #3974 (udrd, hssd, amfd): look for slices in the subscriber records whose `sd` is not six hex
  digits. One with a wrong `sd` was served without an SD and is not served now.
- #3947 (udrd): an SMF without an entry in `smf.secondary_authentication` for the DNN refuses the
  sessions of a subscriber with `secondary_auth: true`.
- #3922 (bsfd): a log alert on `was NOT confirmed as persisted`, `did not confirm it` or `could NOT
  be loaded from the database` for the BSF never fires now, and can go.
- #3930 (webui): an AMBR that was stored through the API of `nextgcore-webui`, or by a tool as a
  64-bit integer or a double, is now in force; it was read as 0 before. A client of that API gets
  400, not 422, for a member of a wrong kind, and 400 for an msisdn or DNN that is none, for a bit
  rate above 2147483647 of its unit, and for an `imsi` that is not the one of the path.
- #3988 (webui): a client of the API that relies on a PUT without `slice` or `msisdn` to remove them
  has to send an empty list. Look for subscribers that lost their slices in this way: `slice: []` in
  the record.
- #3963 (nrfd): the ID of the token key changes once, also with `--signing-key-file`. NFs read the
  key set again and ask for new tokens by themselves. Whoever keeps a copy of the key set of the NRF
  has to renew it.
- #3973 (amfd): a session from before the upgrade has no stored DNN until the UE establishes it
  again, so a UE that moves to another AMF loses it as before. A request for the DNN `sos` that is
  not an emergency request is refused with 5GMM #91.
- #3980 (amfd): when no SMF serves the only subscribed DNN of a slice, a request without a DNN is
  refused by the AMF with 5GMM #91.
- #3985 (amfd): the order of the NAS algorithms counts now. With `ciphering_order: [NEA0, NEA1,
  NEA2]`, as in the earlier configurations, a UE that has all gets NEA1, where it was NEA2; for NEA2
  write `[NEA2, NEA1, NEA0]`. For no ciphering, in a test network only, list NEA0 alone.
- #4020 (nsacfd, smfd, amfd): to limit the roamers of a home PLMN by its S-NSSAIs, update the NSACF
  first and give it entries in `nsacf.slice_quotas` with `plmn`. Then update the SMF and the AMF,
  and name the home PLMN in `smf.nsac_home_plmns` and `amf.nsac_home_plmns`. An older NSACF counts
  the S-NSSAI of the home PLMN as one of this PLMN. Without the settings nothing changes. An AMF or
  SMF of another vendor that sends both S-NSSAIs gets SLICE_NOT_FOUND for the one of a home PLMN
  without an entry (status 200 with an `acuFailureList`, not 204), and has to take it as "not
  limited". To go back to an older nsacfd with such an entry in the state file, remove that file
  first.
- #4011 (smfd): an AMF of another vendor that sends `hplmnSnssai` already gets the sessions by the
  subscription for that S-NSSAI from now on.
- #4032 (nssfd): `nssf.nssai_mapping[]` counts now at the registration of a UE of another PLMN,
  before the mapping in the request. Check the entries that you have, and give them a `home_plmn`
  when roamers of several PLMNs come.
- #4041 (amfd): the NSSF is asked about each UE of another PLMN when its slices are selected. When
  it does not answer, the registration goes on as before, after 2 s at most.
- #4033 (amfd): a UE that uses its default configured NSSAI gets a Configured NSSAI in the
  REGISTRATION ACCEPT.
- #4017 (udmd, udrd): update the UDM and the UDR together. An older UDM gets 403 for its writes of
  the provisioned parameters, and a UDR of 0.1.0 does not register the scope that a new UDM asks
  for.
- #4027 (smfd): usage that was not reported yet when a PCF lost its associations counts for none of
  its limits. For a session of an older state file the new SM policy association is made without the
  PEI.
- #4044 (udmd): an older udmd does not start with a state file that has event exposure
  subscriptions. To go back, stop udmd and give the older one another file name in the same
  directory (`NEXTGCORE_UDM_STATE_FILE`, `--state-file`, or `udm.durableState.fileName` of the Helm
  chart). It starts without state then, and the consumers have to subscribe again. Before a later
  upgrade with the first name, delete the file of that name, or its outdated content is read again.
  With an `emptyDir` there is nothing to do.
- #4048 (udmd): a UDM without a state file sends one notification to each consumer at each start,
  and the consumers subscribe again.
- #4045 (smfd): the Session-AMBR ceiling does not hold for the later decisions about a session of an
  older state file, as before. It does for a session that is made after the update.
- #4054 (pcfd): the PCF knows an SMF that restarted by its instance ID, so keep that ID over a
  restart (`NEXTGCORE_SMF_INSTANCE_ID`, which the manifests and the Helm chart set). For an SMF that
  does not send `smfId` or `servingNetwork` in the create nothing changes.
- #3850 (demo overlays): the UE configurations of nine demo overlays no longer have the key `amf`. A
  UE image built before NextgCoreLab/nextgsim#1017 still needs it.

### Added
- **nrfd logs each refused access token request** (#2620). One WARN line names the RFC 6749 error,
  the NF instance ID with whether it was verified or only claimed, and the NF type, target and scope
  the request claims. Values are escaped and bounded, a value that looks like a token is withheld,
  and a client that retries is logged once a minute. The answer to the client is unchanged, and
  `nrf_access_tokens_total{result="denied"}` still counts every refusal.
- The cascade arms of demo D443A's Kubernetes overlay (NextgCoreLab/nextgsim#474): `DEMO_VARIANT=cascade`
  runs 200 held-out samples at the UE, sends the unsure ones to the EAS eesd selects, and shows them
  staying at the UE once the measured delay is above its deadline. Three config reverts
  (`cascade-tau0`, `cascade-small-sha`, `cascade-large-sha`) and two code reverts
  (`cascade-static-eas`, `cascade-no-deadline-gate`, on a ue image built with nextgsim's patches) must
  each fail one named check. The settings are put on the deployed objects for the run only; the
  rendered overlay does not change its behaviour. Not run on a cluster yet. Part of
  NextgCoreLab/nextgsim#474
- **senfd, the Sensing Function (TS 23.137, Rel-20 ISAC): the skeleton** (#2438 → PR #2478, part C3a
  of NextgCoreLab/nextgsim#469). A new NF, `nextgcore-senfd`, off by default: no compose or Helm
  profile runs it and no image is published yet. It registers with the NRF as nfType `SENF`
  (TS 23.137 §5.2.1), serves `/metrics` (`SENF_METRICS_PORT`, default 9090), applies the shared SBI
  security policy (OAuth2 audience `SENF`; a token scoped for another service is refused 403) and
  refuses request bodies over 64 KiB with 413. It serves no resource yet: `Nsenf_SensingService`
  and the non-normative SEN2 stand-in (TS 23.137 §4.3.2 leaves SEN2 to RAN WG3) follow. The
  `demo-d442a-senf-tracking` feature registers the `d442a-senf-tracking` demo (modes `honest`,
  `per-sene`, `static-selection`, `hold`, `one-of-one`) and gates only the demo's own behaviour.
- **senfd: `Nsenf_SensingService` subscriptions** (#2438 → PR #2482, part C3b1 of NextgCoreLab/nextgsim#469).
  - **Operations:** Subscribe (`POST /nsenf-sensing/v1/subscriptions`, 201 and `Location`), Modify
    (`PUT …/{id}`) and Unsubscribe (`DELETE …/{id}`), as TS 23.137 §7.3.2 describes.
  - **Validation:** each request is checked against the parameters of Table 5.4.2-1: sensing type,
    a TS 29.572 polygon target area, the sensing time window, reporting mode (one-time, periodic, or
    event-triggered on object entering or leaving an area), and SPP. A refusal is a 400 with the
    TS 29.500 cause and the offending member.
  - **AF authorisation (§5.1.2):** modelled on the example in Table 5.1.2-1 and read from
    `senf.af_authorization`. It covers AF ID, sensing types, allowed and not-allowed areas, time
    period, notification hosts and optional token subjects. Each failed check is a 403 with its own
    cause. **With no entry, no AF is authorised**, and a malformed entry fails start-up.
  - **Ownership and limits:** a subscription id is 64 random bits. Only the token subject that
    created a subscription may modify or delete it, and its `afId` cannot change. senfd holds at
    most 16 subscriptions.
  - **NRF and metrics:** the NRF profile now advertises `nsenf-sensing` with the listener's scheme
    (#1791). `/metrics` adds `senf_nsenf_subscriptions` and `senf_nsenf_rejected_total{cause}`.
  - **Not yet:** Notify is not sent; that is the next part. The JSON is non-normative, because no
    Stage 3 defines Nsenf.
- **senfd: `Nsenf_SensingService` Notify** (#2438 → PR #2489, part C3b2 of NextgCoreLab/nextgsim#469).
  - **Reports (TS 23.137 §7.3.2.4):** a periodic subscription gets a Notify every `periodMs` from
    the start of its sensing time window, up to `maxReports`. A one-time subscription gets one, at
    `reportTime` or at the window start. Each carries the `notificationCorrelationId`, a `reportId`
    and `objects`, which stays empty until the tracker lands. Event-triggered subscriptions send
    nothing yet.
  - **Termination:** at the end of the window senfd removes the subscription and sends a Notify
    with `terminationCause: SENSING_TIME_WINDOW_ENDED`.
  - **A dead AF costs bounded memory:** each subscription has its own queue of at most 64
    notifications, dropping the oldest. Each POST has a 2 s timeout and is never retried. Failures
    log at most one WARN per 10 s, and the subscription is kept. An Unsubscribe discards what is
    waiting. Notify goes only to the host and port authorised at Subscribe.
  - **Metrics:** `senf_notify_sent_total`, `senf_notify_failed_total`, `senf_notify_dropped_total`,
    `senf_notify_queued` and `senf_nsenf_terminated_total`.
- **senfd: SenE selection drives SEN2** (#2438, part C5b2a of NextgCoreLab/nextgsim#469). A SenE
  is told `ACTIVE` while an Nsenf sensing window is open **and** SenE selection (TS 23.137 §5.2.2)
  keeps it; with no window open every SenE is `IDLE`, as before. Every SenE is active until the
  tracker confirms an object (and again once every track is lost); then a SenE is selected when the
  object's position 2 s ahead is within its range less 5 m, and deselected when no object is within
  its range, each SenE holding a change for 2 s. The last active SenE is kept while a track lives.
  A SenE that sets up while a track is confirmed waits for selection; an active SenE whose session
  expires leaves the set, and the last one leaving restarts the search. Each change is logged at
  INFO as `SENF selection active=<old>-><new> obj=<id|-> reason=<track-confirmed|predicted-entry|
  exit|track-lost|sene-lost>`, where a state is a set (`{west,east}`, west to east) or `searching`
  (every SenE active, none decided), so a line never reads as a no-op:
  `active=searching->{west} obj=1 reason=track-confirmed`, `active={west}->searching obj=- reason=track-lost`. Demo `d442a-senf-tracking` mode `static-selection` keeps every SenE
  active. **Metrics:** `senf_selection_transitions_total{reason}`.
- **senfd sends the SEN2 `HINT`: demo `d442s-sense-to-connect`** (PR #2513, part N2b of
  NextgCoreLab/nextgsim#451). With the demo built and active (it needs `d442a-senf-tracking`), each
  tick turns the reports that updated a confirmed track into HINTs: the object's predicted change of
  nearest SenE within 3 s, for the reporting SenE. An ACTIVE SenE's next report answer carries
  them, re-based to the send time, with the object's rolling validation verdict; at most one per
  object per second and 7 per answer, at most 64 held per session; stale (> 1 s), replaced-session
  and not-ACTIVE HINTs are dropped and counted. Mode `no-hints` makes and counts them but sends
  none. Without the demo nothing is held. The verdict window takes an epoch only for an object
  the tracker still holds. **Metrics:** `senf_mobility_hints_total{validation,sent}`,
  `senf_mobility_hints_dropped_total{reason}`. senfd's debug lock order gains a rank: the rolling
  verdicts now rank after SenE selection's published set (Sen2State, NsenfSubs, Tracking,
  Selection, Verdicts), and its panic text shows five bits.
- **senfd: S-E area events** (#2438, part C5b2b of NextgCoreLab/nextgsim#469). An
  `EVENT_TRIGGERED` subscription now gets a Notify each time a tracked object enters or leaves one
  of its event condition areas, while its sensing time window is open:
  `{notificationCorrelationId, reportId, event: {type, objectId, eventTime}}`, `type` being
  `OBJECT_ENTERING_AREA` or `OBJECT_LEAVING_AREA` as the condition asks, `objectId` the decimal
  Object Id an S-P report uses. The area is horizontal, and an object's side of it changes only
  1.5 m past the edge, so a track jittering on the edge reports one crossing. An object first seen
  inside is entering. Each event is logged at INFO as `SENF event=<ENTERING|LEAVING> obj=<id>
  area=<name>`, the name being the condition's new optional `areaName` (non-normative,
  `[A-Za-z0-9._-]{1,64}`, otherwise 400 `OPTIONAL_IE_INCORRECT`) or else its index. Without
  `senf.tracking.origin` the subscription is accepted and reports no events, as S-P reports then
  carry no objects. A Modify keeps the state of the areas it keeps. The demo's AF probe sends
  `areaName: "no-fly"` and now reads only these event members (an S-E Notify without them is
  refused 400).
- **senfd says it starts with no track state** (#2519, part of NextgCoreLab/nextgsim#469). Once
  tracking is set up, senfd logs one INFO line, `SENF started with no track state mode=<mode>
  origin=<set|none>`: a restart drops every track, and its Object Ids are new (#2548). Demo D442A's
  `senf-restart` arm looks for this line after it restarts senf.
- **senfd: Object Ids are not reused after a restart** (#2548). They counted from 1 at every start,
  so an AF or a gNB that outlived senfd could take a new track for an old one. They now count from
  senfd's start time in microseconds, for example `1797595200000001`. The wire form is unchanged:
  a decimal string, at least 1, below 2^53. Nothing is stored.
- **senfd: S-P reports validated against the AF's truth** (#2438, part C5b2c of
  NextgCoreLab/nextgsim#469; demo `d442a-senf-tracking` builds only). Each S-P report of a
  subscription holding assistance truth is an epoch. It waits until the AF's truth covers it
  (the newest sample at its time or later, or 10 s at most), then is compared with the truth at
  its own time, on the line between the two samples around it if they are at most 1.2 s apart
  (#2536). The comparison is done on the report as the AF receives it: the object is decoded from
  the Notify's JSON, and `cov95` is whether the truth lies in the joint 95 % ellipsoid its
  uncertainty ellipse and altitude describe. The drone is the object most often
  within its gate of the truth (at least 10 epochs). Each phase of SenE selection (`{west}`,
  `{west,east}`, `searching`, ...) is reported when it ends:
  - one `SENF validation-epoch sub=<id> phase=<state> t=<time> drone=<id|-> truth_t=<time|->
    err_h=<m|-> err_v=<m|-> acc_h=<0|1|-> acc_v=<0|1|-> cov95=<0|1|->` line per report;
  - then `SENF validation phase=<state> n=<n> acc_h=<a>/<n> acc_v=<b>/<n> cov95=<c>/<n>
    no_drone=<x> no_truth=<y> no_velocity=<z> floor=<k> verdict=<PASS|FAIL|UNKNOWN>`, its counts
    the sums of its epoch lines, with why the unmatched ones were (an object sent without a
    velocity is unmatched, never taken as still);
  - and, once the truth 5 s later is in, `SENF validation-prediction phase=<state> n=<n>
    within=<w>/<n> floor=<k> verdict=<V>` for the drone's 5 s predictions while it moves at
    0.5 m/s or more (the predicted point as sent, within 3 m of the truth at its time).
  The check runs at each report and as each truth batch arrives, so an epoch settles about
  1 s after its report when the AF posts truth once a second.
  Each settled epoch also feeds the object's rolling verdict (demo `d442s-sense-to-connect`,
  NextgCoreLab/nextgsim#451), every object with truth and a velocity, once.
  The lines are INFO while the demo is active and DEBUG otherwise; without truth there are none.
  **Metrics:** `senf_validation_epochs_total{kind="reported"|"matched"}`,
  `senf_validation_unmatched_total{reason="no_drone"|"no_truth"|"no_velocity"}`,
  `senf_validation_undecodable_total`.
- **senfd: Doppler keeps the Object Ids of objects that meet** (#2488). When two objects come within
  a few σ of each other, their positions do not say which is which, and their Object Ids could swap.
  A detection's `dopplerMps` now adds to the cost of pairing it with a track, at most 9 (3σ), so
  two objects crossing at right angles at the same instant no longer swap. Doppler neither gates nor
  updates a track, so a lone object is tracked exactly as before.
- **senfd: tracks are confirmed and deleted in time, not in reports** (#2504). A track is confirmed
  at 0.7 s of age (3 hits at least, and hits in 3 of 4 opportunities), dropped unconfirmed at 3 s or
  after 2 s without a hit, and deleted when its misses span 3 s, at any report period. With one
  report a second from one SenE this is the old rule (3 hits in 4, 4 misses). At the live 100 ms the
  old counts came to 0.2 s and 0.3 s: there a new object is now reported later (0.7 s) and a gone one
  longer (3 s); in return most ghosts get no Object Id and a short gap does not cost an object its
  own.
- **senfd: a drone that accelerates keeps its Object Id** (#2614). A drone that went from a hover to
  10 m/s left its track's gate, and got a new Object Id nearly every time. When the recent position
  errors of a confirmed track all point one way, the tracker now takes it to manoeuvre and makes its
  velocity uncertain again (2 m/s, 1σ). A track that does not manoeuvre is unchanged.
  `senf_tracker_manoeuvres_total` counts these.
- **senfd: a track goes 5 s after its last detection, reports or not** (#2630). senfd deleted such a
  track only while processing a report. When every SenE stopped reporting, the object stayed listed
  for ever, moved on at its last velocity, and area watches sent events for that movement.
- **SEN2 `HINT` defined; the AF probe's truth offset** (PR #2500, part N2a of NextgCoreLab/nextgsim#451).
  - `docs/sen2-v0.md` §5.4 defines the reserved `HINT` command for demo `d442s-sense-to-connect`:
    a predicted change of a tracked object's nearest SenE (`objectId` the same decimal string as on
    Nsenf), with the reporting SenE's own detection
    ids, `reportSeq`, `crossingInMs` from the response's send time, and the object's rolling
    validation verdict. Fixture `directive-hint.json`. A gNB without the demo ignores it, as
    before. senfd does not send it yet.
  - `nsenf_af_probe --truth-offset-m <m>` moves every truth point m metres east: the validation
    control whose verdict must FAIL.
- **senfd: sensing assistance, the AF's ground truth** (#2438 → PR #2496, part C5a2 of
  NextgCoreLab/nextgsim#469). With demo `d442a-senf-tracking` built and active, the owner of a
  subscription may `POST .../subscriptions/{id}/assistance` with
  `{"truth":[{"tMs":<epoch ms>,"positionEnuM":{"e","n","u"}}]}`, 1 to 1000 samples, answered 204.
  The route is non-normative (TS 23.137 §4.5.2 lets the AF provide assistance; no API is
  specified). The truth is kept per subscription for 120 s, keyed by `tMs` so a repeat replaces it,
  and goes with the subscription. A POST that would hold more than 10 000 samples is refused whole
  with 500 `INSUFFICIENT_RESOURCES`. A sample more than 5 s ahead of senfd's clock is refused (400).
  Another consumer gets 403 `NOT_SUBSCRIPTION_OWNER`. Without the demo the path is unknown (404).
  Only the validation reads it (not wired yet); the tracker cannot. Metrics, with the demo:
  `senf_assistance_samples`, `senf_assistance_samples_total`, `senf_assistance_pruned_total`.
- **senfd: SEN2 `/sen2/v0`, the gNB interface** (#2438 → PR #2492, part C3c1 of NextgCoreLab/nextgsim#469).
  Non-normative, like the schema it serves (`docs/sen2-v0.md`): TS 23.137 §4.3.2 leaves SEN2 to RAN WG3.
  - **Routes:** `POST /sen2/v0/setup` and `POST /sen2/v0/reports`, checked in the page's §4.4 order.
    Every invalid fixture gets the status, cause and JSON pointer its manifest gives. A refused
    request changes no session state.
  - **Sessions:** at most 32 (`500 INSUFFICIENT_RESOURCES`). A setup replaces the SenE's session and
    restarts its `seq`. A session expires after `max(10 s, 3 × reportPeriodMs)` with no accepted
    request (then `409 SETUP_REQUIRED`). Only a repeated `seq` is refused (`DUPLICATE_SEQ`). Each SenE
    gets 20 requests a second (`429 REPORT_RATE_EXCEEDED`, `Retry-After: 1`). `senf.sen2.sene_ids`
    optionally limits which SenEs may set up (`403 SENE_NOT_ALLOWED`).
  - **Directive:** a SenE is `ACTIVE` (100 ms reports) while some Nsenf subscription's sensing time
    window is open, and `IDLE` (1 s polls) otherwise. Each change is sent once as `ACTIVATE` or
    `DEACTIVATE`. Every SenE is activated: SenE selection by area comes later. Detections from an
    `IDLE` SenE are dropped and counted; `tracks` are ignored. Accepted detections are counted until
    the tracker is wired in.
  - **NRF:** the profile adds a `sen2` service (version `v0`, labelled non-normative in `customInfo`)
    that only the AF type may consume. A gNB discovers it as an AF and gets a `sen2` token; an
    `nsenf-sensing` token is refused on `/sen2`.
  - **Metrics:** `senf_sen2_sessions`, `senf_sen2_setups_total`, `senf_sen2_sessions_expired_total`,
    `senf_sen2_reports_total{state}`, `senf_sen2_detections_total`, `senf_sen2_idle_dropped_total`,
    `senf_sen2_tracks_ignored_total` and `senf_sen2_rejected_total{cause}`.
- **senfd: SEN2 reports feed the tracker; the demo's SEN2 capture** (#2438 → PR #2495, part C3c2 of
  NextgCoreLab/nextgsim#469).
  - **Tracker:** each accepted report from an `ACTIVE` SenE goes through the 200 ms reorder buffer to
    the multi-SenE tracker (#2485) on senfd's 50 ms tick. It carries the SenE as its setup described
    it. IDLE polls never reach the tracker. senfd logs `track obj=<id> confirmed` and
    `track obj=<id> lost`. Arrival and release times come from senfd's one clock.
  - **Lock order:** SEN2 state, then Nsenf subscriptions, then the tracker. Debug builds (every test)
    panic on a lock taken out of that order.
  - **Metrics:** `senf_sen2_late_dropped_total`, `senf_sen2_overflow_dropped_total`,
    `senf_tracker_tracks` and the `senf_tracker_*_total` counters.
  - **Capture:** `senf.sen2.capture_path` writes each accepted SEN2 request and its answer as one JSON
    line. It is opened only while demo `d442a-senf-tracking` is built and active; otherwise the path
    is ignored with a WARN. It keeps at most two files of 50 MB at mode 0600 and holds only
    requests that passed the strict schema: no UE identity, though each SenE's `seneId`, NCI and
    position are there. The files are never opened through a symlink or a FIFO (`O_NOFOLLOW`,
    `O_NONBLOCK`, regular files only). A write error is counted and never changes an answer.
- **senfd: the tracking arms of demo `d442a-senf-tracking`** (#2438 → PR #2509, part C4b of
  NextgCoreLab/nextgsim#469). The demo's modes now change how senfd tracks; each arm logs
  `Tracking: mode <arm> (a demo arm, not the story)` at start-up.
  - `per-sene`: one tracker per SenE, with Object Ids from one counter, so the drone gets an Object
    Id from each SenE that sees it.
  - `hold`: `predictedLocation` is the current estimate, standing still.
  - `one-of-one`: a track is confirmed on one detection instead of 3 of 4.
  - `honest` and `static-selection` track as before.

  The tracker also reports, per processed report, which detection each confirmed track took
  (for nextgsim#451's HINT). Without the demo nothing changes.
- **senfd: S-P reports carry the tracked objects** (#2438 → PR #2503, part C4b of
  NextgCoreLab/nextgsim#469).
  - **Origin:** a new key `senf.tracking.origin {lat, lon, height}` places the tracker's local
    east-north-up frame on WGS-84. senfd converts exactly, through ECEF. With no origin, reports
    keep an empty `objects`. Demo `d442a-senf-tracking` requires the key. A malformed value fails
    start-up and names the key; there is no 0/0 fallback.
  - **Objects:** each periodic or one-time report lists the confirmed objects whose position lies
    inside or on the target area and, when the request gives one, within the `altitudeRange`. Each
    object has:
    - `objectId`, the Object Id as a decimal string;
    - `location`, a TS 29.572 `PointAltitudeUncertainty` from the joint 3-D 95 % ellipsoid, with
      `confidence: 95`;
    - `velocity`, `HorizontalWithVerticalVelocity` in km/h;
    - `detectionTime`, the time of the track's last detection;
    - `predictedLocation`, the same track 5 s ahead (non-normative);
    - `reportedSpp`, with the 95 % position and velocity accuracy (non-normative).
  - **Validation hook:** for the sensing story's validation (C5), senfd calls a hook once per
    report, with exactly the objects that report carries, and once when a subscription ends.
- All NFs: `NEXTGCORE_NRF_OTHER_INSTANCES` lists the NRF instances to which a redirect of the NRF is
  followed. (#3360)
- All NFs: `NEXTGCORE_SBI_TOKEN_ISSUERS`, the NF instance IDs of the NRFs whose access tokens an NF
  accepts (TS 33.501 §13.4.1.1.2). Not set, nothing changes. (#2913)
- sbi: a listener uses a renewed certificate, key or client CA without a restart, and
  `nextgcore_sbi_certificate_not_after_seconds` gives the end of validity (#2929)
- sbi, seppd: certificates of TLS peers are checked against revocation lists,
  `NEXTGCORE_SBI_TLS_CRL` for the SBI and `--n32-crl` for N32 (#2928)
- sbi: `NEXTGCORE_SBI_SCP_DISCOVERY=scp` and what an NF needs to leave the discovery of its
  producers to the SCP (TS 23.501 Annex E, model D). The setting is checked at the start (#2931)
- sbi: `NEXTGCORE_SBI_SCP` sends the requests of an NF to other NFs through one or more SCPs, with
  the NF's own discovery (#2931).
- AMF: operator determined barring. A barred subscriber is not registered, and is deregistered when
  the bar is set, but not while it uses emergency services (#2973).
- amfd: the Allowed NSSAI has only S-NSSAIs with a common Network Slice Simultaneous Registration
  Group, and the UE is given a new Configured NSSAI with the groups when what it requests has none
  in common (TS 23.501 §5.15.12). Groups are to be written as decimal numbers from 0 to 255 in the
  subscription (#3285)
- amfd: the Broadcast Session Transport procedure of Release 18: a gNB's request goes to the MB-SMF
  of the session, and its answer to the gNB (#3254)
- amfd: `amf.plmn_support[].equivalent_plmns` names the equivalent PLMNs of a served PLMN; the UE
  gets them in the Registration Accept and the gNB in the Mobility Restriction List (#3522).
- amfd: `AMF_T3346_SPREAD_PERCENT` (default 25): UEs that are refused for congestion get different
  back-off times around `AMF_T3346_SECS` (#2812).
- amfd: an SMF can answer a create without N1 and N2 SM information and accept the PDU session
  later, within 90 s (#2670, first part).
- amfd: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the SMF of a new PDU session and the
  PCF of a UE as well. `amf_sbi_producer_not_named` counts answers that do not name the NF that was
  chosen (#2931)
- amfd: a gNB or ng-eNB can end the NG interface with an NG REMOVAL REQUEST (TS 38.413 §8.7.9). Its
  UEs become CM-IDLE, and it gets no page and no handover any more (#2691).
- amfd: hand a UE over to a gNB of another AMF of the PLMN. The AMF is the one that the NRF names
  for the target cell; it gets the keys directly, never through an SCP, and in the `production`
  profile only when its certificate names that NF instance. The preparation timer of the gNB has to
  be longer than 8 s (#2839).
- amfd: the NF profile has the tracking areas of `tai` (`amfInfo.taiList`), so that another AMF
  finds this one by a target cell. `tai` has to cover the gNBs of the AMF (#2839).
- amfd: take a UE that another AMF of the PLMN hands over to a gNB of this one (CreateUEContext,
  ReleaseUEContext, N2InfoNotify). The other AMF needs a client certificate with its NF instance ID,
  a profile at the NRF and a direct connection; `amf.inter_amf_handover: false` turns it off (#2823,
  #2839).
- amfd: in a handover between AMFs the K_AMF can be a derived one (TS 33.501 §6.9.2.3.3). This AMF
  takes it, and gives one with `amf.security.horizontal_derivation_at_handover: true` (#3578).
- AMF: location services messages are carried between an LMF and the UE (payload container type 7,
  N1 message class LCS) (#3328).
- amfd: NGAP location reporting (TS 38.413 §8.12). The AMF asks the gNB for the cell changes and the
  presence in areas that event subscriptions need, takes the reports, and asks for the current
  location for Namf_Location ProvideLocationInfo with `reqCurrentLoc` (#2684).
- AMF: DISTRIBUTION SETUP REQUEST and DISTRIBUTION RELEASE REQUEST of a gNB are relayed to the
  MB-SMF of the multicast MBS session, and the answer goes to the gNB. An N2MessageTransfer without
  a list of gNBs goes to those with shared delivery (#3412).
- AMF: Namf_MBSBroadcast ContextUpdate changes a broadcast MBS session at the gNBs. A new gNB in the
  area is set up, one that leaves it is released, and the others are modified (#3235).
- **AMF: MICO mode (#3632).** A UE that asks for it in its Registration Request gets MICO mode (TS
  24.501 §5.3.6), with the T3512 and the active time that it asks for, within `amf.mico.max_t3512`.
  While it sleeps the AMF does not page it: N1N2MessageTransfer and EnableUEReachability get 504
  `UE_NOT_REACHABLE`, with `maxWaitingTime` for a consumer that names `extBufSupport`.
  `amf.mico.enabled: false` switches it off.
- amfd: the forbidden areas, the service area restriction and the RAT restrictions of the
  subscription are enforced: a registration there is rejected with 5GMM #15 or #27, services in a
  non-allowed area are refused with #28, and the UE gets the Service area list; emergency services
  are exempt (TS 23.501 §5.3.4.1.1) (#2805)
- AMF: a warning at the start when N2 listens on an address other than loopback and nothing is known
  to protect it (TS 33.501 §9.2). `amf.ngap.security.external_protection: true` states that IPsec or
  a closed network does. The documentation says that N2 needs IPsec (#2688).
- amfd: an orderly stop sends AMF STATUS INDICATION to the gNBs, then waits
  `amf.ngap.removal_wait_ms` (default 1000 ms). `amf.ngap.backup_amf_name` names the AMF that takes
  the GUAMIs over (#2685).
- amfd: SON Configuration Transfers are passed on to the gNB that they name;
  `amf_ngap_son_transfer_no_target` counts those without one (#2686).
- amfd: `amf.nsac_service_area`: the UEs are counted at the NSACFs of this NSAC service area, chosen
  for each S-NSSAI, with `nsacServiceArea`, and with `ueRegInd` for a UE that comes from another AMF
  (#3008).
- amfd: keeps the network slice instances (NSI IDs) that the NSSF names for the S-NSSAIs of a UE,
  and prefers an SMF of the instance for a new PDU session. The NRF is asked with `nsi-list`. A
  session is not refused for want of such an SMF. Most UEs need `amf.ask_nssf: always` for it
  (#3619).
- amfd: the AMF asks the NRF that the NSSF names for a network slice instance for the SMF of a new
  PDU session, when that NRF is listed in `NEXTGCORE_NRF_OTHER_INSTANCES`, and checks the
  certificate against the host of that NRF (#3619).
- amfd: an NRF that had no SMF of a network slice instance, or failed, is not asked for it again for
  30 s while another SMF serves the session (#3619).
- amfd: AMF re-allocation at a registration (TS 23.502 §4.2.2.2.3 step 7 (A)). When a UE asks for a
  subscribed slice that is not served here, and an AMF that the NSSF names serves all allowed
  slices, the registration goes on there. That AMF gets the keys directly over mutual TLS, never
  through an SCP. When it does not take the registration, the registration goes on here as before;
  when it gives no answer, the UE has to register again, and that AMF gets no registration for 60 s.
  `inter_amf_handover: false` turns it off (#3274).
- amfd: the NF profile has the slices of `plmn_support` (`perPlmnSnssaiList`) and, in the
  `production` profile, a default notification subscription for the registrations of other AMFs
  (#3274).
- amfd: `AMF_UNSAFE_ACCEPT_ANY_AMF`, for test networks only: take a registration with the keys of
  the UE from anyone. The start fails with it in the `production` profile (#3274).
- amfd: after a data loss at the UDR the AMF registers the affected UEs again at the UDM and renews
  their SDM subscriptions (TS 23.527 §6.7.2). The rate is set with `amf.udm_restoration`; the gauge
  `amf_udm_restoration_waiting_ues` shows the UEs that still wait. Update the UDM before the AMF.
  (#3567)
- amfd: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the AUSF, the UDM and the NSSF for the
  AMF (TS 23.501 Annex E, model D). The AMF still names the NSACF, the LMF and the UCMF (#2931)
- amfd: a UE that supports slice groups for cell reselection (NSAG) gets those of the NSSF in the
  Registration Accept. `amf.ask_nssf: always` asks the NSSF for each UE, `amf.slice_group_priority`
  sets the priorities (#3393).
- amfd: the NSSF is asked (Nnssf_NSSelection) when a requested and subscribed slice is not served by
  this AMF (#2815).
- AMF and SMF: after a data loss at a UDR the AMF tells the SMFs of a UE when it registered the UE
  at the UDM again, and the SMF restores the PDU sessions of this UE next (TS 23.527 §6.7.4, #3628).
- amfd: the UE parameters update of the UDM goes to the UE after a registration, and steering of
  roaming information and UE parameters updates of a change notification go to a registered UE,
  which is paged once if it is idle. The acknowledgements go to the UDM (TS 33.501 §6.14.2.2,
  §6.15.2.1) (#3494)
- amfd: the steering of roaming information that the UDM gives with the subscription data of a
  registration goes to the UE in the REGISTRATION ACCEPT, and the acknowledgement of the UE goes to
  the UDM (TS 33.501 §6.14.2.1) (#3494)
- amfd: the PCF gets the subscribed service area, RFSP index and UE-AMBR with the AM policy
  association, and its decision is in use at the UE and the gNB, also after an UpdateNotify; the
  location, presence reporting area and UE-AMBR changes it asks for are reported (TS 29.507
  §4.2.2-§4.2.4) (#2832)
- amfd: metric `amf_takeover_messages_not_held_total` (#3164).
- amfd: DTLS over SCTP on N2 (RFC 6083, TS 33.501 §9.2) with the kernel SCTP backend.
  `amf.ngap.security.mode` is `off` (default), `allowed` or `required`, with `certificate`,
  `private_key` and `ca`; `gnbs` says which certificate may be which gNB (#2688).
- amfd: subscribes at the NSSF to the slices of its tracking areas. When the NSSF changes the slice
  groups (NSAG) of an area, the registered UEs there get the new ones without a new registration
  (#3716).
- amfd: the registration at the UDM names the PEI (#2790)
- amfd: a UE is authenticated by EAP-AKA' when the AUSF chooses it (TS 33.501 §6.1.3.1, TS 24.501
  §5.4.1.2). Before, such a UE could not register (#2816, #2800).
- **ausfd, udmd, udrd:** authentication for non-seamless WLAN offload (TS 33.501 Annex S): an NSWOF
  that authenticates with `nswoInd` and the name `5G:NSWO` gets the MSK. A subscriber needs
  `nswoAllowed: true` in the authentication subscription (#2657).
- ausfd, udmd: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDM for the AUSF and the UDR
  for the UDM (TS 23.501 Annex E, model D). `UDM_SBI_ADDR` and `UDR_SBI_ADDR` are then not used
  (#2931)
- ausfd, udmd, udrd: `served_subscribers` says in the profile at the NRF which SUPI and GPSI ranges,
  Routing Indicators and group the NF serves. A wrong value stops the start (#3511)
- AUSF and NEF: after a data loss at a UDR they give the UDM the authentication results and the
  event subscriptions of the affected UEs again (TS 23.527 §6.7.2). The UDM tells the NEF after the
  AMF (#3628).
- ausfd: the CAG, N5GC, NSWO, AUN3 and disaster roaming attributes of an authentication request
  reach the UDM; disaster roaming needs `ausf.disaster_roaming: true` (#2651).
- bsfd: StaleRegistration (TS 29.521 §4.2.8.2) for UE and MBS session bindings: their PCF is asked
  at `cleanUpCallbackUri` whether they are still valid, as for PDU session bindings.
  `bsf_pcf_bindings_unanswered` has the label `binding` (`pdu`, `ue`, `mbs`) (#3210).
- dbi, udrd, webui: steering of roaming information and a UE parameters update for one subscriber,
  `sor_info` and `upu_info` of the subscriber record (TS 29.503 `sorInfo`, `upuInfo`) (#2790)
- dccfd: takes the data subscription of a consumer over from another DCCF, `POST /transfer-data-sub`
  (TS 29.574 §4.2.2.6, feature SubscriptionTransfer). It belongs to the first NF that uses its new
  URI. The log lines name a subscription by a hash and no longer by its ID. (#3321)
- dccfd: `--state-file` keeps subscriptions, producer subscriptions and collection profiles over a
  restart; without it a planned shutdown tells the consumers and deletes the subscriptions at the
  producers (#2903)
- dccfd: with `dccf.user_consent.required` data about a user is collected only with the consent of
  the user, read from the UDM and followed (#2906)
- Deployments: DTLS on N2 (TS 33.501 §9.2). `N2_DTLS=true` of `deploy/eks/deploy-eks.sh` for EKS,
  kind and OpenShift, `amf.ngap.sctpBackend` and `amf.ngap.security` of the Helm chart, and
  `docker/rust/docker-compose.n2-dtls.yml`. Off by default. The nodes need the `sctp` kernel module
  (#2688).
- `docker/rust/certs/generate-n2-certs.sh` and `k8s/n2-tls-secrets.sh`: development certificates for
  N2 (#2688).
- **E2E:** `verify-nrf` has the cases `access`, `cut` and `token`.
- **E2E:** overlay `verify-sbi` with the case `heartbeat`.
- **E2E:** case `binding` of the overlay `verify-scp`.
- **E2E:** overlay `verify-scp` with the cases `query`, `address`, `share`, `location` and `token`.
- **E2E:** `verify-n32` has the case `recovery` and a request with a SUPI in its path.
- easdfd: the baseline DNS pattern API of TS 29.556 (`/base-dns-patterns/{smfId}/…`), and DNS rules
  that refer to it. The resource `/baseline-dns-patterns` is deprecated and stays for one release
  (#3331)
- easdfd: the action BUFFER holds a DNS message until the SMF decides on it, with a one-time rule or
  a change of the rules; new key `easdf.dns.buffer_wait_ms` (#3330)
- easdfd: with the `dns-udp` feature, DNS over TCP on the address and port of the UDP listener
  (#3055), with `easdf.dns.max_tcp_connections` and `max_tcp_connections_per_source`.
- easdfd: `PUT /neasdf-baselinednspattern/v1/baseline-dns-patterns/{patternId}` replaces a pattern
  in one step (#3057).
- easdfd: DNS over TLS (RFC 7858, TS 33.501 §T.3) with `easdf.dns.tls` (`cert`, `key`, `port`,
  `only`); the NRF profile says so (#3054)
- easdfd: a configuration file that cannot be parsed now stops the start (#3054)
- easdfd: the NRF profile lists the DNS listeners with their address, slice and DNN
  (`easdfInfoList`, #3059)
- easdfd: limits for DNS queries in progress (`easdf.dns.max_queries`, `max_queries_per_source`,
  `max_forwards`) and `easdf.dns.allowed_sources` (#3047), and a metrics endpoint
  (`EASDF_METRICS_PORT`).
- easdfd: a DNS rule can give the EDNS Client Subnet of a forwarded query (`ecsOption`), and the one
  of the UE no longer leaves the network (#3329)
- eesd: `ees.eec_tokens` names the ECSs whose access tokens an EEC can bring (TS 33.558 §6.2). The
  token names the EEC and its UE, so such an EEC needs no entry in `ees.eec_policy`. (#3186)
- eesd: an EAS with a service area is not given to a UE that is known to be outside it, by a
  discovery or as the T-EAS of an ACR. The location comes from the request or from the NEF of
  `ees.ue_location` (#3044).
- eesd: `ees.profile` (what the EES registers at its ECS), `ees.ecs` (data networks and limit of the
  ECS role) and the metric `ees_ecs_registered`. (#3026, #3028, #3040)
- eesd: an EAS can read and follow the location of a UE that it serves, over the monitoring events
  of a NEF (`ees.ue_location`, #3044)
- `generate-dev-certs.sh --cca <nf>` and `k8s/nf-tls-secrets.sh` issue a development certificate for
  client credentials assertions (#2931)
- helm: `mongodb.uriSecret` names a Secret with the MongoDB URI, for the UDR, the PCF, the AMF's UE
  context store, the seed Job and the exporter; `amf.ueContextStore.uriSecret` names one for the AMF
  alone (#3159).
- lmfd, dccfd, nwdafd: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the NEF for the LMF, and
  the UDM for the consent of a user (TS 23.501 Annex E, model D). The manual lists which producers
  an NF still finds itself, and why (#2931)
- lmfd: area and motion events (`ENTERING_INTO_AREA`, `LEAVING_FROM_AREA`, `BEING_INSIDE_AREA`,
  `MOTION`). The UE is told what to watch for, the request succeeds when the UE accepts it, and each
  report of the UE leads to an EventNotify. They were refused with 501 (#3098).
- lmfd: the Cell ID method. When no measurement gives a position, the serving cell does, with its
  coverage radius as uncertainty, if `lmf.positioning.cells[]` has `nrCgi` and `coverageRadius` for
  it (#3085).
- **mbsmfd:** the NRF profile has the `mbSmfInfo`: slices, DNNs, TMGI range and TAIs from the new
  `mbsmf.served`, and the multicast sessions, updated at each create and release. TMGIs are
  allocated from the configured range (#3116).
- mmed: an attached UE can set up a further PDN connection, one for each APN of its subscription
  (#3778).
- mmed: a handover from 5GS is prepared at the Serving GW and the target eNB before the source AMF
  gets its answer; a preparation that does not complete ends at both without a change at the PDN GW
  (#3706).
- mmed, sgwcd: the Dual Address Bearer Flag for PDN type IPv4v6 (#3542).
- nefd: a notification that an AF does not take is sent again, in order, up to five times (#2638)
- nefd: an AF can ask for QoS on the IP flows of a UE (AsSessionWithQoS, TS 29.122 §5.14). The NEF
  finds the PCF at the BSF and passes its events on. New configuration `nef.af_qos`: without it
  every such request is refused. New flag `--bsf-uri` in every build (#3025)
- NEF: `Nnef_EventExposure` serves `UE_MOBILITY` at tracking area level, several events and UEs in
  one subscription, `monDur`, `maxReportNbr`, and GET and PUT on a subscription. What it does not
  serve is refused by name (#3019).
- NEF: `nef.user_consent.required` (default off). A T8 `LOCATION_REPORTING` subscription then needs
  the user's consent, and ends when the user takes it back; the AF is told at its
  `revocationNotifUri` (#3600).
- nefd: an AF can read its T8 monitoring subscriptions, one or all (GET). (#3022)
- nefd: `nef.af_notify` sets the CAs and the client certificate for notifications to AFs. (#3024)
- nextgcore-nas: PDU session reactivation result error cause and Service area list in the
  REGISTRATION ACCEPT (TS 24.501 §8.2.7) (#2805)
- nextgcore-radius: a library with a RADIUS client that carries EAP to an authentication server
  (#2670, second part).
- `nextgcore-sctp`, feature `dtls`: the protocol part of DTLS 1.2 over SCTP for N2 (RFC 6083, TS
  33.501 section 9.2), with a patched copy of `rtc-dtls` 0.21.5. (#2688).
- `nextgcore-sctp`, feature `kernel`: DTLS 1.2 over the kernel's SCTP for N2 (RFC 6083, TS 33.501
  section 9.2) with SCTP-AUTH, for the server and for the gNB's side. Linux only (#2688).
- nrfd: `access-type` in a discovery. Only SMFs that support the access type are found. Update the
  NRF before the AMF (#2931)
- **nrfd:** discovery of an MB-SMF by `mbs-session-id-list` and `area-session-id`, and of an MB-UPF
  by `mbsmf-serving-area` (feature Query-MBS, TS 29.510) (#3629).
- nrfd: a discovery with `nsac-sai` finds the NSACFs of this NSAC service area, and with
  `ENTIRE_PLMN` the primary or central NSACF of the slice (#3008, TS 29.510 Table 6.2.3.2.3.1-1).
  The answer names the feature Query-eNS-PH2.
- nrfd: a discovery with `nsi-list` finds the NFs of these network slice instances (#3619).
- **nrfd: the NF group of a subscriber (#3528).** For a discovery with a `supi` or `gpsi` the NRF
  asks a UDR for the group and leaves out the NFs of another group that have no ranges.
- nrfd: access tokens for producers in another PLMN. The NRF sends a request with such a
  `targetPlmn` to the NRF of that PLMN (`nrf.sepp_uri`, `nrf.other_nrf`), and issues tokens to
  consumers of other PLMNs whose requests come by its SEPP (#3431).
- **nrfd: entity tags for NF profiles (#2706).** NFRegister, NFUpdate and the GET of a profile
  answer with an `ETag`; an NFUpdate with an `If-Match` of another version gets 412.
- **nrfd: `subscriptionContext` in status notifications (#2713).**
- nsacfd: `access_types` and limits per access type in `nsacf.slice_quotas` (#3004).
- nsacfd: a UE that had the slice in another NSAC service area (`ueRegInd`) gets an entry at the
  primary NSACF when no share is left for its new area, and leaves it with its DECREASE (TS 23.502
  §4.2.11.2a). New setting `nsacf.slice_quotas[].reserved_ues` (#3008).
- nsacfd: several NSACFs share the limit of a slice (TS 23.502 §4.2.11.2a, §4.2.11.4a).
  `nsacf.slice_quotas[].role` makes one the `primary` with the limit of the network, and the others
  `distributed`, which get shares of it as they need them. New settings `grant_step`, `primary_uri`
  and `nsacf.nsac_service_areas` (#3008).
- nsacfd: `slice_quotas[].roaming_quotas`, a quota for each visited PLMN (#3002).
- nsacfd: a primary NSACF that has nothing left takes back what other NSACFs do not use, with
  `local-configs/update` (TS 23.502 §4.2.11.6) (#3008).
- nssfd: `nssf.home_nssf` configures where the NSSFs of home PLMNs are (#2982).
- NSSF: Network Slice Replacement. `nssf.snssai_replacement_file` names the S-NSSAIs that are
  unavailable and their alternatives, and consumers of `SNSSAI_REPLACEMENT_REPORT` are told (TS
  29.531 §5.3.2.5.1, #2994).
- nwdafd: with `nwdaf.user_consent.required` the location of a UE is stored and given out only with
  the consent of its user, read from the UDM and followed (#2893)
- pcfd: reads the subscriber-store URI from `DB_URI` when neither `--db-uri` nor `db_uri` names one
  (#3159).
- **pcfd: Ethernet flows in PCC rules (#3545).** An AF can describe the flows of an Ethernet PDU
  session (`ethfDescs`), and a PCC rule of the subscriber store can have them (`ethernet` in a flow,
  instead of `description`). Wrong descriptions, and a mix of IP and Ethernet flows in one media
  sub-component, are refused.
- **pcfd: transfer policies of background data transfer (#2874).** The PCF reads the transfer policy
  that an AF names (`bdtRefId`) from the UDR, charges the traffic of the AF session with its rating
  group during its time window, and tells the AF when it is not known, expired or not yet valid
  (`servAuthInfo`).
- **pcfd:** `urspRules` and `PCF_URSP_RULES` can name all URSP components of TS 24.526, such as
  connection capabilities, time window and location criteria, and ask a UE that supports it to
  report the enforcement of a rule. A rule with a remote port and a port range is left out with a
  warning (#3106).
- pcfd: `pcf.policy.am_categories`, the RFSP index, service area and UE-AMBR of a subscriber
  category (#2864).
- pcfd: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDR and the NWDAF for the PCF (TS
  23.501 Annex E, model D). The PCF still names the serving AMF and the BSF (#2931)
- pcfd: `pcf.policy.home_plmns` lists the home PLMNs, for networks whose MNC length is not the usual
  one of their MCC (#2855).
- pcfd: the PCF ends a UE policy association when the AMF asks for it with `REQ_UE_POL_ASS_TERM`
  (feature UEPolAssCh, #2859).
- pcfd: usage monitoring control (feature UMC). The usage limits in the policy data give the SMF
  thresholds, reported usage is taken off in the UDR, and the traffic stops when nothing is left. A
  provisioned PCC rule can have a `monitoring_key`. (#2873, #3157).
- pind: a PEMC or the owner of a PIN tells which services an element offers and which it takes back
  (TS 23.542 §8.5.11). The element shows them. (#3731)
- pind: a PEMC can tell that an element goes through another gateway, and application servers can
  subscribe to it (TS 23.542 §8.9.2.1.4, §8.9.2.1.6). (#3137)
- pind: application servers register their service, and the owner or a PEMC of a PIN finds them
  (`--application-server`, #3373)
- pind: the filter `capability` of the element discovery works on a running server (#3373)
- pind: an element can update its address, port, capabilities and description without a new
  registration (#3372)
- pind: `PATCH /pinapp/v1/pins/{pinId}` changes a PIN, extends its expiration time and activates or
  deactivates it. With `validityDuration` an expired PIN is set inactive instead of deleted, and its
  PEMCs are told at `notificationUri` when the server deletes or deactivates a PIN (#3136).
- pind: `--max-pins-per-owner` (16) and `--max-elements-per-pin` (256) (#3139, #3138).
- pind: a PEMC or the owner can give the role of PEMC or PEGC to another element, which is asked
  first (#3368)
- pind: service switch: an application session moves to another element of the PIN, and subscribed
  application servers are notified (#3586)
- scpd: requests to an overloaded producer that the SCP selected are reduced (TS 29.500 §6.4). The
  share that it asked for goes to the next producer, not one of the same NF set when the report is
  about the set; without one the SCP answers 503. This is active for every request for which the SCP
  selects the producer, whatever `NEXTGCORE_SBI_SCP_DISCOVERY` says (#2931)
- seppd: with `--n32-crl-host` the SEPP fetches the revocation lists for N32 from the CRL
  distribution points in the certificates of its peers, checks their signature, and renews them
  before their `nextUpdate` (TS 33.310 §6.1a, §7.2). `--n32-crl` stays. (#3456)
- **seppd:** `--peer-encryption`, `--peer-intermediary`, and the gauge `sepp_n32_peer_established`
  on `SEPP_METRICS_PORT` (#3270).
- seppd: rate limits for messages on N32, per peer SEPP and in total (`--n32c-rate-limit`,
  `--n32f-rate-limit`, defaults 20:200 and 1000:5000 per second), with 429 and
  `sepp_n32_rate_limited_total` (#2955).
- seppd: `peerModifiable` in the file of `--peer-intermediary`, the agreed modification policy of
  the peer; a difference from the policy in a parameter exchange is a warning (TS 33.501 §13.2.3.6).
  (#2958)
- seppd: requests without a target NF go to an SCP of the target PLMN: the one in
  `3gpp-Sbi-Scp-apiRoot`, or an `--scp` (#2959).
- seppd: telescopic FQDNs work as the target of a request, and `--telescopic-fqdn` writes them into
  discovery answers and callback URIs (#2953).
- seppd: topology hiding (TS 33.501 §5.9.3.2). With `--hide-domain`, `--hide-network` and
  `--topology-hiding-key` peer SEPPs get other names for the NFs of this PLMN, which work as
  callback and target URIs (#2954)
- seppd: `--peer-security <fqdn>=tls|prins` fixes the security mechanism of a peer SEPP, with no
  fallback in either role (TS 33.501 §13.5) (#2962).
- sgwcd: a PDN connection can be prepared for a UE that comes with a handover; the PDN GW is told
  with the MME's Modify Bearer Request, when the UE is there (#3706).
- SMF: releases a PDU session when the AMF asks for it in an UpdateSMContext (#2973).
- smfd: `smf.served_slices`, the slices and DNNs that the SMF registers in its `smfInfo` (#3507)
- smfd: the log names each PCF and DNN once whose charged PCC rules go to no CHF, and
  `smf_pcc_rules_not_charged_total` counts those rules (#2737).
- SMF: offline charging of PDU sessions at a CHF (Nchf_ConvergedCharging, TS 32.255, TS 32.291). The
  usage of each rating group is reported at a volume limit, a time limit, a change of the charging
  conditions and at the end of the session. The CHF is named by the PCF, configured
  (`smf.charging.chf`), or found through the NRF or the SCP; `smf.charging.enabled: false` turns
  charging off. A CHF that is down delays no session, and its requests are sent again, also when the
  NRF does not list it any more. New metrics `smf_charging_requests_failed_total` and
  `smf_charging_sessions_lost_total` (#2737).
- SMF: online charging. The traffic of PCC rules with `online: true` needs a quota of the CHF:
  requested and granted units, thresholds, validity and holding time, final units, and triggers per
  rating group (`smf.charging.without_quota`, `quota_holding_seconds`, counter
  `smf_charging_groups_stopped_total`) (#2737).
- SMF: charging usage that the CHF does not take is kept after the end of the PDU session and, with
  a state file, over a restart (`smf.charging.keep_sessions`, `keep_hours`, gauge
  `smf_charging_sessions_kept`). Another CHF goes on with a session if its CHF supports a failover,
  and `smf.charging.failure_handling` says whether a PDU session goes on when no CHF answers
  (#2737).
- smfd: a DN-AAA server can end a PDU session that it has authenticated, with a RADIUS
  Disconnect-Request (TS 29.561 §11.2.3, RFC 5176). `dynamic_authorization: true` in an entry of
  `smf.secondary_authentication` turns it on; `smf.dynamic_authorization_listen` sets the address
  (UDP port 3799). Each Access-Request has an Acct-Session-Id now. `smf_dn_aaa_requests_total`
  counts the requests (#3682).
- smfd: `smf.always_on` allows or requires always-on PDU sessions per DNN and S-NSSAI. A UE that
  asks for one is told the decision in the establishment accept, and for a session from EPS in the
  answer to its first modification request. Without the setting the answer is "not allowed" (#2664).
- smfd: Ethernet PDU sessions, off by default. `ETHERNET` in `smf.pdu_session_types` allows them for
  a DNN, `smf.ethernet` has the allowed VLAN tags and the time after which a MAC address counts as
  unused. The UPF needs `--ethernet-tap` for the DNN. Release the Ethernet sessions before a
  downgrade (#3509).
- smfd, udrd: event subscriptions for a group of UEs (`groupId`); the groups are in the sm-data,
  from `internal_group_ids` of the subscriber record (#3211)
- smfd: after the last quota of a rating group the traffic is redirected to a page (`REDIRECT`) or
  restricted to what the CHF names (`RESTRICT_ACCESS`), where the UPF announces QUASF, and for a
  redirection QUOAC and TREU (#3626). New settings `smf.charging.filter_lists` and
  `smf.charging.redirect_addresses`.
- smfd, pcfd: framed routes (TS 23.501 §5.6.14). The SMF gives the networks behind a UE from its
  subscription (`ipv4FrameRouteList`, `ipv6FrameRouteList`) to a UPF that announces `FRRT` and to
  the PCF, which gives them to the BSF and binds an AF session to them. A session that cannot have a
  route is set up without it, counted in the new metric `smf_framed_routes_not_applied_total`. A new
  session of the subscriber takes the routes over from an older one, and a change of the
  subscription releases the session so that the UE establishes it again (#3563).
- smfd, mmed: a PDU session with IPv6 or IPv4v6 moves from 5GS to EPS and keeps its prefix. Upgrade
  mmed before smfd (#3542).
- smfd: dedicated EPS bearers carry IPv6 packets, in EPS and as QoS flows after a move to 5GS. A
  connection with IPv6 gets the bearers of `smf.pcc_rules` whose filters it can match (#3542).
- smfd, mmed: a PDN connection with IPv6 or IPv4v6 that began in EPS moves to 5GS over N26 and keeps
  its addresses. Upgrade mmed before smfd (#3542).
- smfd: a PDN connection that starts in EPS gets IPv6 or IPv4v6 when `smf.pdu_session_types` allows
  it for the APN, with Router Advertisements as in 5GS (#3542).
- smfd: IPv6 and IPv4v6 PDU sessions with a /64 of their own, for the DNNs that
  `smf.pdu_session_types` allows them for. Off by default. The SMF advertises the prefix to the UE
  through the UPF, so the UPFs need this release and UDP port 2152 open to and from the SMF (#2668).
- smfd: the gauge `smf_upf_cp_tunnel_works` shows for each UPF whether IPv6 sessions can use it
  (#2668).
- smfd: `smf_session_ip_shortages_total` counts sessions that went without IPv4 or IPv6 for lack of
  an address, a prefix or a UPF with the tunnel for the router advertisements of the SMF. The UE is
  not told that this lasts, and can ask again (#2668).
- smfd: the PCF gets the IPv6 prefix of a session, and the EASDF gets it with the DNS context; the
  EASDF's IPv6 address is the UE's first IPv6 DNS server (#3052).
- smfd: `smf.nsac_service_area`: the PDU sessions are counted at the NSACFs of this NSAC service
  area, with `nsacServiceArea` (#3008).
- smfd: `smf.nsi_list` names the network slice instances (NSI IDs) that the SMF serves. They are
  sent as `nsiList` in its NF profile, so that an AMF can select the SMF of an instance (#3724).
- smfd: `smf.policy.revalidation_lead_seconds` (default 10): how long before the PCF's revalidation
  time smfd asks for the policy again (#2727).
- smfd: a PCC rule whose 5QI, ARP or other binding parameters are not those of the default QoS flow
  gets a QoS flow at the UPF, the NG-RAN and the UE (#2665). Before, it was reported as
  `NO_QOS_FLOW_BOUND`.
- smfd: when the NG-RAN cannot keep the QoS of a GBR flow, or can again, the PCF is told with
  `qncReports` (#3156). `qnc` asks the NG-RAN for these notifications. New variable
  `SMF_QOS_AFTER_HANDOVER_SECS`.
- smfd: after a data loss at the UDR the SMF registers the affected PDU sessions again at the UDM
  and renews their SDM subscriptions (TS 23.527 §6.7.2). The rate is set with `smf.udm_restoration`;
  the gauge `smf_udm_restoration_waiting_sessions` shows the sessions that still wait. Update the
  UDM before the SMF. Sessions established before the update are not restored. (#3567)
- smfd: with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` the SCP finds the UDM for the SMF (TS 23.501 Annex E,
  model D). The SMF still names the PCF, the NSACF and the EASDF (#2931)
- smfd: `smf.secondary_authentication` names data networks whose DN-AAA server (RADIUS)
  authenticates the UE before it gets a PDU session (#2670).
- smfd: `smf.emergency_dnns` (default `[sos]`), the APNs by which a PDN connection in EPS is known
  as an emergency one (#2670).
- smfd: `smf.up_security`, the user plane security policy for a DNN and slice; the subscribed policy
  comes first (#2666).
- smfd: operator determined barring of packet services (`odbPacketServices`), at a create and when
  it is set later (#2973).
- smfd: metrics `smf_limit_refusals_total`, `smf_state_write_duration_seconds`,
  `smf_state_write_failures_total`.
- smfd, udrd: a session gets the static IP address or prefix of its subscription, and SSC mode 1
  with it (#2732).
- smfd: the events for the establishment and the release of a PDU session have the DNN, the type and
  the addresses for a consumer with the feature PduSessionStatus (#2734).
- smfd: the subscribed default QoS goes to the PCF (`subsDefQos`), with the create and when it
  changes (`DEF_QOS_CH`), and pcfd authorises it again (#2723).
- smfd: `smf.policy.no_pcf_listed` (`reject` or `local_policy`) for a session that the NRF lists no
  PCF for (#2726).
- smfd: a UE can ask for QoS rules and flows in a PDU SESSION MODIFICATION REQUEST. The request is
  checked, goes to the PCF as `ueInitResReq`, and is rejected with a 5GSM cause when it is malformed
  or not granted (#2740). Before, it was answered as if accepted.
- smfd: usage monitoring control (feature UMC). The limits of the PCF, for a PDU session or for PCC
  rules, become URRs at the UPF, and the usage is reported to the PCF at a threshold, when a limit
  ends, on request and at the end of the session. A report without an answer is repeated with its
  idempotency key, by which pcfd counts it once (#3157).
- smfd: `smf.policy.gbr_default_flows`, a GBR default QoS flow for the sessions of a DNN without a
  PCF (#2741).
- **smfd, upfd:** extended buffering (TS 23.502 §4.2.3.3, TS 29.244 §5.2.4.2): with an Estimated
  Maximum Wait time from the AMF the UPF buffers downlink data for that time, and the UE is paged
  again after it. The time comes only from an AMF that sends it (#3241).
- smfd: with `SMF_UDM=1` a new PDU session is checked against the subscription: DNN, session type
  and SSC mode (TS 23.502 §4.3.2.2.1 step 4). A refusal has its own 5GSM cause (#2731).
- smfd: `smf.policy.transport_marking` sets the DSCP of a flow by its 5QI and ARP, and upfd marks N3
  and N9 with it. It came from the QFI before (#2761).
- smfd: the metrics `smf_event_notifications_total` and `smf_n4_establishments_unanswered` (#2719,
  #3169).
- The overlay `verify-scp-chain`: an example of a whole core behind an SCP that finds the producers
  (#2931)
- ucmfd: the operator can switch UE types to manufacturer-assigned UE radio capability IDs
  (`ucmf.manufacturer_assigned`) (#3132)
- ucmfd: a failed write of the state file is repeated, and a full dictionary is reported to the
  provisioning AF as `RESOURCE_LIMITATION` (#3131, #3133)
- **udmd: UE context in SMF data (#2785).** `ue-context-in-smf-data` and the data set `UEC_SMF`
  answer the PDU sessions, PGW information and emergency session of a UE from its SMF registrations.
- udmd: after a data loss at the UDR an AMF, SMF or SMSF can register its UEs again with
  `udrRestartInd` (TS 23.527 §6.7.2). With `lastSynchronizationTime` an NF whose registration is
  older than that of another NF is refused with 403. The UDM stores `registrationTime` with each
  registration. Update the UDM before the AMF and the SMF. (#3567)
- udmd: a change of the steering of roaming information or of the UE parameters reaches a registered
  UE at once: the AUSF protects the new data, and the AMF that is registered for the UE is notified
  (TS 33.501 §6.14.2.2, §6.15.2.1) (#2790)
- udmd: the UDM asks for the notification that a UDR sends after a data loss
  (`DataRestorationNotification`), checks its subscriptions at the UDR when it comes, and forwards
  it to its consumers (#2979)
- UDR: `ETag`, `If-Match` and `If-None-Match` on its resources. A write whose condition fails is
  answered 412 and changes nothing (#2981).
- udrd: the Closed Access Groups of a subscriber record (`cag_infos`) are the `cagData` of the
  am-data (#3202).
- UDR, UDM: the user consent of a subscriber (`user_consent` in the subscriber record) is served as
  `uc-data`, by purpose, and its changes are notified. The DCCF may use `nudm-sdm` (#3355).
- udrd: `udr.served_subscribers.any_ue: true` registers `anyUeInd` (TS 29.510 `UdrInfo`), so that
  with several UDR groups the NEF finds the UDR of the UE ID mappings without `--udr-uri` (#3602).
- udrd: after a start without its earlier data the UDR notifies the UDMs, PCFs and NEFs that ask for
  it in their NRF profile (TS 29.504 `DataRestorationNotification`) (#2979)
- udrd: changes of the UE policy set of a PLMN, of sponsor data and of background data transfer data
  are told to policy data subscribers (#2966).
- **upfd, smfd:** the UPF can answer ARP requests in an Ethernet network for the devices that it
  knows, so that a request does not page every idle UE. `arp_proxy: true` in `smf.ethernet` turns it
  on; it is off by default. Upgrade the UPFs first. New metrics `upf_ethernet_arp_addresses` and
  `upf_ethernet_arp_answers_total` (#3554).
- upfd: the user plane tunnel to the SMF (TS 29.244 §5.3.1), for the Router and Neighbor
  Solicitations of a UE. A session sends the SMF 20 packets at once and then 10 a second; the others
  are counted as `cp_limit` (#2668).
- upfd: forwarding of Ethernet PDU sessions through a TAP device for each network instance, with
  `--ethernet-tap` (`UPF_ETHERNET_TAP`). Off by default (#3509).
- upfd: framed routes (TS 23.501 §5.6.14, TS 29.244 §5.16). A network behind a UE is reached through
  its PDU session: the UPF takes Framed-Route and Framed-IPv6-Route in a PDR, checks them, routes
  them to its TUN device and announces `FRRT`. New metrics `upf_framed_routes` and
  `upf_framed_routes_not_installed_total` (#3563).
- upfd: reports of the MAC addresses that the UE of an Ethernet PDU session uses, for a URR with the
  reporting trigger MACAR, and of those not used for the Ethernet Inactivity Timer (TS 29.244
  §5.13.5). (#3509).
- **upfd:** `--ue-ipv6-subnets` (`UPF_UE_IPV6_SUBNETS`) routes the IPv6 subnets of the UEs to the
  TUN device at the start, which an operator had to do by hand (#3539).
- **upfd, smfd:** the UPF can answer IPv6 Neighbour Solicitations in an Ethernet network for the
  devices that it knows. `nd_proxy: true` in `smf.ethernet` turns it on; it is off by default.
  Upgrade the UPFs first. The solicitations are named by the application ID
  `ipv6-neighbour-solicitation`. New metrics `upf_ethernet_nd_addresses` and
  `upf_ethernet_nd_answers_total` (#3554).
- upfd: applies the FAR ID and the Exempted SDF Filters for Quota Action of a URR, and announces
  QUOAC and QUASF (#3626). Without a quota, exempted traffic goes on, and a FAR of the SMF's choice
  drops, forwards or buffers the rest.
- upfd: redirects the HTTP requests of a UE to a URL, for a FAR with Redirect Information (TS 29.244
  §5.4.7), and announces TREU (#3626). The UPF answers TCP port 80 itself, for IPv4 and IPv6, with a
  limit for each session; HTTPS and all other traffic of the FAR is dropped.
- upfd: one PFCP association for each CP function, at most 64; two SMFs need different UE subnets
  (#2760).
- upfd: `--dl-buffer-max-bytes` (256 MiB) and `--dl-buffer-max-age-secs` (60) limit the downlink
  buffer over all sessions (#2751).
- upfd: `--workers` / `UPF_WORKERS`, the number of forwarding workers, default 1; kernel drops are
  counted (#2766).
- amfd: an idle UE on NR that asks for it gets extended DRX (TS 24.501 §5.3.16): the shortest of the
  cycle that it asks for, the subscribed one and `amf.extended_drx.max_cycle_ms`, which is 10.24 s
  by default. PAGING names the cycle. With a longer cycle the AMF pages the UE only in its Paging
  Time Window (TS 38.304 §7.4), which needs gNBs whose Hyper-SFN follows the GPS time. Between two
  windows N1N2MessageTransfer and EnableUEReachability get 504 `UE_NOT_REACHABLE`, with
  `maxWaitingTime` for a consumer that names `extBufSupport`. `amf.extended_drx.enabled: false`
  switches it off (#3632).
- amfd: in MICO mode the subscribed `subsRegTimer` and `activeTime` come before the T3512 and the
  active time that the UE asks for (#3632).
- amfd: `amf.report_slices` reports the slices and the slice groups (NSAG) of the tracking areas to
  the NSSF. Off by default. Turn it on at all AMFs of the network together: once one AMF reports,
  the NSSF refuses the UEs in the areas of an AMF that does not (#3716).
- amfd: a QoS flow that may pre-empt gets the EPS bearer identity of a less important one when the UE
  has none free. The UE hears of the end of the old use first. On by default;
  `AMF_EBI_REVOCATION=0` turns it off (#3807).
- smfd: `revokeEbiList` in Nsmf_PDUSession_UpdateSMContext takes the EPS bearer identities from the
  QoS flows, and the UE and the NG-RAN are told. With the one of the default flow the others go back
  to the AMF too (TS 23.502 §4.11.1.4.1). The flows stay, and go over the default bearer in EPS.
  Counter: `smf_eps_flows_without_bearer_total{reason="revoked"}` (#3807).
- smfd: with N26 each QoS flow of a session gets an EPS bearer identity, and is a dedicated bearer
  after the move to EPS, with its bit rates and packet filters (TS 23.502 §4.11.1.4.1). Before, all
  packets went over the default bearer. `smf.policy.eps_bearers_per_session` (default 4) limits the
  bearers of a session: GBR flows come first, then the ARP priority level decides. Counter:
  `smf_eps_flows_without_bearer_total` (#3801).
- smfd: when a UE takes its PDU session to EPS without N26, the SMF asks the MME for a dedicated
  bearer for each QoS flow in the same way (TS 23.401 §5.4.1). `smf.policy.eps_bearers_per_session`
  limits them too (#3801).
- smfd, sgwcd, mmed: a UE that moves from 5GS to EPS without N26 keeps its IPv4 PDU session and
  address (TS 23.502 §4.11.2.2). The MME and the SGW-C set the Handover Indication for it (#3707).
- smfd: a DN-AAA server can authorize the Session-AMBR, the address, the framed routes and the
  policy reference of a session in its Access-Accept. They go before the subscribed values (TS
  23.501 §5.6.6). With `dynamic_authorization: true` it can also change the Session-AMBR of a
  session that is up, with a CoA-Request (TS 29.561 §11.2.4) (#3682).
- mmed, sgwcd: the protocol configuration options of a UE (PCO or extended PCO) reach the PGW-C+SMF
  when it attaches, and its answer reaches the UE. The MME tells a UE that supports the extended PCO
  that the network does too (#3775).
- hssd: with an NRF configured (`hss.sbi.client.nrf` or `HSS_NRF_URI`) the HSS registers there and
  has the UDM end the AMF registration of a UE that moved to EPS. Off by default (#3787).
- mmed: the Update Location Request says whether the UE stays registered in 5GS
  (Dual-Registration-5G-Indicator, #3787).
- deploy: `PROFILE=interworking` runs the 5GS and the EPC as one core, with N26 (`N26=true`) or
  without (`N26=false`). It was only rendered so far, not run (#3835).
- udrd, webui: `secondary_auth` of a session in the subscriber record, the `secondaryAuth` of the
  DNN configuration (TS 29.503). A value that is neither true nor false leaves the DNN out of the
  sm-data and of the APNs on S6a, with a warning (#3947).
- amfd: `amf.relative_capacity` sets the Relative AMF Capacity, 0 to 255 (default 255 as before),
  with which the gNBs share new UEs among the AMFs of an AMF Set (#3874).
- amfd: a change of the subscribed slices of a registered UE is applied. The AMF selects the slices
  again, tells the UE in a CONFIGURATION UPDATE COMMAND with the Network slicing indication or in
  the next REGISTRATION ACCEPT, tells the gNB, and lets the SMF release the PDU sessions of the
  slices that are gone. Before, the AMF refused the notification of the UDM (#3912).
- udmd, amfd: changed subscribed slices have a `provisioningTime` until the UE has acknowledged
  them, and `PUT /nudm-sdm/v2/{supi}/am-data/subscribed-snssais-ack` is served. The AMF tells the
  UDM of the acknowledgement, and tells the UE at a registration of a change that the UDM still
  marks (#3959).
- udrd, udmd: that mark and the acknowledgement are kept in the UDR, so any UDM instance can take
  the acknowledgement. The slices are marked also when the UE was not registered at the change, and
  `subscription-data/{ueId}/ue-update-confirmation-data/subscribed-snssais` is served (#3971).
- udrd: the `am_data` object of a subscriber record has members of the am-data that had no place in
  the record: area, RAT and core network type restrictions, `rfspIndex`, the power saving times and
  the MPS and MCS priority (#3884).
- udrd: a subscriber record can allow Ethernet sessions: `type: 5` of a session, with
  `allowed_mac_addresses` and `allowed_vlan_tags`. Before, every `type` but 1 and 2 was IPv4v6, so
  that the SMF refused each Ethernet session when it read the subscription from the UDM (#3910).
- udrd: a slice of a subscriber record can have slice groups (`nssrg`, NSSRG of TS 23.501 §5.15.12),
  and the record `suppress_nssrg`. Both are in the am-data, so the AMF allows only slices with a
  group in common (#3909).
- smfd: a session with IPv6 goes to EPS without N26. The UE keeps the prefix, and the IPv4 address
  of an IPv4v6 session (TS 23.502 §4.11.2.2), and gets a Router Advertisement in EPS. A connection
  for fewer addresses than the session has is refused with "Context Not Found", and the UE asks for
  a new one (#3818).
- smfd: a UE in EPS gets the QoS rule and the QoS flow description of a dedicated bearer in the
  Create and the Update Bearer Request (TS 23.502 §4.11.1.5.4.3), and a 5GSM cause in its answer is
  logged as its refusal (#3811, #3827).
- Helm chart: the image and the resources of the init containers (`global.initContainers`), the
  resources of the NFs (`global.resources`, `<nf>.resources`) and of the seed Job
  (`mongodb.init.resources`), and the `fsGroup` of the pods (`global.fsGroup`) can be set (#3965).
- nsacfd: the mapped S-NSSAI of a roamer is counted for its home PLMN, with the maximum of an entry
  with `plmn` in `nsacf.slice_quotas` (TS 23.502 §4.2.11.5.1), and a failure item names the PLMN.
  Requests without `plmnId` count as before (#4020).
- smfd, amfd: a PDU session and a UE of a roamer are counted at the NSACF for the S-NSSAIs of both
  PLMNs, for the home PLMNs of the new settings `smf.nsac_home_plmns` and `amf.nsac_home_plmns`.
  When one of the two is refused, the other count is given back (#4020).
- nssfd: an entry of `nssf.nssai_mapping` can have a `home_plmn`, for roamers of several PLMNs
  (#4032).

### Changed
- All NFs, webui: a client address whose TLS handshakes fail gets at most one WARN per minute, which
  says how many were left out; the others are logged at debug (#3151).
- **all NFs:** the start-up line says that no OpenTelemetry exporter is built in, with a warning
  when `OTEL_EXPORTER_OTLP_ENDPOINT` is set; before, it claimed traces, metrics and logs over OTLP
  that were never sent (#2932).
- All NFs: `3gpp-Sbi-Oci` has its timestamp as an HTTP-date in quotes and the metric with `%`, as TS
  29.500 §5.2.3.2.9 has them. The older form is still read. (#2924)
- SBI server: the service name of a received request, and with it the service scope that the access
  token needs, is the first path segment.
- sbi: a request URI in a log line shows neither the identity of a subscriber or device (SUPI, SUCI,
  GPSI, PEI, 5G-GUTI) nor the address of a UE; the service and resource names stay (#3168)
- sbi: a JSON body has at most 64 levels. All NFs answer 400 `INVALID_MSG_FORMAT` to a request with
  more, and do not use an answer with more (#3385).
- sbi: a JSON Patch has at most 1024 operations, writes at most 64 levels deep, and copies and moves
  at most 1 MiB. An operation that fails leaves the document as it was (#3385).
- **sbi:** a producer that answers 503 or 429 gets less traffic until it accepts requests again, and
  its `Retry-After` is kept for up to 10 s, also when it sends no `3gpp-Sbi-Oci`.
  `NEXTGCORE_SBI_OVERLOAD_SHED=never` switches this off (#2922).
- **sbi:** heartbeats follow the `heartBeatTimer` the NRF returns instead of a fixed 5 s (#2917).
- **A `start`/`end` range does not match a NAI or an External Identifier any more (#3540).** Only a
  `pattern` does. The NRF and all NFs that select a producer by its ranges compare in this way.
- A subscriber document that has an address in `ue` of a session has it applied now. Before, udrd
  did not serve it.
- amfd: a UE that was identified by its 5G-GUTI and fails authentication is asked for its SUCI
  before it is rejected (#3218).
- amfd: a handover from the EPS of a UE without an authenticated IMSI is refused: the AMF has no
  record that it can go on with (#3746).
- amfd: the first registration update of a UE that was in the EPS is a whole registration, with an
  authentication and a new registration and subscription at the UDM (#3753).
- amfd: the Allowed NSSAI is the requested slices that are subscribed, default or not, and in
  `amf.plmn_support`, at most eight; without a permitted one it is the default subscribed slices
  (#2794). A slice that is not subscribed or not served is in the Rejected NSSAI.
  `amf.allow_all_subscribed_nssai: true` adds the other subscribed slices, as before.
- amfd: an AM policy UpdateNotify that cannot be applied is answered 400 instead of 204, and an
  emergency registration creates no AM or UE policy association and ends those the UE had (#2832)
- amfd, smfd, udmd, mbsmfd, nwdafd: under the `production` SBI profile a subscription with an `http`
  callback URI is refused with 400 `MANDATORY_IE_INCORRECT`, and nothing is sent to an `http`
  callback URI. (#3265)
- amfd: `amf.ngap.sctp.max_associations` (default 1024) also holds with the kernel SCTP backend,
  which had no limit (#2674).
- amfd: one NRF search for the NSSF asks for `nnssf-nsselection` and `nnssf-nssaiavailability`
  together (#3716).
- amfd: a registration goes on when the UDM does not accept the SDM subscription. The AMF logs it
  and subscribes again in the background and with each later Registration Accept (#3398).
- bsfd, dccfd, easdfd, lmfd, nsacfd, nssfd, pcfd, senfd, tsctsf, ucmfd, udrd: under the `production`
  SBI profile a subscription with an `http` callback URI is refused with 400, and nothing is sent to
  an `http` callback URI. (#3666)
- dccfd: formatting and processing instructions, notification endpoints and ADRF storage are
  answered 501 with the name of the attribute; they were accepted without effect (#2905).
- dccfd: a data collection profile with an `nwdafId` or `adrfId` is accepted from that NF only (TS
  23.288 6.2.6.3.6).
- dccfd: `Ndccf_DataManagement` has the paths, attributes and notifications of TS 29.574:
  `/analytics-subscriptions` and `/data-subscriptions` instead of `/subscriptions` (#3279).
  **Behaviour change:** the old path is 404 and the old attribute names (`notificURI`,
  `notifCorrId`) are 400; an individual subscription cannot be read with GET any more; `notifFlag`
  other than `ACTIVATE` is 403; a request without a usable source has the cause
  `SUBSCRIPTION_CANNOT_BE_SERVED`.
- easdfd: with the `dns-udp` feature and the `production` profile only UEs with a DNS context and
  the networks in `easdf.dns.allowed_sources` are served; others get REFUSED (#3047).
- easdfd: a DNS context has the bodies of TS 29.556 (`dnsRules` with REPORT, FORWARD, RESPOND and
  DISCARD, `DnsContextCreatedData`, `DnsContextNotification`, PATCH); the earlier body is accepted
  for one more release (#3326)
- easdfd: `easdf.dns.advertise_addresses` and `easdf.dns.tls.server_name` say what the SMF tells to
  the UE (#3326)
- easdfd: an unknown DNS context is answered with the cause `DNS_CONTEXT_NOT_FOUND`, before
  `CONTEXT_NOT_FOUND` (#3326)
- eesd: with `ees.ue_location`, a discovery subscription is not notified of an EAS whose service
  area the UE is outside (TS 24.558 §5.3.2.4.2). `nef.af_policy` has to allow the location of the
  UEs to the EES; without a location a new EAS with a `topServAr` is not notified. (#3709)
- eesd: EEL-managed ACR (`eees-eel-acr` `request-eelacr`) is answered 501, and `EEL_MANAGED_ACR` is
  no longer offered: the EES has no store for the application context and does not transfer it
  (#3037).
- eesd: with `ECS_ROLE=1`, service provisioning is `POST /eecs-serviceprovisioning/v1/request` and
  target EES discovery is `GET /eecs-targeteesdiscovery/v1/ees-profiles`, with the types of the
  specifications. The paths used before are gone. (#3026, #3027)
- eesd: the `edgeUeId` of `eees-ueidentifier` is keyed with the secret in `ees.edge_ue_id_key_file`;
  without it the API is refused with 501 under the `production` SBI profile (#3041)
- eesd: access tokens are checked with the shared rules; a token for another audience gets 403
  `ACCESS_TOKEN_CLAIM_MISMATCH`.
- lmfd: `configure-up`, `up-subscriptions` and the subscriptions of `Nlmf_DataExposure` are answered
  501, as the functions behind them do not exist; before, they were stored and nothing followed.
  `nlmf-dataexposure` is no longer registered at the NRF (#3094, #3095).
- mbsmfd: a create for an MBS session that exists is answered with 403 `MBS_SESSION_ALREADY_CREATED`
  and one that finds the session table full with 500 `INSUFFICIENT_RESOURCES`; both were 400
  `CREATION_FAILED`. `Location` and `mbsSessionSubscUri` are absolute URIs (#3120).
- mbsmfd: `MB_UPF_ADDR` has no default. Unset, MBS sessions are signalling only; set, every create
  needs the MB-UPF (#3107, #3108).
- **mbsmfd:** a TMGI Allocate that asks for more TMGIs than are free is refused with `500
  INSUFFICIENT_RESOURCES` and changes nothing. The answer had fewer TMGIs before (#3116).
- mmed: a handover to 5GS is started only for a UE with an authenticated IMSI; before that, HANDOVER
  REQUIRED is answered with the cause "interaction with other procedure" (#3746).
- mmed, amfd: the idle move from 5GS to EPS follows TS 33.501 §8.5.2 and §8.6.1. Update both
  together where N26 is on.
- mmed: each attach has a UE context of its own. An older context of the UE stays until the UE is
  authenticated, and is implicitly detached then (TS 24.301 §5.5.1.2.7).
- mmed: a repeated ATTACH REQUEST with the same information elements is ignored, or gets the ATTACH
  ACCEPT again; one with other information elements starts a new attach.
- mmed: the S1 connection is released after an AUTHENTICATION REJECT.
- NEF: `Nnef_EventExposure` uses the names of the OpenAPI file of TS 29.591 (`eventsSubs`, `event`,
  `eventFilter.tgtUe.supis`). `nefEventSubs`, `eventId` and a UE beside the event (`supi`, `msisdn`,
  `externalId`) are not read any more (#3019).
- nefd: a monitoring type that the NEF does not serve is answered 500 `EVENT_UNSUPPORTED`, and one
  whose feature is missing from `supportedFeatures` 400 `EVENT_FEATURE_MISMATCH` (#3021)
- **nefd: without `--udm-uri` and `--udm-sdm-uri` the NEF asks a UDM that serves the subscriber
  (#3548).** It takes it from the NRF, or leaves the choice to the SCP with
  `NEXTGCORE_SBI_SCP_DISCOVERY=scp`. Before, it stored a monitoring subscription without a producer
  and refused a GPSI. An address in an option is still used for every subscriber.
- **nefd: without `--udr-uri` the NEF finds the UDR of the UE ID mappings at the NRF (#3548).** With
  several UDR groups, of which not one alone has `anyUeInd`, the option is needed.
- nrfd: a request with a `Via` header over the certificate of an SCP or a SEPP is one that it
  relays, and is authorized by the consumer's access token or client credentials assertion. NFs
  register, update and deregister at the NRF directly; under production a relayed subscription needs
  an access token, or an SCP that is a trusted terminator.
- **nrfd: the state file is written by a thread of its own (#2711).** Changes during a write share
  the next one, a request is answered after its change is stored, and a heartbeat with only another
  load is not written.
- nrfd: the access token service is at the URIs of TS 29.510, `/oauth2/token` and
  `/oauth2/retrieve-key`. The old URIs stay (#2703).
- nrfd: an NF profile has at most 1 MiB and 64 levels, a JSON Patch of it at most 256 operations
  (#2694).
- nsacfd: a slice event subscription with `immediateFlag` gets the numbers in the answer instead of
  a notification (#3000).
- nsacfd: a PERIODIC subscription needs a `notificationPeriod`, of at least 5 seconds, and
  `serviceAreaFilter` is refused (#2999, #3001).
- nsacfd: a primary NSACF keeps a tenth of `max_ues` for itself unless `reserved_ues` says otherwise
  (#3008).
- nsacfd: `roaming-quotas/query` answers the quota of the visited PLMN by `quotaType`. A PLMN
  without one gets 404, no longer the limit of the slice (#3002).
- nsacfd: the state file is written in the background, at most once a second, and the time of an
  admission no longer depends on the number of UEs in the slice (#3006).
- nssfd: an availability document or subscription with a `taiList` or `taiRangeList` that cannot be
  read is refused with 400 `OPTIONAL_IE_INCORRECT`. It was stored, without that part.
- nssfd: `taiList` and `taiRangeList` are only sent to a consumer that has the ONSSAI feature
  (#2991).
- nssfd: a home-routed selection without an answer of the home NSSF is 504
  `TARGET_NF_NOT_REACHABLE`. It was 500 `H_NSSF_UNAVAILABLE`.
- nwdafd: an NF_LOAD subscription without the threshold or the period its method needs gets 400
  `MANDATORY_IE_MISSING`; `extraReportReq.repPeriod`, which is not in TS 29.520, is no longer read.
- pcfd: an `rfspIndex` or `serviceAreaRestriction` that is only in the subscription data of the UDR
  no longer reaches the AM policy; the AMF has to send it (#2864).
- pind: only the owner, a PEMC and the UEs in the new `allowedUeIds` of a PIN may add an element.
  Outside the `dev` profile a caller without an identity is refused (#3138).
- pind: the heartbeat timer applies to PEMCs only. One that misses it is not available and a
  secondary one takes over; elements and gateways are no longer removed. A PEMC reports them at `PUT
  .../elements/{id}/availability`, and `--element-removal-secs` sets a removal time (#3135).
- **scpd:** a single named target that refuses the connection is answered with 504 instead of 502.
- SCP: `--next-hop-scp` without an address is refused, and a `scp.yaml` that is malformed stops the
  start.
- scpd: a SEPP is a relay when the consumer of a request is established.
- sctp: the userspace backend has the limits of the kernel backend for data that waits for a peer, 4
  MiB and 30 s, and counts the associations it ends in `amf_sctp_associations_not_reading_total`.
- senfd: under the production SBI profile `senf.sen2.sene_identities` is required. It maps each
  `seneId` to the token subject or certificate identity of its gNB. (#3102)
- seppd: every request into the PLMN has a `Via` header, also without `--sender`.
- seppd: messages to a peer SEPP and to a target NF share kept connections; a changed TLS file
  counts for the next message (#2960).
- seppd: a 429 of the peer SEPP in PRINS mode reaches the consumer NF as 429 instead of 502.
- seppd: with `--scp`, a request with discovery or routing binding headers goes to that SCP also
  when it has a target NF.
- seppd: the label of a telescopic FQDN has the name in it where it fits.
- seppd: in PRINS mode credentials and the bodies of answers are always encrypted, whatever policy
  the two SEPPs negotiated (TS 33.501 §5.9.3.3).
- smfd: the DNS context at the EASDF and its reports have the bodies of TS 29.556. Update easdfd
  first: an older one refuses the new body, and sessions then have no edge DNS (#3326).
- smfd: the UE gets the address of the EASDF as its first DNS server when its session has a DNS
  context, before `smf.dns` (#3059).
- smfd: with several EASDFs, sessions are shared among them by the priority and capacity in the NRF
  (#3050).
- smfd: the log line with the subscription data has no static address any more (#3563).
- smfd: a dedicated bearer whose filters are all for an IP version that the connection does not have
  is refused, also on a connection with IPv4 (#3542).
- smfd: a move from EPS to 5GS that the AMF neither completes nor cancels ends 120 s after its
  preparation, for IPv4 sessions too. The session goes on in EPS (#3542).
- smfd: a PCC rule with IPv4 addresses alone on a session with IPv6 alone is reported to the PCF as
  `INACTIVE` with `INCOR_FLOW_INFO` (#3783).
- smfd: a PDN connection for IPv4 or IPv6 alone that the APN does not allow, for Non-IP or for
  Ethernet is refused with cause 83. Before, each of them got an IPv4 address (#3542).
- smfd: with a state file, the PDN connections of before a restart are deleted at the UPF, and their
  addresses, IPv4 too, are not given out before that (#3542).
- smfd: IPv6 entries of `smf.dns` are told to UEs that have IPv6 (#2668).
- smfd: the line "SMF allocated" no longer has the UE's address (#2668).
- smfd: at info level and above the log has no SUPI, GPSI or PEI. A UE has a name such as
  `ue-3f9a10c2`, the same in all lines of one run; a debug line at each session establishment has
  the SUPI that belongs to it. Scripts that search the SMF log for `SUPI=` or an IMSI need a change
  (#3323).
- smfd: a session whose subscription has `secondaryAuth` true is refused when no server is set for
  its DNN, in 5GS and in EPS. Before, it was let through (#2670).
- smfd: `smf.session` and `global.max.ue` take effect. `smf.session` gives an address pool for a
  DNN, a slice, both or all, and an entry that cannot be used stops the start; the UPF needs the
  same subnets (#2669). `global.max.ue` (1024 when unset or 0) limits the UEs with a session
  (#3258).
- smfd: a session for which the NRF lists no PCF is refused by default; before, it got the local
  policy (#2726).
- smfd: the DNNs `xr`, `xr-cloud`, `xr-gaming`, `xr-split` and `xr-haptic` no longer give a session
  a 5QI; the PCF or the subscription does (#2741).
- smfd: a session is refused when the PCF gives a GBR default 5QI without a guaranteed bit rate
  (#2741).
- smfd: the UECM deregistration carries `smf-instance-id`, and is not repeated after a 403.
- smfd: the UDM may discover the SMF (`allowedNfTypes` of `nsmf-event-exposure`) (#2775).
- State file: an earlier smfd ignores IPv6 prefixes and drops them. Release the IPv6 sessions before
  a downgrade (#2668).
- tsctsf: `notificationTargetAddr` needs a scheme; `host:port` is refused. (#3666)
- tsctsf: with actuation on, an update that the PCF does not take is answered with an error and the
  old values stay (#3124).
- tsctsf: notifications are sent after the answer, in parallel; a target that does not answer three
  times is paused for 60 s (#3127).
- ucmfd: a wrong `ucmfNotificationUri` is refused with the cause `MANDATORY_IE_INCORRECT`. (#3666)
- udmd, udrd: the UDM stores a new SQN only while the UDR still has the one it read (#2782).
- udmd: the default `allowed_nf_types` names the consumers of the Nudm services (TS 23.502 table
  5.2.3.1-1), the SCP and the UDR; the PCF is not one of them. Each Nudm service has its own list. A
  configured list is still used as it is (#2772).
- udmd: `ue-context-in-amf-data` is a `UeContextInAmfData`, from the registrations of both accesses
  (#2784). It was the stored registration.
- udmd: a modification of an AMF registration and a deregistration of an SMF or SMSF are accepted
  from the registered NF instance or one of its NF set (TS 29.503 Table 6.2.3.5.2.2-1).
- udmd: a UECM registration is written by the NF it is about: AMF, SMF or SMSF, under its own NF
  instance ID. The HSS deregisters an AMF and registers the IP-SM-GW. Other callers get 403 (#2775).
- udmd: UE parameters that a UE acknowledged are not sent again with its next registrations, except
  in another device (#2790)
- udmd: the combined read of the subscription data sets has steering and UE parameters protected, as
  the read of the am-data has (#2790)
- udmd: a failure of the UDR is answered with 504 (not reached), 502 (the UDR answers 5xx or 429) or
  500 (it refuses, or its answer cannot be read), and no longer with 503, the status for an overload
  of the UDM (TS 29.500 §6.4.2). Monitoring that counts these 503 answers has to be adapted. (#3569)
- udmd: a UE context without a registration ends after 10 minutes, and a full table makes room
  instead of refusing. `implicitUnsubscribe` ends an SDM subscription with the registration of its
  NF; other subscriptions get an expiry of at most a day (#2769, #2770).
- udrd: a GET of an application data collection refuses an unknown or unreadable query parameter,
  and needs one where TS 29.519 does. The parameter `application-ids` of the PFD collection, which
  is not in the specification, is gone; use `appId` (#2970).
- udrd in Kubernetes and Helm keeps its registrations, policy, application and exposure data and
  change subscriptions over a restart, on a PersistentVolumeClaim (#2965). Where MongoDB has no
  persistent volume it is an emptyDir, kept over a restart of the container only. An upgrade creates
  the claim `udr-state` (`<release>-udr-state`) and replaces the udr pod.
  `udr.durableState.enabled=false` turns it off in the chart.
- udrd warns at start when it has no state file (#2965).
- udrd, pcfd: a change of policy data is told with the array of `PolicyDataChangeNotification` of TS
  29.519, with the document in the member of its type and the `notifId` of the subscription. Update
  pcfd before udrd: an older pcfd refuses the array (#2966).
- udrd: the state file is a log to which each change is appended, instead of a JSON document of the
  whole store written at every change. The old file is converted at the first start; an earlier
  release cannot read the new one (#2978).
- upfd: a PDR or FAR for an interface that it does not have, or for the SMF without a tunnel, is
  refused with Rule creation/modification failure (#2668).
- upfd: a PDR, FAR or URR with an IE upfd does not apply is refused with cause 73 (#2756). The UPF
  exits with a failure code when its data plane, PFCP server or a report task has ended; without a
  TUN use `--no-dataplane` (#3142).
- upfd: no Error Indication is sent in the first 60 s after a start
  (`--error-indication-holdoff-secs`), so that the SMF can restore its sessions.
- With `NEXTGCORE_SBI_SCP_DISCOVERY=scp` an NF does not start without a key for client credentials
  assertions, under the `dev` profile either. An NF without the setting starts as before (#2931)
- smfd: when the Session-AMBR or the default QoS of a session in EPS changes, the MME gets an Update
  Bearer Request for the default bearer (TS 23.401 §5.4.2.1, §5.4.3). Before, only the UPF had the
  change. A change during a move is told after it. An MME that refuses does not end the session
  (#3799).
- smfd, mmed, sgwcd: that Update Bearer Request has the new Session-AMBR or the new description of
  the default QoS flow in the PCO or extended PCO, and the MME passes it to the UE (TS 23.502
  §4.11.1.5.4.3). The MME and the SGW-C say in the Modify Bearer Request that the extended PCO is
  supported (#3811, first part).
- mmed: the EMM cause of an ATTACH REJECT follows TS 29.272 Table A.1 when the HSS refuses the
  subscriber (#3791).
- amfd: the NAS algorithms are selected by the order of `amf.security.integrity_order` and
  `ciphering_order` (TS 33.501 §6.7.1.1). Before, the lists only said which ones are allowed, and
  the AMF preferred NIA2, NIA1, NIA3 and NEA2, NEA1, NEA3. NEA0 and NIA0 come last wherever they
  are, with a warning at the start when they stand before others (#3985).
- amfd, mmed: the N26 peers (`AMF_N26_MME_ADDR`, `mme.n26.client.amf`) can be host names, which are
  looked up again while the NF runs. N26 messages are taken from the configured peers (#3837).
- pcrfd: `--max-sess` is a limit now. The request for a further Gx session is refused with 3004 or
  5012, and counted. Without the flag there is no limit; the default of 1024 had no effect before
  (#3849).
- NFs: a setting that is accepted and has no effect gives one warning at the start that says what to
  use instead, and `--help` calls the flag deprecated: `--log-file`, `--daemon`, `--db-name`,
  `--diameter-config`, `hss.diameter.port_tls`, `hss.diameter.no_fwd`, `pcrf.diameter.port_tls`, and
  `SecPort` of a freeDiameter file (#3849).
- smfd: the state file is a log. A change appends the records that changed, about 4 KB for a session
  establishment, instead of writing the whole state (28 MB with 10,000 sessions). 100 establishments
  at once with 10,000 sessions: 95 % within 0.08 to 0.14 s instead of 0.35 to 0.44 s, on a laptop
  (#3232).
- udrd, hssd: a session `type` that is not known is not served as IPv4v6 any more (#3910).
- udrd: a request on `subscription-data` with a SUCI in the path is refused with 400
  `MANDATORY_IE_INCORRECT`; the conversion of a null-scheme SUCI, which gave a wrong SUPI, is gone
  (#3888).
- demos D440C, D441A, D441C and D445A: the lines `ue-mobility ingest` (nwdafd), `action=throttle`
  and `action=restore` (pcfd) and `ueid` (nefd) name the UE as `ue-xxxxxxxx` and not by its SUPI or
  External Identifier; a debug line says which UE that is (#3882).
- udrd, udmd: the UDR takes writes of the provisioned parameters and of the authentication
  subscription from the UDM only, as for the context data (#4017).
- udmd, mbsmfd: a notification waits 2 s for a connection, before 5 s (#4016).

### Fixed
- **An SCTP association that never sets NG up no longer holds a place for ever** (#3141). amfd sends
  a SHUTDOWN after `amf.ngap.setup_timeout_ms` and counts it in `amf_ng_setup_timeouts_total`.
  For a gNB whose NG Setup was refused the log names its address and the last cause.
- **The default SCTP backend keeps nothing for an INIT** (#2674). An association began with the INIT
  and stayed if the peer went no further. Now its state travels in the State Cookie, signed and valid
  for 60 s, and the COOKIE ECHO sets the association up (RFC 9260 section 5.1.3). An INIT no longer
  reaches a live association. When a gNB restarts and connects again from its address, amfd first
  ends the old association, with its UEs, and then takes up the new one (section 5.2.4).
- **sctp-proto checks lengths before it reads.** A chunk or parameter shorter than its fields (RFC
  9260 sections 3.2 and 3.3) is an error in every parser, whatever follows it in the packet. An
  endpoint without a server configuration ignores an INIT. TSNs wrap around in every sum, and a
  FORWARD TSN moves the cumulative TSN in one step.
- **The default SCTP backend limits what it stores of received data**, in amfd (N2) and in mmed (S1
  and SBc). An association stores twice its receive buffer (512 KiB in amfd) at most, bookkeeping
  included, and the advertised window follows that. If the store is full and nothing in it can be
  read, the association ends with an ABORT and is counted in
  `amf_sctp_associations_out_of_room_total`. DATA without user data ends it too, and DATA on a
  stream that was not negotiated is answered with an ERROR (RFC 9260 sections 6.2 and 6.5). A peer
  has one stream reset outstanding at a time (RFC 6525 section 5.1.1). INITs from one address are
  answered up to 64 per second; `amf_sctp_inits_dropped_total` counts the others.
- **The default SCTP backend sends data again that its peer took back.** It threw a chunk away when
  a gap block acknowledged it, though the peer may drop it until the cumulative TSN covers it (RFC
  9260 section 6.2).
- **amfd notices that a gNB is gone** (#2673). The default SCTP backend reported neither an ABORT, a
  SHUTDOWN nor a silent peer, so the gNB's UEs stayed CM-CONNECTED and were not paged. Each now ends
  the gNB's session once and frees the association. The UEs are released 100 at a time, so that the
  other gNBs are served meanwhile.
- **udmd resynchronises TUAK subscribers** (#2652). It checked every AUTS with MILENAGE, so a USIM with
  TUAK that was out of step was refused with 403 and could not register again.
- **udmd resynchronises after a restart, and with several instances** (#2781). It accepted an AUTS only
  for the last RAND it had issued itself. Now the RAND of the request counts, checked by MAC-S. An old
  AUTS no longer takes the stored SQN back to values that were used.
- **udmd finds the UDR and the AUSF at the NRF** (#2773). It never asked, so without `UDR_SBI_ADDR` every
  request failed, and without `AUSF_SBI_ADDR` SoR and UPU data were withheld. SoR and UPU protection
  now go only to the AUSF that authenticated the UE; before, any cached AUSF could be asked, and the UE
  refuses its MAC. A discovered UDR comes before `UDR_SBI_ADDR`.
- **One busy gNB no longer delays the SCTP timers of the others** (#2677): retransmissions and
  handshakes waited until no packet had arrived for 100 ms.
- **The error of a failed access token request no longer holds the NRF's answer** (#2626). The whole
  body of a refusal, or the value a malformed token response carried, went into the log of the NF
  that asked and, through the SCP, into the ProblemDetails sent to the consumer. The error now
  carries the status and a known code (TS 29.510 AccessTokenErr, `MISSING_PARAMETER`,
  `MISSING_BODY`), else `(unknown code)`; the NRF's own log has the reason. The SCP chooses 400
  `MISSING_ACCESS_TOKEN_INFO` or 403 `ACCESS_TOKEN_DENIED` by that code, not by searching the text.
  The `Debug` output of the token request, response and consumer shows no token and no assertion.
- **nefd identifies an AF by the access token it presents, without requiring one** (#2637). Under the
  `dev` SBI profile no caller had an identity, so no AF could have the cell-level location
  `nef.cell_location_afs` lists it for, and its subscriptions were anyone's to delete. A token
  presented to the monitoring APIs is now verified (the NRF's signature, expiry, audience `NEF`, scope
  `nnef-eventexposure`) and its subject owns what it creates.
- **Demo D442S no longer refuses an honest HINT** (#2582). The simulator rounded positions to whole
  metres, which gave every sensing report of a second the same error, and the tracker's covariance
  came out too small: 260 of 1000 honest p1 replays failed validation. nextgsim now carries
  millimetres, in the heartbeat and in `sim_truth_log`; the AF probe (`nsenf_af_probe`) reads
  decimals there. **Upgrade the AF probe before the UE**: an older probe skips a truth line with a
  decimal. senfd's replay mirrors this and flies D442S's two routes: 10 000 of 10 000 honest runs of
  each pass.
- **lmfd: each DetermineLocation positions the UE** (#3083). The first position of a UE answered all
  later requests, whatever its age. Now it may answer only for `--position-reuse-secs` (default 5, 0 is
  off), in the same serving cell and when it meets the requested accuracy, and never an emergency
  request. Stored positions are removed after 10 minutes.
- **The D442A and D442S runs on Kubernetes wait for senfd to drop the parked drone's track before the
  new UE starts** (#2617). A new UE sensed while that track lived fed it, so no new object was
  confirmed. The wait reads senfd's `track obj=<n> lost` line. A track not dropped within 20 s fails
  the run, which names it.
- **lmfd: a UE that registers again can be positioned** (#3084). The AMF drops the N1N2 subscription of
  the LMF with the UE context, and the LMF went on relying on it, so each request ended in 504. The LMF
  now subscribes for each positioning request and deletes the subscription before it.
- **smfd names a SEID as upfd does, and its PCC rule lines name it** (#2508). Every smfd log line
  that prints a SEID now prints it as `0x2`, the form upfd uses, rather than zero-padded to 16
  digits (`0x0000000000000002`), so the same session's smfd and upfd lines match. On a PCF decision
  that changes the PCC rules enforced at the UPF (`smf.policy.pcc_sdf_enforcement`), smfd now logs
  `Requesting PCF PCC rule <id> on ref=<ref> (SEID=<upf seid>): ...` before the PFCP Session
  Modification, and its `Installed`, `Changed` and `Removed PCF PCC rule` lines name the UPF's
  SEID too; before, only the establishment's did. A log scrape that matches the zero-padded form
  must change.
- **Bodies cross N32-f byte for byte in TLS mode** (#2941). A `multipart/related` body keeps its N1 and
  N2 parts, and a body that is not UTF-8 is no longer dropped.
- **An object without attributes crosses N32-f in PRINS mode.** A member such as `"a": {}` of a JSON
  body was missing in the body that the other side got. It is now a payload element of its own.
- **N1 and N2 parts cross N32-f in PRINS mode** (#2941), each as the two payload elements of TS 29.573
  §6.2.5.2.8, with the data encrypted. A part that no `contentId` of the JSON body refers to has no
  such form: the message is refused, 415 for a request and 502 for an answer. The encrypted values of
  one message, each counted once per reference to it, may have 1 MiB together, the limit of a request
  body on the SBI. Beyond it seppd does not send the message, and refuses a received one with
  `MESSAGE_RECONSTRUCTION_FAILED`. A request whose whole N32-f message in PRINS mode is over 1 MiB is
  answered with 413 and not sent. Upgrade both SEPPs before multipart bodies go through PRINS.
- **seppd relays the headers of an answer** (#2940). `Location`, `ETag`, `Retry-After`, `Content-Type`,
  the `3gpp-Sbi-*` headers and every other end-to-end header reach the consumer NF in TLS and in PRINS
  mode; every answer was labelled `application/json` before. Each SEPP adds itself to `Via` (TS 29.500
  §6.10.8.3). A 307 or 308 goes to the consumer NF; seppd does not follow it any more. seppd does not
  relay `x-forwarded-client-cert`, which is about one connection, in a request or an answer.
- **seppd uses the standard form of N32-f in TLS mode** (#2938). It sends and accepts ordinary SBI
  requests on N32-f: method, path, query, headers and body, with the target NF in
  `3gpp-Sbi-Target-apiRoot`, or in the request URI when a SEPP does not support that header (TS 29.500
  §6.1.4.3.4). Request bodies now reach the target NF. The checks of a received request are the same
  as before.
- **seppd forwards the query of a request** (#2939). A request to another PLMN lost everything after
  `?`, in TLS and in PRINS mode. It now leaves as the NF encoded it, and
  `GET /nsepp-telescopic/v1/mapping` reads its two parameters from a real request.
- **pcfd changes an AF app session as TS 29.514 says** (#2842). A PATCH is merged into the service
  information pcfd holds; before, a PATCH of one rate made the PCC rule again from that rate alone,
  without its flows. `null` and `fStatus: REMOVED` remove. An app session restored from an older state
  file holds no such information: a PATCH of a part of a media component is refused 400
  `INVALID_SERVICE_INFORMATION` and changes nothing; the whole component is applied.
- **pcfd no longer loses a change made at the same time as another** (#2847). Two AFs on one PDU session,
  or an AMF's Update during a re-evaluation, could each write back an old copy.
- **A retried policy notification of pcfd no longer undoes a later one** (#2854). pcfd sends the SMF one
  UpdateNotify of an SM policy at a time, builds each attempt from the state at that moment, and names a
  removed rule until the SMF has taken the removal, repeating it for about 35 minutes at most. It
  waits 15 s for the SMF's answer, not 3 s; an AF's request does not wait for it.
- **pcfd's allocation events have the names of TS 29.514 and say what the SMF reported** (#2844, #2845):
  `SUCCESSFUL_RESOURCES_ALLOCATION` and `FAILED_RESOURCES_ALLOCATION`, the latter with
  `failedResourcAllocReports`. See the upgrade note.
- **An SBI answer that stops in the middle no longer holds the caller for ever** (#2910). The SBI
  client's request time-out (30 s by default) now covers the response body, and so do the 10 s for
  an access token and for the NRF's token keys. A heartbeat waits for the NRF for two intervals, at
  least 5 s, and then the next one is sent; before, one stalled answer ended the heartbeats, and
  the NRF suspended the NF. A connection on which a request got no answer is not used again,
  also when the caller gave up before the time-out.
- **A quiet or slow peer no longer keeps an SBI connection for ever** (#2911): time-outs, a PING and
  connection limits in the SBI server, set with the `NEXTGCORE_SBI_*` variables of the
  configuration overview. `stop()` no longer waits for peers that have not opened HTTP/2. New
  metrics: `nextgcore_sbi_connections` and `nextgcore_sbi_connections_refused_total`.
- **An NRF outage no longer makes every NF refuse valid tokens after 5 minutes** (#2914). The keys an
  NF holds stay in use for up to an hour while the NRF cannot be reached. Requests share one fetch
  of the keys, it starts before the keys run out, and after a failure the next one waits.
- **Tokens with unknown key names no longer cost one NRF request each** (#2915). An NF asks the NRF
  for its keys again at most every 10 s because of such a token. Until then it is refused with 401,
  or with 503 while the NRF cannot be reached.
- eesd checks both sides of an EEC context relocation (TS 29.558 §5.10): `srcEesId` must name a
  configured peer EES, and the pull and push operations admit only such a peer, known by the subject
  of its token. The token for a pull is issued for that one NF instance and sent over https only. A
  received context is stored when its `cntxId` and `eecId` are the ones asked for, and never replaces
  another EEC's; the query values are encoded.
- **udrd opens a MongoDB that was not up when it started** (#2964). It tried once and then answered
  every read of subscriber data 500 until it was restarted. It now tries until MongoDB answers, and
  registers with the NRF only then. Until then it answers every request 503, and is alive but not
  ready (`GET /ready` is 503, which the Kubernetes readiness probe asks on the metrics port). A
  `db_uri` that is not a MongoDB URI fails startup, so correct one that is there without effect, or
  remove it. A UDR with neither `db_uri` nor `DB_URI` serves and registers as before.
- **The SBI server's 413 has the TS 29.500 cause** (#2481). When a request body is over the
  server's limit (1 MiB by default, 64 KiB in senfd), every NF answers 413 with the ProblemDetails
  cause `MAX_JSON_SIZE_EXCEEDED` and title "Content Too Large" (TS 29.500 Table 5.2.7.2-1). Before,
  the cause was `PAYLOAD_TOO_LARGE`, which TS 29.500 does not define. The server's WARN line says
  `reason=MAX_JSON_SIZE_EXCEEDED` to match. No NF and no nextgsim client read the old cause.
- **amfd treats the subscriber named by a 5G-GUTI as a claim until it is proven.** It becomes the
  connection's identity when the UE is authenticated, or when a message passes the integrity check
  with the held security context. Until then the subscriber's context stays unchanged and nothing is
  reported about it (TS 24.501 §5.5.1.2.8 f)). The same holds for a context from an old AMF, which is
  handed back unless its subscriber authenticates.
- **amfd processes a DEREGISTRATION ACCEPT only as the answer to its own DEREGISTRATION REQUEST**
  (TS 24.501 §5.5.2.3). Any other one is logged and discarded.
- **amfd keeps a UE's record after its NG connection ends only if the UE is registered.** One rule
  now covers the UE Context Release Complete, a release without one, NG Reset and the loss of the
  association. A UE whose REGISTRATION ACCEPT is unanswered counts as registered (TS 24.501
  §5.5.1.2.8 a)), under the mobile reachable timer. A REGISTRATION REJECT that ends the procedure
  releases the connection. At most `AMF_MAX_UNAUTHENTICATED_UES` (default 4096) UEs that have not
  authenticated are held: the oldest makes room, counted by `amf_unauthenticated_ue_dropped`.
  Unauthenticated emergency registrations have a limit of their own,
  `AMF_MAX_UNAUTHENTICATED_EMERGENCY_UES`; one with a PDU session is never dropped.
- **amfd undoes a registration that does not complete.** The UDM registration, the SDM subscription,
  the policy associations, the NSACF admissions and the SMF sessions made for it are ended when the
  UE's record is dropped.
- **amfd names the GUAMI it registered with when it ends a UDM registration** (`guami`, mandatory in
  TS 29.503 §6.2.6.2.7). An answer 403 `INVALID_GUAMI` means another AMF serves the subscriber, so
  there is nothing to end.
- **amfd accepts an emergency REGISTRATION REQUEST on an NG connection that has no NAS context**, as
  it does an initial one, for example after a SERVICE REJECT.
- **amfd keeps a registered UE's 5G NAS security context until the security mode control completes**
  (TS 24.501 §5.4.2.5). A UE that is authenticated again and rejects the SECURITY MODE COMMAND, does
  not answer it or loses its connection goes on with the context, the keys and the NAS COUNTs it had.
  Only what the request and the authentication wrote is taken back.
- **amfd chooses the 5GMM cause of a REGISTRATION REJECT from the `cause` of the AUSF's, UDM's or PCF's
  answer** (#3201). #7, after which a UE stays away until it is switched off, is sent only when the
  subscriber is refused. A SUCI that cannot be decrypted, or a 403 without a known cause, gives #90, and
  the UE tries again. A refused roaming gives #11, a serving network that is not authorized #73.
- **amfd sends AUTHENTICATION REJECT only when the UE failed the authentication** (#2798): its RES* is
  wrong, or the AUSF answers AUTHENTICATION_FAILURE. When the confirmation itself fails, for example
  because the AUSF is not reachable or its answer has no KSEAF, the registration or service request is
  rejected with a cause after which the UE tries again. A registered UE keeps its context, and an
  emergency registration goes on unauthenticated where the policy permits it.
- **amfd holds a 5G NAS security context in one record.** When a UE that registers on a new NG
  connection proves with a protected message that it is a UE amfd holds, its context moves there, with
  its sessions, policy associations and NAS COUNTs. Its old connection is released, and a handover in
  preparation is cancelled first.
- **amfd processes a SECURITY MODE REJECT only as the answer to a SECURITY MODE COMMAND** on the same
  connection. Any other one is logged and discarded.
- **The HTTP/3 SBI transport answers an oversize body as HTTP/2 does** (#2483; `nextgcore-sbi`
  feature `http3`, a prototype). Before, it refused the body with a bare 413 with no ProblemDetails,
  and always against the 1 MiB default. It now sends the same 413 ProblemDetails as the HTTP/2
  server (cause `MAX_JSON_SIZE_EXCEEDED`), built by the same function, logs the same WARN, and
  enforces `Http3ServerConfig::max_request_body_size`. That field is new: build the config with
  `Http3ServerConfig::new`, which sets the default, and `with_max_request_body_size`.
- **ausfd removes authentications that have ended** (#2642). Contexts were never removed, so after
  `--max-ue` (1024) different SUCIs every new one was refused with 400. An unconfirmed one now ends
  after 60 s (`--auth-timeout`), a finished one after 30 s (`--auth-retention`), and an identity the
  UDM refuses is not stored. A second authentication of a subscriber no longer cancels the first. In
  a full table the oldest makes room, counted by `ausf_authentications_dropped_total`. The default
  of `--max-ue` is 4096 instead of 1024, at most 3 KB each. The first result is final; a wrong
  confirmation after a success gets no key. The latest KAUSF is kept for at most `--max-kausf`
  (65536) subscribers: set it to at least the number this AUSF serves. An authentication stores its
  KAUSF once, and SoR and UPU protection take the key and its counter together.
- **ausfd reports every failed EAP-AKA' authentication to the UDM** (#2646), also for an unsupported
  KDF, a detected bidding down and an AKA'-Authentication-Reject (TS 33.501 §5.8a).
- **ausfd checks the attribute lengths of an EAP-AKA' packet** (#2648). A response that is not well
  formed is a failed authentication, answered and reported to the UDM as such.
- **ausfd's Debug output of the EAP-AKA' keys holds none of them** (#2655), MSK and EMSK included.
- **ausfd and nextgcore-crypt compare received MACs and RES in constant time** (#2654): AT_MAC, RES,
  RES*, the MAC tags of ECIES Profile A and B, and AES-CMAC, all with `nextgcore_crypt::ct::ct_eq`.
- **ausfd logs no SUPI or SUCI at info level and above** (#2656). Lines name an authentication by its
  `authCtxId`; the identity is in debug lines.
- **lmfd: a finished positioning leaves the measurement store** (#3082). Its entry and its report are
  removed when it completes, fails, times out or is reaped, so `--max-measurements` limits the
  positionings in progress and not all of them since the start. A result that arrives in the moment
  the response-time budget ends is returned instead of 504.
- **The HTTP/3 SBI transport answers a malformed path as HTTP/2 does** (#2490; feature `http3`).
  Before, it refused an empty or dot path segment (#1939) with a bare 400 and no ProblemDetails.
  It now sends the HTTP/2 server's 400 ProblemDetails, cause `INVALID_MSG_FORMAT`
  (TS 29.500 Table 5.2.7.2-1), built by the same function. The handler still does not run.
- **smfd gives an address out again only when its old session is gone at the UPF** (#2658). A PFCP
  Session Deletion that failed was forgotten, and the next session got the address while the UPF still
  forwarded for the old one. The deletion is now kept, over a restart too with durable state, and sent
  again until the UPF confirms it; the address waits for it. It is also freed when the UPF is taken out
  of `UPF_PFCP_ADDR`, or once it has had no association for the new
  `SMF_N4_DELETION_ADDRESS_HOLD_SECS` (unset: no limit). New gauges:
  `smf_ipv4_pool_held_addresses`, `smf_n4_deletions_unconfirmed`.
- **smfd checks the PTI of the UE's 5GSM messages** (#2659, TS 24.501 §7.3.1). A RELEASE COMPLETE that
  answered no release command dropped a live session. An answer whose PTI is not in use now gets 5GSM
  STATUS #47, a request with PTI 0 gets #81, and a reserved PTI is ignored.
- **smfd tells the UE and the gNB when the PCF ends a session** (#2735). Only the AMF was told, so the
  UE kept a session without traffic. smfd now answers the PCF at once and runs the release of TS 23.502
  §4.3.4.2, with a 5GSM cause that follows the PCF's. An idle UE is not paged for it.
- **smfd keeps one SM context per PDU session** (#2729). A create for a session smfd already held made a
  second one, with its own N4 session, address and policy association. The held one is now released
  first, and its AMF told if it is another one. `requestType` `EXISTING_PDU_SESSION` now keeps the held
  session and its address, and is refused with 5GSM cause #54 when there is none.
  A create waits at most 10 s for an earlier one of the same session, an emergency create 5 s, after
  which it stops the earlier one and goes ahead.
- **smfd reports events only for the sessions a subscription is about** (#2718, TS 29.508 Table
  5.6.2.2-1). `gpsi`, `dnn` and `snssai` are compared with the session, for `QOS_MON` too. A
  subscription that names no UE and has no `anyUeInd: true`, or whose target is malformed, is refused
  with 400. So is one with `groupId`: smfd does not know the groups of a UE. A consumer that named its
  UE by GPSI gets the GPSI in the notification and not the SUPI.
- **nwdafd: an events subscription that has ended is removed** (#2878). Once `monDur` or `maxReportNbr`
  was reached and its consumer told, it stayed in the store and the state file for ever, so after 1024
  of them every new one was refused, and the load sent to the NRF only grew. Its termination notice is
  now tried on up to three dispatcher ticks. A full store answers 503 `NF_CONGESTION` with
  `Retry-After`, no longer 400, for ML model provision subscriptions too.
- **bsfd does not give a PDU session binding ID twice** (#3010). The IDs counted from 1 at every
  start, so after a restart of the BSF a PCF could change or remove a new binding with an ID it held
  from before. They are now random. DELETE with an ID the BSF does not know is 404, no longer 400.
- **bsfd no longer drops the binding of a live PDU session after an hour** (#3009). A PDU session
  binding without an `expiry` was removed 3600 s after its registration, and an AF then no longer found
  the PCF. It now stays until its PCF removes it. For bindings a PCF lost, the BSF asks the PCF at its
  `cleanUpCallbackUri` (TS 29.521 §4.2.8.2, StaleRegistration), which pcfd now registers. A PATCH that
  moves the `expiry` is also honoured: the binding used to go at the old time. The new gauge
  `bsf_pcf_bindings_unanswered` counts the bindings whose PCF does not answer.
- **bsfd takes 100,000 bindings of each kind** (#3011), no longer 1024 PDU session bindings and any
  number of UE and MBS bindings. `bsf.limits` sets each limit, and `--max-sess` still sets the first.
  A full table is answered 500 `INSUFFICIENT_RESOURCES`, not 400, and the new gauge
  `bsf_pcf_bindings_limit` shows the limits.
- **bsfd refuses a discovery with a malformed UE address** (#3161): 400
  `MANDATORY_QUERY_PARAM_INCORRECT` for `ipv4Addr`, `ipv6Prefix` and `macAddr48`. The first two were
  answered 204, and a malformed `macAddr48` could return the binding of another UE.
- **A bsfd lookup no longer reads every binding** (#3011). Discovery of PDU session, UE and MBS session
  bindings and the check for an existing one use an index.
- **eesd takes an ACR status update only from an EAS of the relocation** (#2634). Any caller with the
  `eees-acrstatus-update` scope could complete or fail another EAS's relocation by giving its `easId`.
  The reporter is now the caller's own registration of that `easId`; a caller without one gets 403.
- **eesd's TARGET_INFORMATION names the selected T-EAS** (#2635). The profile was looked up by `easId`,
  which all instances of an application share, so the notification could name the S-EAS. `determine`
  also no longer selects the S-EAS itself when its endpoint is written with other address forms.
- **all SBI NFs:** the requests that an NF sends while it serves another one carry the trace ID of
  that one in `traceparent`; before, each request had a new one (#2932).
- All NFs: a request body with a `Content-Encoding` other than `identity` is answered 415 with
  `Accept-Encoding: identity`, not 400 (TS 29.500 §6.9.2.1). The SCP and the SEPP relay it. (#2927)
- All NFs: an overload report with the same or an older timestamp no longer replaces the one that
  applies (TS 29.500 §6.4.3.4.2). (#2924)
- All NFs: the answer to a refused access token does not quote the token's claims. (#2629)
- All NFs: the claims `producerSnssaiList`, `producerNsiList`, `producerNfSetId` and
  `producerNfServiceSetId` of an access token are compared with the registered profile; a mismatch
  is answered 403 `ACCESS_TOKEN_CLAIM_MISMATCH`. (#2913)
- All NFs: `NEXTGCORE_SBI_CCA_SIGNING_KEY_FILE` can be a PEM file (PKCS #8 or SEC 1) (#2931)
- Every MongoDB call has a time limit (2 s, or `socketTimeoutMS` of the URI). A store that takes the
  connection and does not answer no longer blocks udrd, bsfd, hssd, pcrfd, nssfd, pcfd, the web UI
  and the AMF (#2930).
- sbi, eesd: a `Retry-After` of the NRF or the ECS no longer holds back the deregistration of an NF
  or EES that stops (#3415).
- sbi: an NF with `NEXTGCORE_SBI_SCP_DISCOVERY=scp` that registers at no NRF tells the SCP its NF
  type (#2931)
- sbi: a request that cannot be delivered is also sent to an instance that failed in the last 30 s,
  when there is no other one (#3704).
- sbi, every NF that sends notifications: a notification or callback has `3gpp-Sbi-Callback` with
  the type of TS 29.500 Annex B, and the major API version from 2 on (TS 29.500 §6.10.7) (#3445)
- sbi: a client follows a redirect to a producer that it knows from discovery, and asks for the
  resource there from then on (#2925)
- sbi: a client tests its idle connections with a PING, so a peer that vanished does not cost the
  next request its time-out (#2926)
- sbi: every client for a peer NF reads answers of at most 4 MiB (#2933)
- sbi: requests to a peer that does not answer fail together within one connect time-out, and
  `request_timeout` covers the wait for a connection (#2920)
- sbi: the client caches keep at most 128 peers and drop the least recently used one; callback
  addresses have their own cache (#2921)
- **sbi:** overload control holds back the lowest message priorities first, a request passes its
  priority on to the requests it causes, and no more traffic is held back than the producer asked
  for (#2923).
- **sbi:** a very large OCI or discovery validity no longer panics the caller or disables overload
  control (#2916).
- sbi: producers are taken by priority and capacity (#2919), and dialled by their FQDN over TLS
  (#2918)
- sbi: a `3gpp-Sbi-Binding` is sent back as a routing binding only with requests for the resource it
  came with (#2931).
- sbi, nssfd: the access token request for a producer of another PLMN names both PLMNs
  (`requesterPlmn`, `targetPlmn`), and such a token is kept per PLMN. nssfd uses it for the query to
  a home NSSF (#3317).
- sbi, nrfd: an access token is taken only from the NF instance it was issued to; a mismatch with
  the client certificate is 401 (#2912)
- amfd: the NSSF is told the home PLMN of a roaming UE, the groups of the subscribed S-NSSAIs and
  whether the UE supports them (TS 29.531 §6.1.3.2.3.1) (#3285)
- amfd: the Configured NSSAI that the NSSF returns is sent to the UE in the Registration Accept
  (#3274)
- amfd: after a new authentication of a connected UE, the gNB gets a K_gNB of the new K_AMF in a UE
  Context Modification Request. The NH chain of handovers changes when the gNB has confirmed it, not
  before (#2810).
- amfd: a RAN Configuration Update on an association without an NG Setup is answered with RAN
  Configuration Update Failure, and nothing of it is kept. One association per gNB is supported
  (#2689).
- amfd: after every authentication, 5G-AKA and EAP-AKA', the SUPI from the AUSF is compared with the
  subscriber of the UE record before the record changes. The confirmation goes to the AUSF that made
  the challenge (#3219). An emergency registration without an AUSF result uses 5G-IA0 only on a
  record without a SUPI; a registered UE whose request was verified goes on under its current
  security context, and its non-emergency PDU sessions are released.
- amfd: an emergency registration goes on when the authentication fails, where the policy allows
  unauthenticated emergency registrations (#2804).
- amfd: authentication failures are counted per authentication, so a USIM can be resynchronised more
  than once, and an AUTHENTICATION FAILURE that answers no request is discarded (#2799).
- amfd: the AMF asks the AUSF to remove the result of an authentication when the NAS security mode
  control after it fails and when the UE is purged after its deregistration, for 5G AKA and EAP-AKA'
  (TS 29.509 §5.2.2.2.5, §5.2.2.2.6) (#3162)
- amfd: a UE that was paged for its deregistration and then has an emergency session is paged anew
  after that session (#3524)
- amfd: under NAS congestion, registrations with an emergency or high priority establishment cause,
  of UEs with a priority subscription, and that answer a page are not refused any more (#2809).
- amfd: the UE context information for terminating domain selection has `supportVoPS`, and
  `lastActTime` for an idle UE too; an `info-class` other than `TADS` is refused (#2837).
- amfd: the TAC of a 5GS tracking area always has six digits, also below 0x10000, where event
  reports, locations and AM policy requests had four (#3498).
- amfd: CreateUEContext (N2 handover from another AMF) is refused with 403 HANDOVER_FAILURE and
  keeps no context, in place of a 201 with the container of the request (#2823).
- amfd, upfd: log again that a Deregistration Accept went out, the TAC and cell of an Initial UE
  Message, and that the NAT is configured.
- amfd: a UE that was not deregistered because of its emergency session is deregistered when that
  session has ended (#3524)
- amfd: every deregistration, also after T3522 has run out, by the implicit deregistration timer or
  by the loss of the connection, releases the PDU sessions and ends the SDM subscription, the AMF
  registration at the UDM, the policy associations, the slice admission count and the authentication
  result, and reports DEREGISTERED (TS 23.502 §4.5.3, §4.2.11.2) (#2807)
- amfd: a UE in CM-IDLE is paged before a network-initiated deregistration and gets the
  DEREGISTRATION REQUEST on its new connection; one that does not answer is deregistered locally (TS
  23.502 §4.2.2.3.3) (#2806)
- amfd: the REGISTRATION REQUEST in the SECURITY MODE COMPLETE replaces the values of the first one:
  S1 mode, LPP and RACS support, UE radio capability ID, UE policy container, follow-on request and
  the service-level-AA container (TS 24.501 §5.4.2.4) (#2795)
- amfd: a phone without a USIM can register for emergency services with its IMEI or IMEISV when
  `allow_unauthenticated` permits it, and is refused with 5GMM cause #5 when it does not (#2803)
- amfd: the SMF can reach a UE that has no SUPI: the create of its emergency session carries a
  status URI, and the status callback, N1N2MessageTransfer and assign-ebi find it by its PEI and PDU
  session (#2730)
- amfd: a UE in an E-UTRA cell of an ng-eNB is served. Its location goes to the other NFs as an
  `EutraLocation`, and areas with an `ecgiList` are evaluated (#2690).
- amfd: a notification of `Namf_EventExposure` is sent again after a failure, up to five times, and
  those of one subscription arrive in their order; `amf_event_notifications_given_up_total` counts
  what was not delivered (#2638).
- amfd, nefd: what waits for an event subscription is not sent after its expiry, except after its
  last report (#2638).
- amfd: a handover to a forbidden tracking area, to a restricted RAT, or to EPS when the
  subscription restricts the EPC or E-UTRA is refused with `ho-target-not-allowed`. The UE stays at
  the source with its sessions. A UE with emergency services is handed over (#3521)
- amfd: an NG RESET item or an ERROR INDICATION with the RAN UE NGAP ID alone no longer finds a UE
  in CM-IDLE that had this ID before; the connection of the UE that has it now is released (#3492).
- amfd: a UE whose NAS algorithms are not allowed here is taken over from another AMF with other
  algorithms. A UE whose gNB has no key of the new K_AMF yet can be handed over in both directions
  (#3578).
- AMF: the UE policy container of a registration reaches the PCF: its type is 5, and in an initial
  registration it is read from the SECURITY MODE COMPLETE (#2796).
- AMF: UEs of a type that the UCMF switches to manufacturer-assigned radio capability IDs are
  requested to delete the ID they have and are assigned no new one (#3344).
- amfd: deferred location requests are accepted at once, wait for the UE, reach the LMF with all
  event information, and are cancelled in the UE as well (#3386)
- amfd: EnableUEReachability and ProvideLocationInfo with `reqCurrentLoc` page an idle UE (#2827,
  #2828)
- amfd: DetermineLocation names the serving AMF (#3104)
- amfd: a HANDOVER PREPARATION FAILURE has the container that the target gNB gave with its refusal,
  also when another AMF serves the target (#2692).
- amfd: RelocateUEContext for a UE that the AMF has already is refused with HANDOVER_FAILURE, not
  CONTEXT_NOT_FOUND (#2824).
- AMF: a gNB that starts, or starts again, in the area of a broadcast MBS session gets the session.
  Before, it stayed without it, and the loss of the last gNB ended the session (#3235).
- AMF: BROADCAST SESSION RELEASE REQUIRED releases the session at the gNB that sent it, and the
  MB-SMF is told. Before, it had no effect (#3253).
- AMF: Namf_MBSCommunication N2MessageTransfer reaches the gNBs of its list as MULTICAST SESSION
  ACTIVATION, DEACTIVATION or UPDATE REQUEST, and failures go to the MB-SMF (#2838).
- amfd: all SBI requests of a priority UE's procedures carry its message priority, not only the
  session create, and those of an emergency registration, call or session carry one of their own
  (`AMF_EMERGENCY_MESSAGE_PRIORITY`, default 16) (#3281).
- amfd: the AUTHENTICATION REQUEST, AUTHENTICATION RESULT and IDENTITY REQUEST are protected with
  the current NAS security context on a connection with NAS security, also when sent again (TS
  24.501 §4.4.4.2) (#3486)
- amfd: the NG-RAN node of a UE is told its mobility restrictions with the Mobility Restriction
  List: serving PLMN, restricted RATs, forbidden areas, service area, no EPC. It is in every
  HANDOVER REQUEST, in an INITIAL CONTEXT SETUP REQUEST when a restriction applies, and in a
  DOWNLINK NAS TRANSPORT after a change (#2683)
- amfd: `secondaryRatRestrictions` of the subscription are read (#2683)
- amfd: the end of a UE's record, by its timers, a new registration, an aborted procedure, a
  subscription change or a release of the connection, does not release the PDU sessions that moved
  to the EPS over N26; their PDN connections stay (#3746).
- amfd: an SM context that is created at a handover from the EPS has the mandatory
  `smContextStatusUri`, and the AMF frees the session when the SMF says that it was released
  (#3747).
- amfd: when two UEs are handed over to the same MME at once, the Forward Relocation Complete
  Acknowledge goes to the TEID of the right one (#3746).
- amfd: until the UE acknowledges or uses a new 5G-GUTI, it is found by the old and by the new one,
  also in a Service Request, a deregistration and a UE context transfer (TS 24.501 §5.4.4.6,
  §5.5.1.3.8) (#2801)
- amfd: the REGISTRATION ACCEPT of an update from CM-IDLE is sent again until the UE answers it; the
  INITIAL CONTEXT SETUP RESPONSE no longer stops T3550 (#2801)
- amfd: a gNB that a UE moves to right after a new K_AMF was taken into use gets the key of it with
  the New Security Context Indicator in the PATH SWITCH REQUEST ACKNOWLEDGE or the HANDOVER REQUEST
  (#3469).
- amfd: a SECURITY MODE REJECT that is protected with the keys from before the security mode control
  procedure ends that procedure at once, after an initial registration too (#3504).
- amfd: nothing but NG Setup, Error Indication and RAN Configuration Update is processed on an
  association without a successful NG Setup, and a refused gNB is never a target (#2678).
- amfd: Overload Start and Stop reach every gNB, also after a failed send and after an NG Setup
  during the overload (#2680).
- amfd: an ERROR INDICATION for a UE connection that the gNB does not have releases the connection;
  the UE is paged next (#2679).
- amfd: the SMF is told of each PDU session that could not be set up at an Xn handover (#2681).
- amfd: the UE Radio Capability for Paging is kept and sent in PAGING and INITIAL CONTEXT SETUP
  REQUEST (#2687).
- amfd: a UE's request for a radio capability update deletes the stored radio capability (#3466).
- amfd: a UE that comes back from the EPS to the same AMF has one record. The registration, the
  policy associations and the event subscriptions of before go on in it, and a request of another NF
  for the SUPI finds the UE where it is (#3753).
- amfd: the deregistration notification of the UDM with a reason of 5GS to EPS mobility ends the
  record locally, without a DEREGISTRATION REQUEST and without a release of the sessions that moved
  (#3753).
- amfd: the end of an SDM subscription at the UDM and the removal of an authentication result at the
  AUSF are tried again after a failure (#3699).
- amfd: a delete of an AM or UE policy association that fails is tried again at the same PCF, up to
  five times in the background; an association the PCF does not have counts as deleted (#2835).
- amfd: a REGISTRATION REJECT, AUTHENTICATION REJECT or SERVICE REJECT that ends a procedure is
  integrity protected and ciphered once the NAS messages of the connection are secured. The UE
  discarded the plain one and did not learn the cause (#3473).
- amfd: the record of a UE is within its size limit again; the restriction list of its NG-RAN node
  is held apart from it
- amfd: the REGISTRATION REQUEST is read with the NID (0x32) and the UE determined PLMN with
  disaster condition (0x16) of TS 24.501 §8.2.6, and the registration types for disaster roaming are
  an initial registration and a mobility update. Such a UE is told in the REGISTRATION ACCEPT that
  it is registered for normal service. An element that must be understood and is unknown refuses the
  request with 5GMM cause #96 (#2936)
- amfd: a RedCap UE is known by the RedCap Indication IE of the INITIAL UE MESSAGE (TS 23.501 §5.41)
  (#2936)
- amfd: the purge of a UE at the UDM is sent again after a failure, five times at most, and after
  the `Retry-After` of the UDM (#3415).
- amfd: a request of an SMF for a UE in a non-allowed area is refused with UE_IN_NON_ALLOWED_AREA,
  except for emergency services, priority subscriptions and the release of a session. Subscribers of
  the reachability are told REGULATORY_ONLY. (#3474)
- amfd: a change of forbiddenAreas, serviceAreaRestriction, the RAT restrictions and
  coreNetworkTypeRestrictions in the subscription is applied, and told to the UE, the gNB and the
  PCF. A UE that may not be where it is any more is deregistered. (#3474)
- amfd: the number of tracking areas of a limited allowed area (maxNumOfTAs,
  maxNumOfTAsForNotAllowedAreas) is enforced. (#3474)
- amfd: the log names no subscriber at info level and above. A UE is written as `ue-<8 hex digits>`;
  one debug line for each authentication says which SUPI that is. Tools that look for a SUPI or SUCI
  in the AMF log have to change (#2656).
- amfd: the log of a failed NAS integrity check has the UE, the algorithm and the COUNT, and not the
  MAC that would have been right (#2811).
- amfd, nextgcore-nas: HXRES* and the NAS MAC are compared in constant time (#2654).
- amfd: a UE that moves to another AMF with a mobility registration keeps its PDU sessions (#2821).
  The new AMF tells each SMF that it serves the UE, names the sessions that cannot go on to the old
  AMF, and sets up the user planes the UE asks for with the Registration Accept.
- amfd: the UE context sent to another AMF has the attributes of TS 29.518: subscribed AMBR, GPSI,
  policy associations, Allowed NSSAI, EPS bearer identities and the UE security capability IE
  (#2819).
- amfd: after a completed move the old AMF drops the UE, releases the PDU sessions that did not go
  along and ends the policy associations that are not used any more. A status update without a
  context transfer before it changes nothing (#2820).
- amfd: a PDU session is on the slice the UE named, and a slice that is not in the Allowed NSSAI is
  answered with 5GMM cause #90 (#2793).
- amfd: a mobility registration update that asks for other slices gets them without a new
  authentication; a PDU session on a slice the UE is no longer registered on is released (#2794).
- amfd: a SECURITY MODE COMMAND is not sent while an INITIAL CONTEXT SETUP, a handover or a UE
  CONTEXT MODIFICATION with a new K_gNB runs for the UE; it waits as long as T3560 runs for an
  unanswered command, at most, then the connection is released (TS 33.501 §6.9.5.1) (#3458)
- amfd: a pending 5G-GUTI that a UE named in a REGISTRATION REQUEST refused for congestion, or in a
  network that is not served, is not given to it again (TS 33.501 §6.12.3) (#3458)
- amfd: the SMF Selection Subscription data is read at registration, and its changes are subscribed
  to. A PDU session without a DNN gets the default DNN of its slice, or the one of the new setting
  `amf.default_dnn`; a DNN that is not subscribed for the slice, with no wildcard DNN, is refused
  with 5GMM cause #91 before an SMF is selected (TS 23.501 §5.6.1, TS 24.501 §5.4.5.3.1) (#2814)
- amfd: a new PDU session goes to an SMF that serves its S-NSSAI, DNN and TAI; the NRF is asked with
  these three, and with no such SMF the UE gets 5GMM cause #91 with a back-off timer, or #90 (TS
  23.501 §6.3.2, TS 24.501 §5.4.5.3.1) (#2813)
- amfd: when an SMF refuses a PDU session, the UE gets the reject of the SMF with its cause, and no
  longer #26 of the AMF (TS 29.502 §5.2.2.2.1) (#3518)
- amfd, smfd, nwdafd, dccfd: the AUSF and the UDM of a UE are ones that serve it, by the Routing
  Indicator, the SUPI or the GPSI. For the default Routing Indicator the AMF prefers an AUSF that
  lists it (#3511)
- AMF: an event subscription that the UDM makes again after a data loss is not made a second time
  (#3628).
- amfd: a UE context that another AMF of the AMF Set stored is claimed when the UE's message is
  verified with it, and when the UE registers here.
- amfd: when the registration of a UE at another AMF fails, the AMF that keeps the UE tells the SMFs
  that it serves the UE, so that downlink data pages it again; the other AMF sends NOT_TRANSFERRED
  after its own updates to the SMFs have ended (TS 23.502 §4.2.2.2.2 step 10, TS 29.502 §5.2.2.3.1)
  (#3301)
- amfd, udrd: an event subscription for a group (`groupId`) reports the UEs that are in the group.
  The groups come from the new `internal_group_ids` array of the subscriber record. `ONE_TIME` and
  `maxReports` count for each UE, and the subscription goes with a UE to a new AMF. A `groupId` that
  is not one is answered 400. Update the AMF before the UDR (#2833).
- amfd: the UE-AMBR goes to the NG-RAN node with the first PDU session of an NG connection, in the
  INITIAL CONTEXT SETUP REQUEST or the PDU SESSION RESOURCE SETUP REQUEST, and no longer in a
  context setup without a session (TS 38.413 §8.2.1.2, §9.2.2.1) (#3501)
- amfd: a UE-AMBR past the range of the IE is sent as the highest value; before, the INITIAL CONTEXT
  SETUP REQUEST could not be encoded (#3501)
- amfd: an INITIAL CONTEXT SETUP REQUEST with a PDU session always has a UE-AMBR; a UE without one
  gets the highest value there and in a HANDOVER REQUEST, not none or 1 bit/s (#2832)
- amfd, smfd, udmd, mbsmfd, nwdafd: under the `dev` SBI profile an `https` callback URI is dialled
  with TLS. (#3265)
- amfd: start-up, AMF Set takeovers and deregistrations go on when the UE context store stops
  answering. A write that is done late does not replace a newer one or bring a deleted UE back
  (#3164).
- amfd: for a move to EPS, the SMF that has the session is asked for its PDN connection, not a newly
  selected one (#3405).
- amfd: `ueEpsPdnConnection` has the header of the IE (#3508).
- amfd: the eKSI in the MM Context is the ngKSI of the UE's security context, for an idle move and a
  handover to EPS.
- amfd: a UE of a PLMN with a two-digit MNC is found by its mapped GUTI, so its idle move to EPS
  works.
- amfd, lmfd, mbsmfd: a PLMN with a 3-digit MNC has the digit order of TS 38.413 §9.3.3.5 on NG and
  in NRPPa (310/410 is `13 40 01`). Before, it had the order of NAS there, and a gNB of another
  vendor could not connect (#3738). **Upgrade note:** a network with a 3-digit MNC updates the core
  and the nextgsim base stations together. In `lmf.positioning.cells` an `id` that is an NR-CGI in
  hexadecimal has to be changed from `130014-…` to `134001-…`. Nothing changes with a 2-digit MNC.
- amfd: the tracking areas of a multicast group paging have the PLMN Identity of NGAP, and not the
  octets of the TMGI (#3738).
- amfd, smfd: while the data of the UEs is restored at the UDM, a UDM behind the SCP that does not
  answer pauses only its own UEs, if the SCP names it (TS 29.500 §6.10.3.4). (#3647)
- **amfd, smfd, mbsmfd, tsctsf:** a full retry queue gives up the entry that was parked first, also
  when two have the same time, and the 24-hour limit of an entry does not follow the wall clock
  (#3152, #3313).
- amfd: a policy association is ended at the PCF that has it (#2919)
- amfd: the SCP finds the NWDAF for the prediction where a UE is. The AMF always asks the same UCMF
  (#2931)
- amfd: with N26, a UE with S1 mode gets its EPS NAS algorithms in a SECURITY MODE COMMAND, and the
  MME gets the same ones (TS 33.501 §6.7.2). At its first registration this is one more round trip
  (#3717).
- amfd, nrfd, scpd: an AMF that serves several PLMNs registers them and asks for the AUSF's access
  token on behalf of the PLMN of the UE; the token names the PLMN or SNPN that the consumer asked
  for (#3286).
- amfd, smfd, ausfd, pcfd, nextgcore-sbi: a resource that another producer instance made, because
  the selected one could not be reached, is used and deleted at that instance; smfd renews its
  subscription at another UDM when that one cannot be reached (#3532).
- amfd: a registration no longer stops the service for other UEs while the old AMF, the AUSF, the
  UDM, the PCF or the NSACF does not answer. Its steps end within 12 s with 5GMM cause #90, and what
  the peers did is undone (#2797).
- amfd: the UE contexts are no longer copied to look for expired timers, and the UEs of an NG RESET
  are counted once (#2808, #3172).
- amfd: in the Namf services, the integrity of the Registration Request is checked before a UE
  context is handed over, a release or cancel undoes only a context that its own operation prepared,
  parallel EBI assignments get different EBIs, and a public warning goes only to the nodes and areas
  that it names (#2818, #2825, #2826, #2829, #2830, #2831, #2834).
- AUSF: SoR protection codes the access technologies of the steering list as in TS 31.102, with
  satellite E-UTRAN, and the header of the "no change" indication with list type 1 (#2653, #3487).
- AUSF: a result that the UDM may have stored, because its answer was lost, is now removed there
  when the AMF deletes the authentication (#3293).
- ausfd: the UDM gets the authentication result also with only `UDM_SBI_ADDR` set, again after a
  passing failure, and in order. `ausf_udm_reports_given_up_total` counts the ones given up (#2649).
- ausfd: a DELETE of an authentication also removes its result at the UDM (#2645).
- ausfd: an authentication is refused with 403 `SERVING_NETWORK_NOT_AUTHORIZED` when the serving
  network name is not the one of the `3gpp-Sbi-Originating-Network-Id` header or of a verified
  token's `consumerPlmnId` / `consumerSnpnId`. New setting `ausf.serving_networks` for requests with
  neither (#2650).
- ausfd, udmd, pcfd: the UDM of an authentication and the UDR of a subscriber's data are ones that
  serve the subscriber, by the SUPI, the GPSI or the Routing Indicator. A request that does not
  reach its producer goes to no other kind (#3511)
- ausfd: `routingIndicator` of an AuthenticationInfo is checked and used (#3511)
- ausfd, udmd, dccfd, seppd: `--tls` under the `dev` SBI profile makes the listener serve TLS, or
  the NF does not start. ausfd and udmd ignored the option, dccfd and seppd did so without
  `--tls-cert` or `--tls-key` (#3689).
- ausfd: the EAP-AKA' keys are derived from the IMSI digits, or from the NAI, and not from the SUPI
  with its prefix. The refusals of the UDM reach the AMF with their cause (#2643, #2644, #2647).
- **bsfd: a subscription is told only about the PDU sessions it asked for (#3012).** The BSF matches
  `snssaiDnnPairs`, `addSnssaiDnnPairs` and the GPSI. A subscription to PDU session events without a
  pair is refused with 400.
- **bsfd: `SNSSAI_DNN_BINDING_REGISTRATION` and `_DEREGISTRATION` (#3014).** The first and the last
  PDU session of a UE for an S-NSSAI and DNN are told, with `matchSnssaiDnns`. An event the BSF does
  not know is left out of the answer. Notifications of one subscription are sent in order, and a
  binding that expires or that its PCF calls invalid is told as a deregistration.
- **bsfd: NWDAF, TSCTSF, MBSF and 5G DDNMF may use Nbsf_Management (#3017).**
- bsfd: the answer to a subscription has the bindings that exist already (#3013).
- bsfd: binding notifications have the end points and the set of the PCF and the addresses of the UE
  (#3015).
- bsfd: the SamePcf check compares the values in `paraCom`, and of two registrations at the same
  time only one passes (#3016).
- bsfd, dccfd, easdfd, lmfd, nsacfd, nssfd, pcfd, senfd, tsctsf, ucmfd, udrd: under the `dev` SBI
  profile an `https` callback URI is dialled with TLS. (#3666)
- dbi: log lines and errors about a MongoDB URI hold no part of its credentials or options, also
  when the URI is malformed (#3159).
- dccfd: coordination can be turned on (`--coordination`, `DCCF_COORDINATION`, `dccf.coordination`).
  While it is off, the DCCF registers no service and answers new subscriptions with 501 (#2897).
- dccfd: consumers share a producer subscription only when the whole data specification is equal, so
  nobody gets the data of another UE (#2898).
- dccfd: a subscription is answered 201 only once the source has accepted it; without `targetNfId`
  the source is found at the NRF (#2899). AMF and SMF events are collected in the form of those
  services (#2900). A relative `Location` of a source is followed (#2901). An update moves the
  producer subscription (#2902) and never brings a deleted subscription back (#2908).
- dccfd: `Ndccf_ContextManagement` has its standard name and resources, `/data-collection-profiles`
  (#2904), with a limit in total and for each consumer (#2909). The former `/ndccf-contextdocument`
  is gone.
- dccfd: the services allow all consumers of TS 23.288 Table 8.1-1, and
  `dccf.sbi.nrf_profile.allowed_nf_types` can restrict them (#2907).
- dccfd: a request that ends by itself (a number of reports, one-time, expiry, duration) has a
  producer subscription of its own, so a later equal request gets its reports (#3280).
- dccfd: `timePeriod` is followed: data is sent inside the window only, and at its end the consumer
  gets `terminationReq` and the producer subscription is released (#2905).
- dccfd: the immediate reports in the answer of an NWDAF, AMF or SMF reach the consumer (#3320)
- easdfd: an answer repeats the question as it was spelled (#3053). When several baseline DNS
  patterns match, the most exact one answers, then the oldest (#3058). A forwarded answer with
  another question is skipped also when its records cannot be decoded.
- easdfd: the DNS plane. A query goes to the DNS server that the matched rule or baseline pattern
  names; an unusable address is refused with 400 (#3046). Only the answer to the query that was sent
  is relayed (#3056). The SMF gets the EAS addresses of a forwarded answer (#3045). A DNS answer
  waits at most `easdf.dns.report_wait_ms` (300 ms) for the report to the SMF (#3048). DNS contexts
  go when a newer one of the same SMF has the UE address, or when their SMF is unknown to the NRF
  for `easdf.dns.smf_lost_grace_s` (#3049). Equal UE addresses of two data networks are told apart
  with `easdf.dns.listeners` (#3051).
- easdfd: queries from an IPv6 prefix find the DNS context of their session (#3052)
- easdfd: a DNS listener without an address for UEs is in the NF profile with its slice and DNN
  (#3060).
- eesd: a discovery request with the `requestorId` object of TS 24.558 (`eesId`, `easId` or `eecId`)
  is no longer refused with 400. (#3727)
- eesd: an ACR Initiate with `eecCtxtReloc` pushes the EEC context to the T-EES or pulls it from the
  S-EES. A relocation that fails is answered with an error, and the ACR is not initiated (#3036).
  `EEC_EXECUTED_VIA_SOURCE_EES` is now among the supported scenarios.
- eesd: an ACR Initiate now tells the S-EAS to start the context transfer, or to stop the one to the
  previous T-EAS (#3035); the selected ACR scenarios are reported to the EASs (#3034). A
  subscription to ACR management events that the EES cannot observe gets 501, or lists them in
  `failEventReports`. `selACRScen` has its specified name.
- eesd: the registration at an ECS has `eecRegConf`, and the ECS role requires it, keeps all members
  of the profile and accepts PATCH. (#3028)
- eesd: the ECS role removes an expired registration, has a limit for registrations and replaces the
  old one of the same EES. (#3029)
- eesd: the EES tries to register at its ECS until it succeeds, and deregisters at shutdown. (#3040)
- eesd: every EEC registration gets an EEC context ID (`eecCntxId`) and a context that a target EES
  can pull. The context follows the registration, and stays available after it ends while an ACR of
  the UE is in progress (#3042).
- **eesd**: one subscriber that answers slowly or with a long `Retry-After` no longer holds back the
  notifications of all others; a `Retry-After` above 60 s is not waited for (#3033).
- **eesd**: ACR records and EEC contexts have a lifetime and a limit, with a share per consumer
  (`--max-acr-records`, `--max-eec-contexts`, `--relocation-lifetime-secs`). EEC contexts are no
  longer capped by `--max-eas` (#3038).
- **eesd**: expired AC information subscriptions are removed, and an `expTime` that is no date-time
  gets 400 (#3039).
- eesd: PATCH of an EEC registration matches its AC profiles with the registered EASs as PUT does,
  and gives a registration without `expTime` the default lifetime (#3043)
- eesd: a delivery that panics no longer stops the notifications for its callback
- helm: with an existing MongoDB the UDR, PCF and BSF pods no longer wait for the MongoDB of the
  chart (#3159).
- hssd: `operator_determined_barring` is sent on S6a as the bit it names. "All packet oriented
  services barred" was sent as 0, which bars nothing (#2973).
- lmfd, nefd: the callback URIs given to other NFs have the scheme of the listener, `https` under
  the production profile (#3097)
- lmfd: a periodic location request that failed sends no reports. An error leaves an earlier request
  with the same `ldrReference` as it was, and `PERIODIC` without `periodicEventInfo` or
  `hgmlcCallBackURI` is refused with 400 (#3088).
- lmfd: periodic reports keep the AMF, the QoS and the shapes of the request. An `amfId` names the
  only AMF that is used (#3087).
- lmfd: a location context transfer is continued or refused: `PERIODIC` with `periodicEventInfo`
  goes on, other types get 403 `LOCATION_TRANSFER_NOT_SUPPORTED`, and a context without the needed
  members 400 (#3086).
- lmfd, amfd: a UE that does not support LPP gets no LPP message (#3089), and a UE that must not
  notice is measured by its gNB only, or the request is refused with 403 `PAGING_NOT_ALLOWED`
  (#3090). The AMF passes `ueLcsCap` and `ueUnawareInd` on.
- lmfd: LPP messages have sequence numbers, an asked acknowledgement is sent and a repeated message
  counts once (#3091). A request for assistance data is answered and does not end the positioning
  (#3099).
- lmfd: an MO-LR whose LPP message has no measurement is positioned like any other request (#3092).
- lmfd: a requested vertical accuracy counts, and a known height is sent in a shape that has one
  (#3093).
- lmfd: the log has no position and no subscriber identity (#3096).
- MB-SMF: the release of the last gNB of an AMF, with `leaveInd`, takes the gNB out (#3412).
- MB-SMF: the TMGI in N2 containers has the MBS Service ID before the PLMN. Before, the container of
  a gNB was refused (#3433).
- mbsmfd: the answer to a create that allocates a TMGI has the TMGI and its `expirationTime`
  (#3120).
- MB-SMF: a UPF that takes a multicast MBS session by unicast over N19mb gets the data. Before, the
  `dlTunnelInfo` of its SMF was ignored (#3406).
- mbsmfd: an MBS session create sets up the N4mb session with the MBS IEs of TS 29.244 and returns
  the ingress tunnel the MB-UPF assigned (#3107, #3108).
- mbsmfd: the MB-SMF sends the MB-UPF heartbeats. After a restart or a failure of the MB-UPF it sets
  up the PFCP association again and restores the MBS sessions with their addresses (#3113). A failed
  Session Deletion is sent again (#3122), and a release goes on when its consumer goes away (#3114).
- **mbsmfd:** a broadcast session goes to one AMF of each AMF set that serves its service area, also
  after a change of the area. It went to one AMF only, wherever that was. An NG-RAN node keeps its
  data until the last AMF through which it has the session drops it (#3117).
- mbsmfd: the MB-UPF sends an MBS session to the tunnel of each NG-RAN node, and lost nodes are
  taken out (#3118, #3119). A changed session (activity, QoS, service area, security context) is
  changed at the MB-UPF and told to the SMFs and AMFs; a PATCH that the MB-UPF refuses is refused
  (#3109).
- mbsmfd: an MBS session has the QoS and the service area that the consumer asks for; it was always
  5QI 9 (#3110).
- mbsmfd: an event goes only to the subscribers of its own MBS session, and immediate reports,
  one-time events and expiry times work (#3111, #3112).
- mbsmfd: a broadcast session is started again at an NG-RAN node that the AMF reports as restarted
  (#3119).
- MILENAGE: MAC-S and MAC-A are compared in a time that does not depend on where they differ
  (#2654).
- mmed, sgwcd, smfd: a UE that moves from 5GS to EPS in idle mode has a user plane. Its PDN
  connections go to the Serving GW, and the PGW-C sends the downlink there. Update sgwcd before mmed
  (#3703).
- mmed: the bearer rates on S11 are in kbit/s (TS 29.274 §8.15). They were bit/s, for every bearer
  (#3703).
- mmed: a synch failure of the UE asks the HSS for a new vector with the AUTS (TS 24.301 §5.4.2.7
  e); the second one in a row ends the authentication.
- mmed: an authentication vector is used for one challenge, and an answer of the HSS for the request
  that it belongs to.
- mmed: a UE context without an authentication and without a security context ends with its S1
  connection.
- mmed: a NAS COUNT is accepted once (TS 24.301 §4.4.3.2).
- mmed: a UE context ends together with its context for the Serving GW, at every place that ends one
  (#3706).
- mmed: when a UE comes from 5GS again and a PDN connection has another EPS bearer identity now, the
  older connection is deleted at the Serving GW only (#3706).
- mmed: a right AUTHENTICATION RESPONSE ends the count of synch failures (#3706).
- mmed: after an attach with two subscribed APNs, the UE gets its downlink data (#3778).
- mmed: a handover moves only the bearers in use, not an APN that the UE does not use (#3778).
- mmed: the ESM INFORMATION REQUEST has the PTI of the UE's request (#3778).
- mmed: a UE that moves from 5GS gets its subscription from the HSS, so it can set up a further PDN
  connection (#3786).
- mmed: a subscribed APN that the UE does not use is not taken for a PDN connection in a TRACKING
  AREA UPDATE, a detach or a downlink data notification (#3790).
- mmed: a PLMN with a 3-digit MNC has the digit order of TS 36.413 §9.2.3.8 on S1 and SBc (310/410
  is `13 40 01`). Before, it had the order of NAS there, and an eNB of another vendor could not
  connect. In a handover to 5GS the PLMN of the target gNB is written in the order of GTP-C (#3738).
  **Upgrade note:** a network with a 3-digit MNC updates the core and the nextgsim base stations
  together, and a CBC on SBc has to use the order of S1AP too.
- nas, pcfd: a UE STATE INDICATION with the E802CSTAG bit of TS 24.501 V20.0.0, or with a bit that
  is still spare, is read, and the PCF keeps the UE's list of policy sections (#3105)
- nas: a PDU session type of a URSP rule that TS 24.501 Table 9.11.4.11.1 calls unused is read as
  IPv4v6 (#3105)
- **nas:** all URSP component types of TS 24.526 Table 5.2.1 can be encoded and decoded; an unknown
  component costs its rule or route selection descriptor only, not the whole list (#3106, first
  part).
- nefd, nwdafd: a UE in an E-UTRA cell of the 5GC has `UE_MOBILITY` events at the NEF, and its cells
  are in the mobility analytics of the NWDAF, apart from NR cells of the same number (#3667).
- **nefd:** after a data loss at the UDR the NEF stores the UE ID mappings of its AFs there again
  (TS 29.504 §5.2.2.9, TS 23.527 §6.7.2). A mapping that took the place of a lost one is not
  replaced. (#3675)
- NEF: error answers to an AF no longer show addresses of network functions, their status or names
  of options; the reason is in the log (#3606).
- **nefd**: a T8 monitoring subscription ends at its `monitorExpireTime` and after
  `maximumNumberOfReports` reports, here and at the AMF or UDM, also across a restart; after the
  last report the AF gets `cancelInd` (#3018). **An AF that sends neither member now gets 400** (TS
  29.122 Table 5.3.2.1.2-1 NOTE 2).
- NEF: location and reachability of a UE are reported whichever AMF serves it, and after it changes
  the AMF; they are subscribed at the UDM. `--amf-uri` is only for a network with one AMF (#3023).
  Update the UDM before the NEF.
- nefd: a T8 monitoring or device triggering answer names only the features this NEF has, and drops
  members that need another one. (#3020)
- nefd: the scheme of `notificationDestination` decides whether an AF is called over TLS, with trust
  anchors apart from the SBI's. The `production` profile refuses an `http` destination; an AF whose
  certificate is from the operator's own CA now needs `nef.af_notify.ca_cert`. (#3024)
- nefd: where OAuth2 is required, an AF can use the AF-facing APIs with a token for the scope
  `nnef-eventexposure`; the scope asked for before is one that no NF profile offers (#2640).
- **nextgcore-gtp:** the Extension Header Type List IE has a Length of one octet (TS 29.281 §8.5)
  (#3617).
- `nextgcore-sbi`: the HTTP/3 server (feature `http3`, used by no NF) checks access tokens like the
  HTTP/2 one. (#3500)
- **nrfd:** `allowedPlmns`, `allowedSnpns`, `allowedNssais` and `allowedNfDomains` are applied in
  discovery, status notifications and tokens; a token request beyond the registered profile is
  refused (#2709).
- **nrfd:** a cut discovery result has `numNfInstComplete` and `searchId`, and the stored searches
  give the rest (#2701).
- nrfd: a discovery with `tai` finds only the NFs that serve that tracking area, by `taiList` and
  `taiRangeList` of their info. Slice, DNN and TAI must hold for the same `smfInfo` (#3514)
- nrfd: a status subscription for an area reads the `pattern` of a TAC range and the `nid`, and
  `UPF_COND` accepts `taiList` (#3514)
- nrfd: a status subscription with a TAC `pattern` in its own `taiRangeList` is refused (#3514)
- nrfd: `targetPlmn` and `targetSnpn` limit the producers of a token, and `producerPlmnId` and
  `consumerPlmnId` are the PLMNs of the request (#3431).
- **nrfd: a patch of an attribute that is not there gets 409 instead of 400 (#2715).**
- **nrfd: `--nf-instance-id` also counts after a restart with restored NFs (#2702).**
- nrfd: a change of an NF profile is one step, so that parallel updates do not overwrite each other
  and none brings a deregistered NF back (#2696).
- nrfd: a status subscription to an NF that does not allow the subscriber is refused with 403, and
  `conditionEvent` tells when an NF starts or stops matching (#2697, #2712).
- nrfd: a subscription ends at its renewed expiry, also over a restart (#2695, #2716).
- nrfd: discovery follows the services, slices, DNNs and subscriber data of a profile, and leaves
  out the services that the requester may not use (#2707, #2708, #2710, #2714, #2717).
- nsacfd: a UE that moves to another AMF stays counted when the old AMF takes it out (#2995).
- nsacfd: configured quotas keep the counts of the state file at a restart, and each restart no
  longer adds a second quota (#2996).
- nsacfd: a multi-access PDU session is counted until its last leg is released (#2997).
- nsacfd: moving a UE or PDU session to an access type that is full is refused (#3003).
- nsacfd: a new slice limit changes the EAC mode and the event reports at once (#3007).
- nsacfd: a threshold is reported when it is reached and when the count falls below it again, and at
  once at the subscription (#2998).
- nsacfd: periodic slice reports are sent on time, and expired subscriptions are removed, without a
  UE or session event (#2999).
- nsacfd: slice reports follow `accessTypeFilter` and name the access type (#3001).
- nsacfd: a UE that waits for a request to the primary NSACF that is lost asks for itself in the
  time that it has left, instead of being refused with it (#3008).
- nsacfd: an NSACF that is asked for a share and is not the primary of the slice answers
  `SLICE_NOT_FOUND`, and a slice that is only in the state file has no role (#3008).
- nsacfd: only an AMF itself can set or remove its EAC callback; callbacks have a limit and go when
  they fail for a long time (#3005).
- nsacfd: the DECREASE of an SMF that another one replaced no longer takes out the PDU session of
  the new one (#3441).
- nsacfd: a distributed NSACF has a new limit from its primary in the state file before it answers
  (#3008).
- nsacfd: `ueRegInd` and the roaming members are read and sent in the operation for the S-NSSAI (TS
  29.536 Table 6.1.6.2.5-1), no longer beside the SUPI (#3008).
- nssfd: a slice selection for a UE that supports slice groups returns `nsagInfos` for its area and
  its Configured NSSAI (#2990).
- nssfd: an AMF is not notified of its own availability update when its subscription has no `amfId`
  (#2992).
- nssfd: `taiRangeList` counts in the selection, the subscriptions and the notifications (#2988).
- nssfd: subscribers are notified of an area that an AMF no longer serves, and not when nothing
  changed (#2987).
- nssfd: subscription answers and notifications have each area once, with the S-NSSAIs restricted
  per home PLMN (#2991).
- nssfd: `nssf.snssai_restrictions` applies to registrations and PDU sessions of UEs of the home
  PLMN that it names (#2993).
- nssfd: the allowed S-NSSAIs share a slice group (NSSRG) when the subscription has groups, and the
  Configured NSSAI follows them (#2989).
- nssfd: a home-routed selection asks an NSSF of the UE's home PLMN (#2982), for the home S-NSSAI
  (#2983), and passes its answer on also without `nsiId` (#2984).
- nssfd: a local breakout session gets the NRF of the serving PLMN, also with a home S-NSSAI
  (#2985).
- nssfd: answers of home NSSFs are used for 5 minutes, and a full table refuses no session (#2986).
- nwdafd: with `immRep` the answer to an events or model provision subscription has the reports that
  are available (#2884).
- nwdafd: NF instances that were registered before the NWDAF are read from the NRF after each
  NFStatusSubscribe, so an NF with a constant load has NF_LOAD analytics (#2894).
- nwdafd: `nfStatus` in the NF load analytics has the share of the period for each status,
  `statusUndiscoverable` included (#2889)
- nwdafd: the status subscription at the NRF is deleted at shutdown (#2895)
- nwdafd: a query for a period in the future is answered with the output of the prediction model for
  that period, or with 204 when the NWDAF has not seen the NF for as long as it is asked to look
  ahead. `confidence` is present for predictions only (#2886).
- nwdafd: the average NF load is weighted with the time for which each load held, and an NF with a
  constant load has statistics too. Without a period the last five minutes count (#2887).
- nwdafd: `nfCpuUsage` is not sent any more, as nothing measures it. A subscription with a threshold
  on the CPU, memory or storage usage is reported in `failEventReports` (#2888).
- nwdafd: query parameters are decoded once, so a time window with a `+` offset is accepted (#3374).
- nwdafd: events subscriptions follow `evtReq.notifMethod` and `evtReq.repPeriod`, then
  `notificationMethod` and `repetitionPeriod` of each event; the default method is THRESHOLD (#2881,
  #2882). Without `monDur` there is no time limit (#2880).
- nwdafd: thresholds are checked after each load sample, not once per period (#2896), and a crossing
  whose notification failed is sent again (#2890).
- nwdafd: a consumer that does not answer no longer delays the others; its subscription waits longer
  after each failure and is removed after 24 hours (#2891).
- nwdafd: threshold levels are removed with their NF instance, threshold and subscription (#2879).
- nwdafd: `nfSetIds` and `snssais` limit NF_LOAD subscriptions and queries; a subscription for the
  NFs of a UE is reported in `failEventReports` (#2892).
- nwdafd: `startTs`, `endTs` and `offsetPeriod` of a subscription are checked and used (#2885).
- nwdafd: the representation of an events subscription has its filters, target UE and period, and
  writes `sd` as six hexadecimal digits (#2883).
- **pcfd: the uplink IP flow of an AF is written to the SMF as for the downlink (#3614).** The SMF
  refused the PCC rule before.
- **pcfd: a GET of an SM policy answers the decision in force (#2849).** It has the rules of AFs and
  UE, QoS monitoring, charging flags and negotiated features now, and the mandatory
  `pduSessionType`. `smPolicyId`, which is no member of the decision, is gone.
- **pcfd: no SUPI in the log at info level and above (#3549).** The lines have a short name of the
  UE that is the same for one run of pcfd. The debug log says which SUPI it stands for.
- **pcfd: a provisioned flow without a description no longer ends the SM policy request (#2851).**
  The flow is left out with a warning, and so is its rule when it has no other flow.
- **pcfd: an SM policy create with a PDU session ID or an S-NSSAI out of range is refused with 400
  (#2853).** Before, the value was cut to 8 bits.
- **pcfd: a session keeps its UE address when the session that had it before reports the release
  late, or ends (#2852).** An AF request for this address found no session. A released IPv6 prefix
  is recognised in any notation.
- **pcfd: changes of the policy data are learned from every UDR group (#3529).** The PCF has one
  policy data subscription in each UDR group that the NRF lists, or for each division by subscriber
  ranges where the UDRs name no group. Before, it had one at a single UDR.
- pcfd: the gate an AF sets (`fStatus`) reaches the SMF, also for a single media subcomponent, and
  RTCP passes a closed gate (#2843).
- pcfd: an AF subscribed to `QOS_NOTIF` is told when the guaranteed rate of its flows is not kept,
  or is again (#2875).
- pcfd: an AF subscribed to `ACCESS_TYPE_CHANGE` or `PLMN_CHG` gets the current value in the answer
  and an event at each change (#2876).
- pcfd: the AM policy is decided on the subscriber's AM policy data in the UDR
  (`policy-data/ues/{ueId}/am-data`) and on the subscribed values the AMF sends. The PCF read the
  UDM's subscription data instead. Presence reporting areas are asked for, and a change of the
  document reaches the AMF (#2864).
- pcfd: a PCF binding that could not be registered or updated at the BSF is tried again every 30 s
  while the session lives (#2870).
- pcfd: when the BSF has lost its bindings, for example after a restart, the PCF registers those of
  its sessions again (#3158).
- pcfd: an IPv6 session is registered at the BSF with its prefix, a dual-stack session with both
  addresses, and an Ethernet session with its MAC address (#2869).
- pcfd: a subscription to policy control events gets reports only for the slices and DNNs it asked
  for; one for a UE group or a service, which pcfd cannot apply, is refused (#2865).
- pcfd: `monDur`, `notifMethod`, `repPeriod`, `immRep` and `sampRatio` of a subscription to policy
  control events are applied, and it ends with its last report. An option that is not supported is
  refused (#2866).
- pcfd: an access type report to an event consumer has the slice in the format of TS 29.571, the
  SUPI and the UE address (#2867).
- pcfd: a consumer of policy control events that does not answer no longer delays the answer to the
  SMF and AMF (#2868).
- pcfd: `resUri` and `evSubsUri` in notifications to an AF are complete URIs (#2872).
- pcfd: the manual and the configuration files say when `pcf.policy.udr_required` refuses a policy
  and when not: with an NRF that answers and lists no UDR the local default policy applies with
  either value. The PCF warns of it once until a UDR is found, no more for each session (#3607).
- pcfd: a change of the policy data reaches the AMF also after the UE registered again (#2841).
- pcfd: provisioned PCC rules keep their ARP, MBR and GBR (#2850).
- pcfd: the TSCTSF and the PCF may use npcf-policyauthorization, so the NRF gives them a token
  (#2871).
- pcfd: with a state file, the UE policy associations survive a restart of the PCF, and a delivery
  that was not over is started again (#2863).
- pcfd: the UE policy sections a UE has confirmed are stored in the UDR, and `uePolicySections` that
  an operator provisioned there are delivered (#2862).
- pcfd: a UE that registers again gets URSP rules that changed meanwhile, and sections that the
  policy no longer has are deleted (#2840).
- pcfd: UE policy sections name the home PLMN, so that a roaming UE accepts them (#2855).
- pcfd: a MANAGE UE POLICY COMMAND without an answer is retransmitted four times (#2856).
- pcfd: an update of a UE policy association sends the rules to the UE only when it asks for them
  (#2857).
- pcfd: the triggers in AM and UE policy answers are those of the PCF, not those a consumer reported
  (#2858).
- pcfd: an AMF is not notified of its own update and delete of a UE policy association (#2859).
- pcfd: a UE policy command that waits for the UE or the UDR is tried again and ends (#2860), also
  after a failed page (#2861).
- pcfd: the QoS a UE asks for is authorized and becomes a PCC rule with its packet filters, one for
  each request, that the UE can change and delete (#2848). The operator lists the allowed 5QIs in
  `pcf.policy.ue_requested_5qis`; the default is none, so such requests are refused until then.
- pcfd starts with `pcf.policy.home_plmns` set; it was refused as an unknown key.
- pcfd: a policy create is refused when UDRs exist and none serves the subscriber, instead of using
  the local default (#3511)
- **pcfd, udmd: a UDR that lists its data (`supportedDataSets`) is chosen only for these (#3599).**
  The PCF needs `POLICY` or `P_UE`, the UDM `SUBSCRIPTION`. A UDR that lists none has everything, as
  before. nrfd reads the discovery parameter `data-set`, and scpd compares the UDRs that an NRF
  found with it.
- pind: when a gateway goes, every PIN that has it as default takes another one or none, and the
  elements follow (#3134).
- pind: the owner index keeps no entry for an owner without PINs (#3139), and the log names no
  subscriber (#3140).
- scpd: an error for a request with `no-retries` names the selected producer in
  `3gpp-Sbi-Producer-Id` also when the SCP sent nothing to it, because its circuit is open or it is
  overloaded. (#3647)
- scpd: the 504 and 502 for a request that a producer got and did not answer have no cause; they
  said `TARGET_NF_NOT_REACHABLE` (#2931).
- scpd, all NFs: a 503 whose cause is not congestion, without `Retry-After`, does not count as
  overload. A UDM whose UDR failed was blocked for all subscribers (#2931)
- **scpd:** a request with a routing binding is sent to the producers that the NRF knows for it, so
  every SCP instance can serve it (#3063), and only to producers whose profile names the NF, NF set
  or service set of the binding (#3064).
- **scpd:** a target that cannot be reached is replaced by another producer of the binding or of the
  discovery headers (#3062), and the consumer is told which producer served (#3065).
- **scpd:** the binding of one consumer's resource is no longer sent with the request of another
  (#3080).
- scpd: with delegated discovery an empty result is 400 `NF_DISCOVERY_FAILURE` (was 404), a failing
  NRF 502 `NF_DISCOVERY_ERROR`, and a refusal of the NRF reaches the consumer with its status and
  cause (TS 29.500 §6.10.8.2) (#3067)
- scpd: the client credentials assertion of a consumer goes on to the producer when its audience has
  the NF type of the producer (#3073).
- scpd: `3gpp-Sbi-Retry-Info: no-retries` is followed, and an error after several attempts says so
  in `3gpp-Sbi-Response-Info` with the producers tried (#3078).
- scpd: the NRF of `3gpp-Sbi-Nrf-Uri` is asked when it is one of `scp.sbi.client.nrf`; any other is
  refused with 400 (#3079). The entries after the first had no effect before.
- scpd: `3gpp-Sbi-Max-Forward-Hops` counts only when the next hop is an SCP (#3071).
- SCP: a request for a target in another PLMN goes to the SEPP (`scp.sepp_uri`, `scp.plmn_ids`), and
  is answered with 504 when none is set (#3068).
- SCP: `--next-hop-scp` takes the address of the next SCP and connects to it. `scp.next_hop_scps`
  gives further SCPs their targets, and can leave the discovery to one (#3069).
- SCP: a notification to `/scp-default-sub-notify-uri` reaches the default subscription for its type
  and class (#3070).
- **scpd:** a cached discovery result serves only a request with the same discovery factors, the
  requester included (#3061).
- **scpd:** a request to a known producer or by a binding gets an access token as the first request
  does (#3081), and a token of the consumer that serves is passed on (#3072).
- **scpd:** a producer is reached at the address of its service (#3074), and producers of one
  priority share the requests by capacity and load (#3075).
- **scpd:** only failed connections, timeouts, 503, and 429 with `Retry-After` open the circuit of a
  producer, and a half-open one sends one probe at a time (#3076).
- **scpd:** the consumer gets an absolute `Location` and the address of the producer that the SCP
  chose (#3066).
- **scpd:** bodies are forwarded as the bytes received (#3077).
- sctp, kernel backend: a gNB (or an eNB or CBC) that keeps its association up but does not read no
  longer stops the service for all others. Its association is aborted when more than 4 MiB wait for
  it or when it takes nothing for 30 s; new metric `amf_sctp_associations_not_reading_total`
  (#2675).
- sctp, kernel backend: a received message is handled at once, no longer after up to 100 ms (#2676).
- senfd: a sensing area in a notch of a concave `allowed_areas` polygon is refused (#3103)
- senfd: every Sensing Entity that covers a requested area stays active while an object is tracked,
  so a second object in the area is found. (#3100)
- senfd: `altitudeRange` is compared above sea level, with the new setting
  `senf.tracking.origin.geoid_height`. Without it a request with `altitudeRange` is refused. (#3101)
- senfd: a SEN2 session answers only the verified caller that set it up. (#3102)
- seppd: the `production` SBI profile does not start N32 without the revocation lists of `--n32-crl`
  (TS 33.310 §5.2.2.2) (#3340).
- seppd: a header that a PRINS message has twice is one header with both values, as in TLS mode
  (#3431).
- **seppd:** the N32-c handshake is repeated until it succeeds and when the peer has lost the
  context; configured peers are kept when the first handshake fails; crossing handshakes end in one
  context; a PRINS context is replaced before its SEQ values are used up (#2942, #2943, #2944,
  #2952).
- **seppd:** in PRINS mode every value of a request and the UE identities in its path are encrypted,
  and the exchange offers a protection policy (#3270).
- **seppd:** the PRINS request line names the target NF, `modificationsBlock` is conditional, error
  reports and parameter exchanges follow TS 29.573 (#2946, #2948, #2950, #2963).
- **seppd:** keys of roaming intermediaries belong to one N32-f context, and their changes are
  verified and applied, with `--peer-intermediary` (#2945, #2947).
- seppd: a request whose JSON has a member `encBlockIndex` is refused with `400
  OPTIONAL_IE_INCORRECT` and not sent to the peer SEPP (TS 33.501 §5.9.3.2, TS 29.500 §6.10.8.2).
  (#2956)
- seppd: the answer to `n32f-terminate` has the context ID of the peer that asked, and a seppd that
  stops ends its PRINS contexts at the peers (TS 29.573 §5.2.4). (#2957)
- seppd: the PRINS keys come from the TLS connection that carried the parameter exchange, so the
  address of a peer can differ from its FQDN (#3192).
- smfd: 5GSM cause #38 in an establishment reject has a back-off timer of 10 s, so that the UE asks
  again after a fault that passes (TS 24.501 §6.2.12) (#3518)
- smfd: a PDU session that came from EPS is announced with `PDU_SES_EST` when the handover is
  complete; one whose handover did not complete gives no `PDU_SES_REL` (#3233).
- SMF: callback URIs and the `Location` of an SM context have the scheme that the SMF serves,
  `https` under the production SBI profile (#3097).
- smfd: a change of the default QoS flow or its mapped EPS bearer context is in each PDU session
  modification command until the UE has confirmed it. Before, a later change that replaced the
  command before the UE answered did not have it (#3658).
- smfd: the DNS context of a session is deleted at the EASDF that has it, and a delete that fails is
  tried again (#3050).
- smfd: a session gets an EASDF for its slice and DNN, and the next one is asked when one fails or
  does not answer in 2 s (#3060).
- smfd: a UE that supports it is told how to ask the EASDF over TLS (`dnsSecurityInfo`) (#3423).
- smfd: a UE without an authenticated SUPI gets its emergency PDU session; it is identified by its
  PEI (#2730, SMF half).
- smfd, amfd: a session that moves to EPS over N26 is described to the MME by the PDN Connection IE
  of TS 29.274, with the address of the PGW-C, the APN-AMBR and each EPS bearer (#2736). Update both
  together, amfd first, as an older amfd misreads the new answer; `smf.gtpc.server` must be set for
  such moves.
- smfd: SM Context Retrieve follows `targetMmeCap` and `notToTransferEbiList`, and writes `sd` as
  six hex digits (#2736).
- smfd: every IE of a PDU session establishment or modification request is read by its own format,
  so an always-on request, or a port management, MBS or service-level-AA container no longer changes
  the PDU session type or the SSC mode (#2671).
- smfd: the SSC modes 4 to 6 of a request are read as 1 to 3, and a reserved SSC mode or PDU session
  type as none (#3519).
- smfd: the PDU session resource setup request transfer named IPv4 as the type of IPv6 and IPv4v6
  sessions (#3509).
- smfd: a session that came from 5GS and ends in EPS releases its SM context, with the policy
  association and the registration at the UDM, whatever its type, and is deleted at the UPF (#3700).
- smfd: the downlink of a session that moves from 5GS to EPS goes to the SGW-U. It stayed at the gNB
  (#3700).
- smfd: a release that the network starts does not end a new session with the same PDU session ID at
  the AMF (#3542).
- smfd: what is left of a prepared move from EPS ends when the UE comes to 5GS in idle mode (#3542).
- smfd: PCC rules with IPv6 addresses are applied to sessions with IPv6, at the UPF and at the UE,
  and a UE can ask for such a flow (#3783).
- smfd: each refusal of a Create Session Request has the sequence number of the request; some had 0
  (#3542).
- smfd: a UE that takes over a PDU session is told all its QoS rules and flows, not only the default
  one (#3482).
- smfd: the PDU session modification command has the mapped EPS bearer context when it changes, or
  its deletion. The accept and the command name the EPS bearer of the default QoS flow, and the
  accept has the mapped context in its place; before, a UE ignored or deleted it. A default QoS flow
  whose 5QI has no QCI gets no mapped context instead of an empty one (#3483).
- smfd: a set-up of the user plane ends a running modification for the NG-RAN; the UE is sent the
  command again only if it does not answer the first one (#3245).
- smfd: a PDU session that moved from EPS over N26 is registered at the UDM and subscribes to its
  session management data, so that a change of the subscription reaches it (TS 23.502 §4.11.1.2.2.3
  step 10, §4.3.2.2.1 step 4). (#3584)
- smfd: a PDU session that moved from 5GS to EPS moves back to 5GS and keeps its address, its PDU
  session ID and its bearers. It was refused with 404 (#3698).
- smfd: a PDU session that moved from 5GS to EPS is released everywhere when its SGW-C restarts or a
  new PDN connection takes its bearer identity (#3701).
- smfd: a repeated or refused preparation of a move from EPS to 5GS leaves no second uplink tunnel
  and no second SM context (#3698).
- smfd: requests about an SM policy association go to the PCF that created it, at the URI it gave,
  or to another PCF of its set; no longer to the first one the NRF lists (#2724).
- smfd: connections to PCF, NSACF and NRF are kept across requests; each request opened its own
  (#3266).
- smfd: the SM policy create names the real serving network instead of 001/01 (#2721), and has the
  access type, RAT type, location, GPSI, PEI and serving AMF that the AMF gave (#2722).
- smfd: a change of the access type, RAT type, PLMN, serving AMF, tracking area or cell is reported
  to a PCF that provisioned the trigger, and `RE_TIMEOUT` with a revalidation time makes smfd ask
  for the policy before that time, also after a restart (#2727).
- smfd: a UE in a non-allowed area (403 `UE_IN_NON_ALLOWED_AREA`) is not paged and gets no session
  modification until the AMF reports it reachable, but for emergency sessions. Data that waited then
  leads to a page (#3543).
- smfd: the AMF gets no SmContextStatusNotification for a release that it asked for (#3552).
- smfd: a session refused because the PCF is overloaded has a back-off timer from `Retry-After`, 10
  s to 10 min with a random part, in place of 10 minutes (#3535).
- smfd: a session that has moved to EPS and is released by the network (PCF, AMF, UDM, CHF, a lost
  UPF, a failed path) ends at its SGW-C with a Delete Bearer Request. Before, the UE and the MME
  kept the PDN connection. A release that comes during a move waits for its end, 10 s at most
  (#3760).
- smfd: a create with `hSmfUri` or `smfUri` is refused 403 `NOT_SUPPORTED_WITH_ISMF`, and no longer
  set up as a local session (#2738, first part).
- smfd: UE records are removed with the last session; before, no subscriber after the first 1024 got
  a session until a restart (#3258).
- smfd: the state file is written off the request path, with every changed downlink peer, and
  restored sessions answer SM Context Retrieve and handovers (#3232, #3237, #3261).
- smfd: T3591 guards UE-requested modifications, colliding 5GSM procedures follow TS 24.501, a
  failed activation leaves the session pageable, and a modification the NG-RAN refuses is undone
  (#2660, #2661, #2662, #2663).
- smfd, pfcp: F-TEID requests carry the CH flag, and a short UP Function Features IE is accepted
  (#3259, #3260).
- smfd: a PCC rule with `routeToLocs` is reported to the PCF with `DNAI_STEERING_ERROR`. The rule
  keeps its QoS and its gate, and its traffic stays on the path of the session, since the SMF does
  not steer to a DNAI (#2739).
- smfd: the subscription at the UDM is renewed before it expires, and made again when the UDM lost
  it. Its document has an expiry where one is mandatory, and filters by slice and DNN instead of a
  query in the URI (#2733).
- smfd: the PCF is chosen by the slice, DNN and SUPI of the session and by the PCF of the AMF
  (#2725).
- smfd: a failing NRF no longer gives a session the local policy (#2726).
- smfd: an overloaded or failing PCF is asked again, or another one is, and is not reported as a
  refusal of the subscriber. Redirects are followed to PCFs that the NRF lists (#2728).
- smfd: a changed subscribed ARP reaches the session (#2723).
- smfd: PDU sessions of type Unstructured, and of type Ethernet where the DNN does not allow it, are
  refused with 5GSM cause #28, unknown PDU session type, and no longer with #50 or #51. So is a
  session whose DNN and subscription have neither IPv4 nor IPv6 in common. The unused session type
  values 0 and 6 are read as IPv4v6 (#2672).
- smfd: PCC rules on the default QoS flow are enforced in the uplink too (part of #2665), and a
  closed uplink gate drops the packets (#2877).
- smfd: Usage Reports of the UPF were looked for in the wrong information elements and never seen
  (#3157).
- smfd: the bit rates of a GBR default QoS flow go to the UPF, the NG-RAN and the UE (#2741).
- smfd: event subscriptions follow their reporting options, and a consumer that does not answer
  delays neither a session nor another consumer (#2719, #2720).
- smfd: a PFCP Session Establishment without an answer is settled at the UPF and the I-UPF before
  its address is given out again (#3169, #3229).
- smfd: a PCC rule that closes the downlink gate closes it at the UPF (#3155).
- tsctsf: a refused update no longer changes the resource, and numbers that do not fit are refused
  (#3123).
- tsctsf: an update of a QoS session or a time synchronisation configuration reaches the PCF
  (#3124).
- tsctsf: the PCF gets the flow descriptions and the application identifier of a QoS session
  (#3125).
- tsctsf: a session without a notification target no longer sends an empty `notifUri` (#3126).
- tsctsf: one consumer cannot use up all subscriptions (#3127).
- tsctsf: notification targets are logged without their path (#3128).
- ucmfd: a provisioned capability is read as the container list of TS 38.331 or TS 36.331 and stored
  in the form of the RAN, so a Resolve and an Assign use it. (#3129)
- ucmfd: a PATCH or PUT of a provisioning changes only the RACS IDs with a new configuration. An ID
  that fails keeps its entry, and the last ID can be removed. (#3130)
- UDM: a UE that the AMF says is not reachable is not reported as reachable (#2791).
- UDM, AMF: when the serving AMF changes, the old one is told whether the UE made an initial or a
  mobility registration (`initialRegistrationInd`, `deregReason`) (#2771).
- UDM: an AMF registration is changed or purged only with the GUAMI of the registered AMF, so a late
  purge of an old AMF does not delete the new registration (#2774).
- UDM: the log at info level and above has no SUPI, SUCI or GPSI any more. A UE has a name such as
  `ue-3f9a10c2`; at debug level one line for each request says whose it is (#2656).
- UDM: takes `LOCATION_REPORTING`, and subscribes it and the reachability for data at the serving
  AMF (#3023).
- udmd, nwdafd, ucmfd: the callback URIs, the model URL and the resource URIs they give out have the
  scheme of their SBI listener. Under the `production` profile without `--tls` they said `http`
  (#3685).
- udmd: `singleNssai` and `dnn` of a subscription filter the changes of the session management data
  that it is told of (#2733).
- **udmd: the HSS ends an AMF registration as TS 29.503 has it (#2779).** The registration is kept
  with its `purgeFlag`, and the AMF is told the reason of the HSS. The registration for non-3GPP
  access has no such operation.
- **udmd, udrd: SMF registrations (#2780).** `plmnId` is mandatory and `dnn` optional,
  `pduSessionId` must be that of the path, and the answer has the whole registration.
- **udmd, amfd, smfd: requests need less stack (#3451).** The futures of the handlers and of the SBI
  client are boxed.
- udmd: an authentication information request is checked for the CAG cell, Disaster Roaming
  (`udm.disaster_roaming`, default false), NSWO, AUN3 and N5GC devices (#3202).
- udmd: authentication requests for one subscriber at the same time never get the same SQN (#2782).
- udmd: an NEF, SMSF, LMF and the other consumers of TS 23.502 can find the UDM and get a token for
  the services they use (#2772).
- udmd: a registration, update or deregistration no longer waits for the consumers that are notified
  of it, and a consumer that does not answer delays no other. The notification to the old AMF is
  retried for about two minutes (#2776).
- udmd: an authentication event is of one UE and one serving network. DeleteAuth removes that one,
  leaves the others and a later result, and works at a UDM that no longer holds the UE (#2787).
- udmd: when the UDR does not answer, `ue-context-in-amf-data` and the combined SDM read are 503,
  not 404 or a part of the data (#3163).
- udmd: an EE subscription for an event the UDM does not report is answered 501, or names it in
  `failedMonitoringConfigs` (#2792).
- udmd: an EE subscription for a GPSI gets the reports of its UE; one for an unknown GPSI is 404,
  one for a group 501 (#2789).
- udmd: the number of EE subscriptions is limited, in all and per consumer (#2788).
- udmd: a change of the steering or the UE parameters during a read of the am-data is not undone by
  the answer of that read (#3573)
- **udmd: a notification to a callback URI that cannot be used is given up at once (#3638).** It was
  tried for two minutes.
- udmd, smfd: when another SMF registers a PDU session, the UDM tells the SMF that had it, and that
  SMF releases it (TS 29.503 §5.3.2.3.2) (#2777).
- UDM/UDR: a change of the session management data (for example the session AMBR), of the slice
  selection data and of the subscribed NSSAI in the subscriber database is now notified to the NFs
  that subscribed to it, as it was for the access and mobility data. A subscription to one DNN and
  slice is told of changes to that part only (#2783).
- UDM: an SDM subscription is accepted for the resources whose changes are notified and answered
  with these; 501 when there is none (#2783).
- UDM: `single-nssai` and `dnn` are applied to the sm-data answer, 404 when the subscriber has no
  such data (#2786).
- udmd: an SDM subscription is answered 201 only when the UDM is subscribed at the UDR, so a change
  right after the 201 is notified. When the UDR does not subscribe, the consumer gets 503 (#3398).
- udmd: a SUCI that gives no SUPI is refused with its own cause, and an AMF registration is answered
  503 when the UDR cannot say who served the UE (#3201, #3163).
- UDR: a percent-encoded identifier in a path names the same resource as the plain one; an encoding
  that is broken is answered 400 (#3287).
- UDR: the removal of SMF registrations is notified (#2977). A subscriber without a UE policy set
  gets an empty one, and an unknown one 404 (#2976).
- udrd: `umData` in `sm-data` and the usage monitoring resources below it are the same data; a
  UsageMonData without its `limitId` is refused (#2873).
- udrd: `dataFilters` of an application data subscription are applied; a filter that cannot be
  applied is refused (#2967).
- udrd: an application data notification has the changed data in the member of its type; before,
  every change was reported as PFD data (#2968).
- udrd: `expiry` is checked and applied for policy, exposure, application and traffic influence
  subscriptions too (#2969).
- udrd: queries of application data apply all their filters (#2970).
- udrd: a data change notification that fails is sent again, in order and with the latest state of
  the document (#2975).
- udrd: the operator determined barring of a subscriber is served as `odbPacketServices`, and "NR in
  5GS not allowed" as `ratRestrictions` (#2973).
- udrd: a PATCH reads, changes and writes a stored document as one step, so parallel PATCH requests
  no longer undo each other and a deleted document is not brought back (#2971).
- udrd: JSON Patch works on nested members with all operations, on every resource, and is applied
  completely or not at all. An instruction that cannot be applied is answered with an error, or with
  a `PatchResult` when `PatchReport` was negotiated. A `replace` of an absent member of an AMF
  registration is refused; use `add` (#2972).
- udrd: the framed routes of a session are served in the sm-data, and its local breakout permission
  in the SMF selection data (TS 29.503 `ipv4FrameRouteList`, `ipv6FrameRouteList`,
  `lboRoamingAllowed`) (#2974)
- UPF: a packet that a quota stops is no longer counted by the other URRs of its PDR (#2737).
- upfd: the allowed MAC addresses of an Ethernet session did not count during a handover with data
  forwarding (#3509).
- upfd: IPv6 packets of a UE without an IPv6 prefix are dropped as `spoofed`, and link-local ones no
  longer go to the data network but are counted as `ul_link_local` (#2668).
- **upfd:** Remove BAR (TS 29.244 Table 7.5.4.12-1) removes the BAR; it was accepted before and had
  no effect (#3241).
- **upfd:** messages with a fault are refused and their sender is told (TS 29.244 §7.6, TS 29.281
  §5.2.1).
  - A PFCP request in which the length of the message or of an IE does not fit is refused with
    "Invalid length"; the part that could be read was applied (#2753).
  - A PFCP message of another version gets a Version Not Supported Response, at a limited rate
    (#2754).
  - A Create PDR without Precedence, PDI or Source Interface, a Create FAR without Apply Action and
    a BAR without BAR ID are refused with that IE named. A PDR without a PDI matched every uplink
    packet (#2755).
  - A GTP-U packet with an unknown extension header that must be understood is dropped as
    `extension_header` and answered with a Supported Extension Headers Notification; one whose
    Length or extension headers do not fit is dropped as `malformed_gtpu`. A PDCP PDU Number does
    not stop a G-PDU that goes on in another tunnel (#2764).
  - The UP F-SEID has the UPF's address when PFCP runs over IPv6 (#2765).
- **upfd:** the N6 NAT is for the subnet that `--tun-ip` and `--tun-prefix` give, also for a prefix
  longer than /16. It named another subnet, so UE packets left without NAT. A prefix above 32 is
  refused (#2767).
- **upfd:** an I-UPF and an indirect forwarding tunnel send on the GTP-U extension headers that are
  for the end of the tunnel, such as the PDCP SN of a handover. They kept the PDU Session Container
  alone (#3624).
- upfd: a zero Time Quota stops the traffic, refused usage reports are not lost, sessions without a
  UE address work, and uplink PDRs match by precedence also when added later (#2758, #2763, #2759,
  #3267).
- upfd: buffered downlink packets go by their own rules and are charged, each QoS flow of a FAR is
  reported, and a lost report is raised again (#2748, #2750, #2749).
- upfd: path failure, recovery and Error Indication reports outlast a full report queue (#3242).
- upfd: an F-TEID has the address of the GTP-U socket, an update of a FAR or BAR changes only what
  it carries, an Error Indication is matched by TEID and peer address, and an End Marker is sent on
  (#2742, #2743, #2744, #2745, #2746, #2747, #2762).
- upfd: the End Marker of a path switch goes to the tunnel that each FAR leaves (#2757).
- webui: creating a subscriber that exists is answered 409, and an update that changes nothing is no
  longer answered 404 (#2930).
- webui: saving a subscriber or a profile keeps `ipv4_framed_routes` and `ipv6_framed_routes`
  (#2974)
- **webui:** one database client for the process instead of one for each request, and `503` instead
  of `500` when the database cannot be reached or does not answer in time (#3165).
- amfd: an EBI assignment request changes and releases the EPS bearer identities of its own PDU
  session only (#3807).
- mmed: a request to the HSS no longer holds the main loop, so other UEs are served while the HSS
  does not answer (#3792).
- mmed: a Create, Update or Delete Bearer Request is recorded before its message goes to the eNB, so
  a fast answer of the eNB or the UE is not lost. The same holds for the answer to a PAGING (#3809).
- mmed: elements of an ATTACH REQUEST after one of format TV are no longer missed (#3787).
- mmed: a UE that asks for a handover of a session that does not exist gets the ESM cause #54
  instead of a new PDN connection (#3707).
- mmed: the ESM INFORMATION REQUEST is repeated after 4 s and 8 s; a UE that never answers gets an
  ATTACH REJECT with the ESM cause #53 after 12 s. An ESM INFORMATION RESPONSE counts only with the
  PTI of the request, and only once. The PDN CONNECTIVITY REJECT in an ATTACH REJECT has the PTI of
  the UE's request, so the UE can take its ESM cause (#3826).
- mmed: a UE whose PDN connection the SGW or PGW refuses gets the ESM cause of TS 29.274 Table C.1,
  for example #33 for an APN that is not subscribed and #26 when no address is free, instead of #38
  "network failure" (#3841).
- mmed, sgwcd: the protocol configuration options that a UE puts in its answer to a dedicated bearer
  activation, a modification or a deactivation go on to the PGW, in the Create, Update and Delete
  Bearer Response (#3827).
- smfd, mmed, pcfd: QoS flows with a standardized 5QI above 9 that has a QCI (10, 65 to 67, 69 to
  76, 79, 80, 82 to 85) get an EPS bearer in a move to EPS. The UE is told the bit rates of a bearer
  with QCI 82 to 85, and PCC rules with 5QI 86 to 90 carry their guaranteed bit rates (#3806).
- smfd: a PDN connection gets the DNS servers and the link MTU that the UE asked for in its PCO;
  before, the UE got its own request back. The containers of an extended PCO have the coding of TS
  24.008 §10.5.6.3A (#3775).
- smfd: a Delete Session Request on S5/S8 no longer releases a session that is in 5GS (#3707).
- smfd: when the UPF does not answer the move of a session to EPS without N26, its downlink is set
  again once the UPF answers. Before, it could stay at the SGW while the session was in 5GS (#3817).
- smfd: a session from 5GS that is in EPS reaches its own UPF when there are several, and the
  additional tunnels of a split session are taken back (#3819).
- smfd: a UE that wants to take an IPv6 or IPv4v6 session to EPS without N26 is told to ask for a
  new connection (ESM cause #54), and the session ends in 5GS when it has that one (#3818).
- deploy: `PROFILE=epc` on OpenShift lets the SGW-U and the PGW-U take their control plane in a
  project of any name, and does not need labelled nodes (#3836).
- webui (Node): it starts again; mongoose could not load the subscriber model (#3961).
- webui (`nextgcore-webui`): the dashboard can save subscribers again, offers Ethernet sessions, and
  keeps what its form does not show. The API finds a single subscriber (get, update and delete were
  always 404), checks each member and names a wrong one. nextgcore-dbi reads a bit rate from each
  kind of number; those stored by this API were read as 0 (#3930).
- webui: a change of a subscriber through the API leaves alone the slices, the numbers and the AMF
  field that the request does not have (#3988).
- amfd: every SM context create has `anType` and `ratType`, and the UDM gets the real RAT type of
  the UE (`NR`, `NR_REDCAP` or `EUTRA`) and not always `NR`. A change of the RAT type goes to the
  SMFs, so that policies and tariffs by RAT work (#3860).
- amfd: `AMF_NAS_CONGESTION_THRESHOLD` takes effect. The AMF counted only UE contexts that another
  AMF had given it, not the UEs that had registered, so it never declared congestion (#3864).
- amfd: `amf.time.t3502.value` is sent to the UE, as T3502 in the Registration Accept. Without the
  key nothing changes. A value that the timer cannot have (up to 31 times 2 s, 1 min or 6 min) gives
  a warning and is not sent (#3849).
- amfd: for a UE that names no DNN, the AMF takes the only subscribed DNN of the slice when none is
  marked as the default and `amf.default_dnn` has none. Before, only the SMF knew the DNN, and the
  UE lost the session when it moved to another AMF (#3980).
- amfd: a change of the subscribed RFSP index is applied: the NG-RAN node of a connected UE and the
  PCF get the new one. The whole data change notification was refused before (#3885).
- amfd: the DNN of a PDU session is stored when the UE establishes it, or when it comes from the
  EPS. Before, a UE that moved to another AMF lost its sessions, and the emergency session of an
  ordinary UE was not known as one. A request for the emergency DNN `sos` that is not an emergency
  request is refused with 5GMM #91 (#3973).
- amfd: a UE that comes by a handover from another AMF and does not register is told of a change of
  its subscribed slices, and loses a slice that is not subscribed any more (#3960).
- nas: the IEs of the CONFIGURATION UPDATE COMMAND go in the order of TS 24.501 Table 8.2.19.1.1,
  and the Network slicing indication is known in it and in the REGISTRATION ACCEPT (#3912).
- udrd, hssd, amfd: a slice of a subscriber record whose `sd` is not six hex digits is no longer
  served as the slice without an SD. One to five digits get leading zeros, and with any other value
  the slice is not served in 5GS, with a warning. A record without a readable slice gives no slice
  (#3974).
- udrd, smfd, amfd: a slice as the key of a map has the SST in decimal digits (TS 29.571). The UDR
  wrote two hexadecimal digits in `subscribedSnssaiInfos` and `smPolicySnssaiData`, so an NF of
  another vendor did not find the slice, or found another one (#3911).
- udmd: an AMF that does not support slice groups (feature 11 of Nudm_SDM) gets no groups, and only
  the subscribed slices that can be used together, in the am-data, the nssai, the combined data sets
  and the notifications (#3913).
- udmd: an AMF or SMF that does not answer a notification of changed subscription data holds back
  the notifications to itself only, no longer those to the others. When 32 changes of a subscriber
  wait, a new one takes the place of the oldest if only consumers that do not answer still wait for
  that one (#3983).
- udmd: after a data loss at the UDR, subscriptions there that could not be checked at once are
  checked again within seconds, and the AMF, SMF and the others are told of the data loss at the
  same time, not after the checks (#3984).
- nefd: the UDR finds the NEF at the NRF and tells it of a data loss, so that the UE ID mappings are
  stored there again (#3999).
- nefd: an AF that names a UE by `msisdn` or `externalId` gets 503 when the UDM cannot be asked for
  its SUPI, and 404 `UE_NOT_FOUND` only when the UDM does not know it (#3883).
- nefd: every build serves `/metrics` on `NEF_METRICS_PORT` (9090) and `NEXTGCORE_METRICS_BIND`
  (loopback by default). Before, only the demo D445A did (#3889).
- pcfd: a change of the policy data of a UE while its AM or SM policy is being created reaches the
  AMF or the SMF. A 404 to the notification right after the create is tried again for 5 s (#3921).
- bsfd: no ERROR line for each binding without a database, which the BSF does not have. One INFO
  line at the start says that its bindings are in memory only (#3922).
- dccfd: a DCCF is among the consumers of `ndccf-datamanagement` at the NRF, so it gets an access
  token to hand over a data subscription (#3929).
- smfd: a UE whose session cannot go to EPS without N26 is told what to do: for SSC mode 2 or 3 or a
  default QoS flow without a QCI to ask for a new connection (ESM cause #54), for required integrity
  protection not to ask again at once (#32). The latter goes for new PDN connections too (#3818).
- smfd: the dedicated EPS bearers follow the PCC rules also while the UE is in EPS. The SGW-C gets a
  Create, an Update or a Delete Bearer Request for each bearer that differs (TS 23.401 §5.4), one
  after the other, with the QoS rules and the QoS flow description that the UE has for 5GS. Before,
  only the UPF had the change (#3805).
- smfd: a late PFCP answer brings no ended session back. The GTP-U peers and the uplink endpoint of
  a session that has ended were stored again, for good, when the answer to a modification was seen
  after the end (#3899).
- smfd: when the UPF does not answer a move to EPS over N26 and the UE stays in 5GS, the downlink of
  all QoS flows is set again once the UPF answers (#3817).
- nrfd: the ID of the token key is the RFC 7638 thumbprint of the key instead of the fixed text
  `nrf-es256`. After a restart of an NRF without `--signing-key-file`, NFs that kept running refused
  new tokens for up to five minutes (#3963).
- sbi: `NEXTGCORE_NRF_TLS_SERVER_NAME` is for the host and the port of the configured NRF, so a
  listed NRF on the same host is checked against its own name (#3955).
- sbi: with access tokens on, a registration, a heartbeat or a discovery follows a redirect of the
  NRF to an instance in `NEXTGCORE_NRF_OTHER_INSTANCES` that gave the token. Before, only the token
  request did. The token of one NRF is not sent to another one (#3950).
- sbi: when a producer cannot be reached, a request for a resource that it holds (a policy
  association, an SM context, a subscription) goes only to the same instance at another address or
  to one of its NF set. Before, the AMF's delete of an AM policy association could go to another
  PCF, and the first one kept the association. Each request for a dead producer goes to another
  instance, not only the first one, so a UE registers when one of two UDMs is down (#3896).
- sbi: the server reads its certificate, key, client CA and revocation lists before it opens its
  port. An NF that cannot use them stops without having accepted a connection, and its error names
  the file also when the port is taken. easdfd reads the certificate of DNS over TLS before it opens
  its SBI port (#3876).
- udmd, amfd, smfd: a discovered UDR or NSACF stays known when a request to it was not tried, for
  example as the NRF gave no access token. Before, a restart of an NRF without `--state-file` could
  cost the UDM its UDR for 10 s longer than needed (#3967).
- amfd, mmed, sgwcd, dccfd, easdfd, eesd, lmfd, mbsmfd, nefd, nsacfd, nwdafd, pind, tsctsf:
  `--no-color` turns the colours of the log off (#3849).
- udrd, bsfd, eesd, lmfd, mbsmfd, nefd, nwdafd, pcfd, webui: log lines at info, warn and error
  level, and the errors of the subscriber store, no longer have the SUPI, SUCI, GPSI or IMSI of a
  subscriber. A line names the UE as `ue-xxxxxxxx`, the same in all lines of one run; at debug level
  a line says which UE that is (#3878).
- **E2E:** verify-udm, verify-senf, verify-smf and verify-upf fit the core of now, and their cases
  do not disturb each other. verify-features runs its SNPN cases with AS security on. verify-core
  has six cases that look at N2, and verify-two-amfs one of a UE that does not answer any more.
- amfd: a UE of another PLMN is allowed the slices that the NSSF maps to its subscribed ones. They
  were rejected for the PLMN, at a registration and at a change of the subscription (#4003).
- amfd, smfd: the AMF keeps which S-NSSAIs of the home PLMN the slices of a UE of another PLMN stand
  for. It takes them from the UE, the NSSF and another AMF, and gives them to the NSSF, the UE,
  another AMF and the SMF (`hplmnSnssai`). The AMF finds the DNN of such a session by the home
  S-NSSAI, the SMF asks the UDM for that one, and the UE and the CHF get both (#4011).
- nssfd: `nssf.nssai_mapping[]` is used for the registration and the configuration update of a UE of
  another PLMN: for its requested and default slices and in the Configured NSSAI. It goes before the
  mapping in the request (#4032).
- amfd: a roamer's slice that has the same value at home has its `hplmnSnssai` at the SMF, and its
  mapping in the Allowed NSSAI. The NSSF is asked about the slices of each roamer when they are
  selected, as its mapping goes first (#4041).
- amfd: a UE that uses its default configured NSSAI gets a Configured NSSAI in the REGISTRATION
  ACCEPT (TS 24.501 §5.5.1.2.4), and the NSSF is told with `defaultConfiguredSnssaiInd` (#4033).
- amfd: the NSSF is asked without `requestedNssai` for a UE that requests no slice. Before, the list
  was empty, and nssfd refused the request (#4032).
- amfd: what the NSACF admitted is stored with the UE context, so a UE is counted out after a
  restart of the AMF too (#4020).
- amfd: when a UE comes back on a new NG connection, its old one is released at the gNB, and the
  user planes that it does not ask for are deactivated (TS 23.501 §5.3.3.3.2). A de-registration by
  the network that was unanswered on the old connection goes on or ends as TS 24.501 §5.5.2.3.5 says
  (#4034).
- amfd: while the DEREGISTRATION REQUEST of the network is unanswered, a SERVICE REQUEST or a
  registration update of the UE on the same connection, or on a new one after an authentication, is
  ignored, and an initial registration ends the de-registration, as TS 24.501 §5.5.2.3.5 says. After
  some 5GMM causes an update ends it too (#4062).
- amfd: the REGISTRATION ACCEPT of an initial registration is sent again until the UE answers, and
  not only until the gNB does. The REGISTRATION COMPLETE counts for what the Accept told the UE: the
  UDM gets the acknowledgement of changed subscribed slices, and the UE radio capability ID is known
  to the UE (#4025).
- amfd: an AMF that ends does not subscribe at the NSSF or the NRF once more (#4057).
- amfd, smfd: a UE or a PDU session gets a new policy association when the PCF does not have the old
  one any more, as after a restart without its state. The AMF and the SMF make it when the PCF
  answers a report with 404, and use what the PCF decides then. Before, the last decisions stayed
  until the UE registered again or the session was released. The usage monitoring of a session
  starts anew, and its charging session goes on (#4027).
- smfd: the QoS monitoring of a decision of the PCF is put in force after the UPF has taken the
  Session-AMBR. When the UPF refuses the decision, the old monitoring stays with the old policy
  (#4027).
- smfd: the Session-AMBR ceiling of a RedCap UE holds for the whole PDU session. Before, the next
  decision of the PCF or a changed subscription put the full Session-AMBR in force (#4045).
- upfd: downlink data that waited for more than 60 s for a UE in MICO mode or extended DRX reaches
  the UE. When the extended buffering ended, the UPF dropped it as too old while the UE was being
  paged (#4030).
- pcfd: a change of the policy data that is made while the UDR has no subscription of the PCF, for
  instance after a restart of a UDR without a state file, reaches the open policy associations as
  soon as the PCF has subscribed again. Before, they kept the old policy until the next change
  (#4002).
- pcfd: a change of the policy data of a UE is told once. When a notification of the UDR came while
  the PCF read the data already, the UE got the same MANAGE UE POLICY COMMAND twice (#4018, #4019).
- pcfd: a UE policy section that the UE has confirmed is not sent to it again when the policy data
  is evaluated anew. An idle UE was paged for it (#4036).
- pcfd: when an SMF gives a UE address out again after it lost its sessions, the older SM policy
  association no longer keeps the address. An association without any address left is ended, its AF
  sessions are terminated, and its binding at the BSF goes before the new one is registered. Before,
  the BSF answered a query for the address with 400 `MULTIPLE_BINDING_INFO_FOUND` (#4054).
- pcfd, udmd, amfd: a notification reaches an NF that restarted at another address. When nobody is
  at the address of the callback URI, the sender gets the profile of that NF instance from the NRF
  and sends the notification there once. This is for the policy associations and app sessions of the
  PCF, for the subscriber data, the events and the deregistration notifications of the UDM, and for
  the events, the new subscription IDs and the N1 and N2 notifications of the AMF. The SMF names
  itself in the policy create (`smfId`) (#4016).
- sbi: when an NF stops and comes back at another address, a request for a resource that it holds
  goes there: the end of an SDM subscription, of an AM or UE policy association, of an SM context.
  Before, that worked only when a request to the old address had failed while the NF was still
  listed (#4007).
- smfd: the later tries to end an SDM subscription have 10 s instead of 3 s, so another UDM is asked
  when the address of the first one does not answer (#4007).
- udrd: after a start with a state file that cannot be read, the AMF, the SMF and the other
  consumers give the data of all their UEs again. The UDR named the time of the last write of the
  file, and they left out what was older (#4009).
- udmd: with a state file, the event exposure subscriptions (`Nudm_EE`) are kept over a restart,
  with the subscriptions at the serving AMF. Before, only the SDM subscriptions were, and the NEF
  got no events of the UDM after its restart (#4044).
- udmd: a UDM that starts without its state has `recoveryTime` in its NF profile and tells the AMF,
  SMF, SMSF and NEF once, so that they make their SDM and event exposure subscriptions again.
  Before, a change of the subscription data did not reach the AMF and the SMF any more (#4048).
- udmd: after a data loss at a UDR, the subscriptions there are checked for about five minutes with
  growing pauses, instead of 10 s (#4048).
- amfd, smfd: an SDM subscription that is made again ends the older one at the UDM that had it
  (#4048).

### Security
- amfd: a registration update and a Service Request that answers a page give the UE a new 5G-GUTI,
  without `AMF_GUTI_REALLOCATION` (TS 33.501 §6.12.3). The switch is for a Service Request that
  answers no page (#2801)
- amfd: the serving SNPN is the NID that the gNB sends in the User Location Information, no longer
  one that the UE sends. `AMF_SNPN_ALLOWED_NIDS` is checked for every registration except those for
  emergency services: 5GMM cause #75 for a NID that is not in the list, #15 for a cell without a
  NID. The serving network name has this NID and the PLMN of the TAI (TS 23.501 §5.30.2.4.2, TS
  33.501 Annex I.3.2) (#2937)
- mbsmfd: `GET /mbs-sessions` and `GET /mbs-sessions/{id}` show a consumer only the sessions it
  created, without the TEID and the PFCP SEIDs (#3121).
- scpd: the requester of every delegated discovery is the NF that the client certificate or the
  verified client credentials assertion shows, with its NF type and a PLMN of the SCP (TS 33.501
  §13.3.1.2, §13.3.1.3). For a consumer of another PLMN behind a SEPP the PLMN is the one in
  `3gpp-Sbi-Originating-Network-Id` (§13.4.1.5.3.3) (#2931)

### Removed
- mbsmfd: the debug route `/activate`.
- The PLMN coders and User Location Information types of the GTP library that nothing used (#3738).
- libs: `nextgcore-app` is only the offline network-state snapshot now (feature `6g-extensions`).
  Its configuration, start-up, YAML and intent modules, which no NF used, are removed (#3849).

### Demos (feature-gated, off by default)
- **D446C, agents authorised by the core: the Kubernetes overlay** (NextgCoreLab/nextgsim#485).
  `deploy/eks/overlays/demo-d446c-agent-oauth/` runs nwdafd and three agents in the gNB over the demo
  base, the same on EKS, kind and OpenShift: A is granted and reads NF load analytics, B is
  authenticated and refused a token, C's forged token is refused by the NWDAF. `k8s/demo-check.sh
  d446c-agent-oauth granted|deny-default|off` runs an arm; `DEMO_VARIANT=no-producer` stops the NWDAF,
  and three variants run an nwdaf image built with a patch of `reverts/`, which must break its check.
  `docker/rust/certs/nf-identities.txt` has two new rows, `agent-a` and `agent-b`. Not yet run on a
  cluster.
- **`k8s/demo-check.sh verify-<component>`** runs `deploy/eks/overlays/verify-<component>/`: checks of one
  component of the base core, with no demo mode and no `demo:` block. CI renders these overlays and runs
  their self-tests.
- **pcfd: a geofence app session caps the Session-AMBR** (demo `d442f-geofence-policy`, first part
  of NextgCoreLab/nextgsim#798). With cargo feature `demo-d442f-geofence-policy` built and the demo
  on in mode `restrict`, an AF app session (TS 29.514) with the configured `afAppId` caps its PDU
  session's Session-AMBR until it is deleted, or a PATCH takes that `afAppId` away; a PATCH that sets
  it caps too. Mode `observe` only logs it. A restarted pcfd puts the
  cap back while that app session exists, and restores the subscribed rate when the demo is off.
  Refused at start-up together with `d441a-congestion-loop`. In every build, pcfd now checks its
  `demo:` block before it restores its durable state, so a bad block fails start-up without sending
  the SMF anything.
- **nwdafd: deny by default for application functions** (NextgCoreLab/nextgsim#485, cargo feature
  `demo-d446c-agent-oauth`, demo key `d446c-agent-oauth`). While the demo is on, nwdafd registers
  TS 29.510 `allowedOperationsPerNfType` without AF on every service that admits AFs, and in mode
  `granted` lists the instances of `nwdaf.demo_d446c.granted_instances` for
  `nnwdaf-analyticsinfo`. Both modes need `sbi.oauth2.require`. With the demo off the NF profile is
  unchanged.
- **D445E, federated learning among NWDAFs: the Kubernetes overlay** (NextgCoreLab/nextgsim#482,
  part P6). `deploy/eks/overlays/demo-d445e-nwdaf-hfl/` runs the FL server, two FL clients and the
  model's consumer over the demo base, the same on EKS, kind and OpenShift. `k8s/demo-check.sh
  d445e-nwdaf-hfl federated|local-only|off` runs an arm; `DEMO_VARIANT=delay-notified`,
  `delay-silent` or `c2-no-fl` changes client 2 in a federated run. The four NWDAFs take bearer
  tokens only, so the scenario puts their public CCA keys in the NRF's trust store; the private keys
  never leave their pods. `docker/rust/configs/demo-d445e/chain.py` checks the logs. Not yet run on
  a cluster.
- **An overlay for nextgsim's NKEF knowledge demo** (NextgCoreLab/nextgsim#491).
  `deploy/eks/overlays/demo-d447f-nkef-knowledge/` runs two gNBs with NKEF and a UE that walks from
  one to the other, and leaves a run which nextgsim's `scripts/demo/d447f_score.py` judges. Not yet
  run on a cluster.
- **D447A's scenario deletes the NetworkPolicy it applies** (#2632). It cut the BSF's egress and
  left the policy behind, so in an OpenShift project, which outlives the run, every later deploy had
  a BSF without egress. The policy now goes on every exit; a run fails if it cannot be deleted, or if
  an earlier one left it.
- **D445E, federated learning among NWDAFs: the demo's data, scoring and consumer**
  (NextgCoreLab/nextgsim#482, part P5; nwdafd feature `demo-d445e-nwdaf-hfl`). With it a federated
  run is complete. All of it needs `demo.d445e-nwdaf-hfl` on; the data and metric are synthetic and
  not from 3GPP.
  - `nwdaf.hfl_data` (`seed`, and on an FL client `shard: 1|2`) gives the clients seeded, unequal,
    non-IID NF-load data and the server a global model. Each client logs what a model of its own
    data alone scores (`hfl local_only`), the server the federated model against one fitted on all
    the data (`hfl scorecard`). `delay` makes one round of a client late, with or without a Delay
    Event.
  - `nwdaf.hfl_consumer` on an NWDAF with `role: anlf` finds the FL server at the NRF, subscribes to
    its model, checks the download's sha256 and scores it itself. Its Notify comes on a callback
    token that is given up once a model is verified.
  - The pinned seed's result is committed in `docker/rust/configs/demo-d445e/golden-digest`.
  - An `hfl` build reads JSON numbers exactly, so model weights cross each hop unchanged.
- **D445E, federated learning among NWDAFs: the FL server engine** (NextgCoreLab/nextgsim#482,
  part P4). In an `hfl` build with `demo.d445e-nwdaf-hfl` on and `nwdaf.fl.capability: server`,
  nwdafd can run the horizontal FL of TS 23.288 §6.2C.2.2. An `Nnwdaf_MLModelProvision` Subscribe
  for an FL event starts a run: nwdafd finds the FL clients at the NRF, subscribes to their
  `Nnwdaf_MLModelTraining`, aggregates their models by sample count each round, gives a late client
  more time once or skips it, and stops at `target_accuracy` or `rounds_max`. It then unsubscribes
  the clients and provisions the new model. Until then the provision is held (its own local model is
  not sent as the FL result), and a run without a result sends nothing. Each client has its own
  callback token. Without a global model (the demo's data, part P5 above) no server runs and
  none is advertised. With the demo off, nwdafd behaves as before.
  - Two fixes to the FL client of the earlier part: `modelInterInfo` is a string (TS 29.520 Table
    5.4.6.2.3-1; an object was wrongly required), and a Notify answered 401 or 404 ends the
    subscription.
- **The AF probe's geofence policy** (part of NextgCoreLab/nextgsim#798). With `--geofence-pcf`,
  `nsenf_af_probe` creates one app session (TS 29.514) when the drone enters the event area. It
  deletes it when the drone leaves, when senfd has not listed the drone for `--geofence-hold-s`
  (default 10 s; this fails open), when the PCF terminates it, and at the end of the run. The reason
  is logged. Which object is the drone comes from the simulated ground truth, a demo aid that a real
  AF does not have. Exit status 6 means an app session was left behind. Without the flag nothing
  changes.
- **D442A, the sensing story: the AF probe** (NextgCoreLab/nextgsim#469 C6, Act 1). A test-only
  example, `cargo build -p nextgcore-sbi --example nsenf_af_probe`, plays the demo's AF against
  senfd. It finds SENF at the NRF (or takes `--senf`), optionally gets a Client Credentials token as
  an AF for `nsenf-sensing`, and makes the two Nsenf subscriptions: periodic tracking (S-P) and
  ENTERING/LEAVING events on an area (S-E), each with a sensing time window. Every Notify goes to
  `af-notifies.jsonl` (204, or 400 for a malformed one or one for an ended subscription), and the
  AF's own actions go to `af.jsonl`. With `--truth`, it feeds the UE's `sim_truth_log` to the S-P
  subscription's assistance resource once a second. It exits 3 naming the cause when a Subscribe
  is refused (e.g. `AREA_NOT_ALLOWED`), after deleting any subscription that was accepted. The
  plan's Act 2 (`--geofence`, the pcfd binding) is not built. No NF changes.
- **D443F, compute-aware UPF selection: the UPF side** (NextgCoreLab/nextgsim#476, part P2). upfd's
  new `demo-d443f-compute-upf` feature (it implies `compute-aware-upf`) registers the
  `d443f-compute-upf` demo (modes `colocated-eas`, `sessions`). With its `demo:` block on, the Load
  Control Information on upfd's heartbeat carries `max(session occupancy %, co-located EAS busy %)`
  (`colocated-eas`, the EAS's load read from `upf.d443f.eas_load_file` off the heartbeat path; an
  unusable reading falls back to occupancy and counts in `upf_d443f_lci_fallback_total{why}`) or
  the occupancy alone (`sessions`), with a Load Control Sequence Number of its own that changes only
  with the metric (TS 29.244 §6.2.3.3.2.1), logged at INFO (`LCI metric=<m> lci_seq=<s>`) and
  exported as `upf_d443f_lci_metric`. `colocated-eas` needs a `--max-sessions` (or
  `UPF_MAX_SESSIONS`) ceiling. With the block off, the heartbeat is the `compute-aware-upf` one,
  byte for byte.
- **D442F, a geofence breach lowers the drone's rate: the Kubernetes overlay** (part of
  NextgCoreLab/nextgsim#798). `deploy/eks/overlays/demo-d442f-geofence-policy/` runs D442A's flight
  with pcfd's geofence policy and the AF's geofence flags, the same on EKS, kind and OpenShift: the
  uplink of the drone falls to 1 Mbps inside the no-fly area and recovers after it. `k8s/demo-check.sh
  d442f-geofence-policy restrict|observe|off` runs an arm; `DEMO_VARIANT` adds `track-lost`,
  `pcf-restart`, `policy-off`, `invalid`, and the revert arms `revert-cap` and `revert-restore`. The
  verdict is nextgsim's `d442f_score.py`. Self-tested in CI without a cluster.
- **D443A's compose stack emulates its delays in userspace** (#2571): `nr-delay-relay` for each EAS's
  distance and for the gNB's N3, instead of tc netem, so the host needs no `sch_netem`. The gnb image
  needs `demo-d443a-edge-budget`. `D443_NETEM=required COMPOSE_PROFILES=netem` keeps netem.
- **D443F, compute-aware UPF selection: the SMF side** (NextgCoreLab/nextgsim#476, part P3). smfd's
  new `demo-d443f-compute-upf` feature (it implies `compute-aware-upf`) registers the
  `d443f-compute-upf` demo (modes `colocated-eas`, `sessions`). With its `demo:` block on, smfd
  logs at INFO each change of the load a UPF reports on its heartbeat (`LCI peer=<name>
  metric=<v> seq=<s>`, with the seq as received) and every UPF selection with its candidates
  (`select_upf pool=<n> candidates=[...] chosen=<name> mode=<mode> reason=<why>`, or `(single UPF:
  default peer)` for a pool of one). It also exports `smf_d443f_upf_load{peer}` and
  `smf_d443f_select_total{chosen}`. The selection itself is unchanged. With the block off, there
  are no lines and no families.
- **Demo D443A runs Act 3 without `tc netem`** (nextgsim#795): the gNB's N3 runs through an unprivileged
  `nr-delay-relay` in its pod, 10 ms each way for the act, and upfd's QoS monitoring measures it. The
  same on EKS, kind and OpenShift; needs a gnb image built with `demo-d443a-edge-budget`. The OpenShift
  limits check now counts a native sidecar.
- **D443F, compute-aware UPF selection: the EES side** (NextgCoreLab/nextgsim#476, part P5, #2454).
  eesd's new `demo-d443f-compute-upf` feature (it implies `demo-d443a-edge-budget`, and the demo
  requires the d443a demo on) reads an `ees.edn_policy` map of request sources (IPs or headless
  names, re-resolved every 10 s, last good addresses kept on a DNS failure) to EDNs and their easIds.
  An IP inside `service_cidr` (default `10.96.0.0/12`) looks like a Service VIP and is refused at
  start-up. With the demo on, eesd keeps only the EASes of the source's EDN before d443a ranks them
  (`EES-EDN src=<ip> edn=<edn> kept=[...] dropped=[...]`, `eees_d443f_edn_total{edn}`); a source in
  no EDN is ranked unfiltered with a rate-limited WARN and `edn="unmapped"`. eesd's `/metrics` now
  serves whichever demo is active (X3, #2450). With the block off, nothing changes.
- **Demos D443F and D445A no longer use calls an OpenShift node refuses** (#2588): their sidecars use a
  routed veth pair and `nsenter --net` instead of a bridge, `ip netns exec` and `ip -n`, the same on
  every platform. CI refuses those calls in any overlay.
- **D445A's scenario deletes the NetworkPolicy of its `udm-fallback` arm** (#2639). It kept udm off
  the amf and stayed behind in an OpenShift project, which outlives the run. The policy now goes on
  every exit, together with the run's keys directory; a run fails if it cannot be deleted, and every
  arm refuses to start if an earlier run left it.
- **Demo D445D, an FL round survives an N2 handover, on Kubernetes** (NextgCoreLab/nextgsim#481): overlay
  `demo-d445d-fl-handover` stands on D445A's. ue3 holds its FL update of round 4 while it hands over to a second
  gNB, and sends it from there on the same TCP connection. `checks.py` reads the N3 capture and the logs, and
  tells which gNB carried each FL frame. Needs an nr-ue built with `demo-d445d-fl-handover`.

## [0.2.0] — 2026-12-10

Entries end with their 3GPP clause, where one applies, then `#issue → PR #n` (`PR #n` alone when
there was no issue). `NextgCoreLab/nextgsim#n` is an issue or PR in the simulator repository.

### Upgrade notes
- **Upgrade udmd before nefd** (#2154 → PR #2158). nefd refreshes its UDM Nudm_EE legs with
  `add /reportingOptions/expiry` (#2133 → PR #2152), which a udmd from before #2133 answers 400.
  nefd falls back once to the whole-object form, which keeps legs alive across a rolling upgrade but
  replaces the UDM's other `reportingOptions` members, so upgrade udmd first.
- **Upgrade smfd before amfd, or both together** (#2312 → PR #2338). An amfd with #2312 releases a
  PDU session with a recorded SMF instance on a 404 CONTEXT_NOT_FOUND only when the answer's
  `3gpp-Sbi-Producer-Id` names that instance. An smfd from before #2312 names no producer, so until
  smfd is upgraded, a session its SMF lost is kept as a failed re-activation instead of being
  released. The check assumes SMF instance IDs are unique per network (#2331).
- **Listeners default to loopback, not every interface (#1308, #1305 → PR #1310). This can break a
  bare-metal deployment.** A daemon started without a listen address used to bind `0.0.0.0`, so it
  accepted connections on every interface of the host. Now it binds `127.0.0.1` and logs a warning
  at startup that names the setting a remote peer needs. A peer on another host cannot reach a
  loopback listener, so **a bare-metal or host-network deployment that relied on the implicit
  wildcard must now set the address** to one of the host's private addresses (or `0.0.0.0`,
  knowingly):
  - SBI: `--sbi-addr` for ausfd, bsfd, dccfd, easdfd, eesd, lmfd, mbsmfd, nefd, nrfd, nsacfd, nssfd,
    nwdafd, pcfd, pind, tsctsf, ucmfd, udmd and udrd (ausfd, bsfd, dccfd, easdfd, eesd, lmfd,
    mbsmfd, nsacfd, nssfd, nwdafd, pcfd, pind, udmd and udrd also take `<nf>.sbi.server[0].address`
    from the config file, after the flag (#1312 → PR #1317, PR #1321); nrfd and the others do not),
    and `smf.sbi.server[0].address` for smfd. amfd (`AMF_SBI_ADDR`), scpd and seppd were loopback
    already and now warn as well.
  - amfd NGAP: `--ngap-addr` (`ip:port`). `amf.ngap.server` in the config file does not set it.
  - smfd N4 PFCP: `SMF_PFCP_ADDR`. Unset, the PFCP Node ID and the CP F-SEID address are now
    `127.0.0.1` too, not a routed address the socket did not listen on.
  - sgwcd: `SGWC_S11_BIND` (S11/S5-C GTP-C) and `SGWC_PFCP_BIND_ADDR` (Sxa).
  - sgwud: `SGWU_GTPU_BIND` (S1-U/S5-U GTP-U) and `PFCP_BIND_ADDR` (Sxa).
  - hssd S6a: `--diameter-addr` or `hss.diameter.addr`. A value that is not an IP address now fails
    startup; it used to fall back to `0.0.0.0`.
  - pcrfd Gx/Rx: `--diameter-addr` (`ip:port`) or `pcrf.diameter.addr`.
  - easdfd DNS/UDP (`dns-udp` feature): `--dns-udp-addr` or `easdf.dns.udp_address`.

  The `/metrics` listeners (#837 → PR #850), upfd and webui were loopback already. mmed's S1-MME and
  SBc-AP are changed separately (PR #1299). Every shipped deployment now passes its binds
  explicitly, so none of them changes behaviour: `docker/rust/docker-compose.yml` (nrf `--sbi-addr`,
  amf `--ngap-addr`, also in `docker-compose.kernel-sctp.yml`), `docker/rust/docker-compose-epc.yml`
  (hss, pcrf, sgwc, sgwu), `k8s/manifests/{nrf,amf}.yaml` (and so the EKS 5G profile, whose amf
  patch already set `--ngap-addr`), the Helm chart's nrf and amf, and the EKS EPC profile (hss,
  pcrf, sgwc, sgwu). Those binds stay `0.0.0.0` inside the container or pod, which publishes nothing
  beyond `127.0.0.1` (compose) or the cluster network. No published port or NodePort changed.
- **PFCP Recovery Time Stamp: upgrade the user plane and the control plane together (#1033 →
  PR #1168, PR #1302).** TS 29.244 §8.2.65 defines the Recovery Time Stamp only as NTP-era seconds
  (since 1900-01-01). 0.1.x sent Unix seconds; 0.2.0 sends NTP seconds (#995 → PR #1004) and reads a
  received stamp as sent. The transition shim that also read a stamp as Unix seconds
  (`nextgcore_pfcp::recovery_time::normalize_received`, in smfd, sgwcd, sgwud and upfd) is removed
  and never shipped in a release. So a 0.1.x peer's stamp now reads as a time about 70 years off,
  and restart detection against it (TS 23.007 §19A) is unreliable in a mixed 0.1.x / 0.2.0
  deployment:
  - a changed stamp can be read as a restart, which releases that peer's sessions;
  - a real restart can be missed. A 0.2.0 SGW-C holding a 0.1.x SGW-U's stamp reads the upgraded
    SGW-U's NTP stamp as older (RFC 1982) and does not re-establish its sessions. smfd logs that a
    0.1.x UPF's stored stamp "is in the future".

  A rolling upgrade from 0.1.x is not supported. Upgrade every PFCP function in one maintenance
  window, in this order:
  1. the user plane: upfd and sgwud;
  2. the control plane straight after: smfd, sgwcd and mbsmfd.

  The 0.1.x control plane takes any changed stamp as a restart, so it sees each upgraded user plane
  function as restarted, which it is. The 0.2.0 user plane then sees each upgraded control plane
  function as restarted, which it also is. Do not upgrade the control plane first. Each upgrade
  restarts its function, so expect PDU sessions and bearers through it to be released and set up
  again. smfd keeps no peer stamps (#966 → PR #1191, PR #1244, PR #1275), so a 0.1.x snapshot's
  `upfRecoveryTimeStamps` is ignored.
- **Upgrade together (PFCP wire format):** two IE encodings are now spec-correct, and an upgraded
  and a non-upgraded peer disagree on them until both sides are upgraded:
  - Apply Action octets 5 and 6 (TS 29.244 §8.2.26): smfd and upfd (#1008 → PR #1019);
  - the Remote GTP-U Peer V4/V6 flags (§8.2.70, Figure 8.2.70-1: bit 1 V6, bit 2 V4) in the shared
    `nextgcore-pfcp` codec: sgwud with sgwcd, and upfd with smfd, for the PFCP Node Report (#994 →
    PR #1028). A rolling upgrade must move each CP/UP pair at the same time.
- **Deploy together (GTPv2-C S5/S8):** smfd (PGW-C) and sgwcd (SGW-C) now put every F-TEID at the IE
  instance TS 29.274 gives it (#1113 → PR #1114):
  - smfd's Create Session Response carries the PGW S5/S8-C F-TEID at instance 1 (Table 7.2.2-1). It
    was at 0, so sgwcd stored PGW TEID 0 and relayed no Delete Session on detach, and the PGW
    session, its PGW-U PFCP session and the UE address leaked;
  - smfd's F-TEIDs are well-formed for IPv6-only S5/S8 addresses (no V4 flag without an IPv4
    address) and carry the S2b interface types 32/33 untruncated;
  - smfd's Create Bearer Request carries the S5/S8-U PGW F-TEID at instance 1 (Table 7.2.3-2), with
    its mandatory TFT and Charging Id;
  - sgwcd builds the S5/S8 Modify Bearer Request with the S5/S8-U SGW F-TEID at instance 1 (Table
    7.2.7-2). It has no production caller yet; smfd also accepts the old instance 2 when its
    interface type is S5/S8 SGW GTP-U.

  The detach leak ends when smfd is upgraded. An upgraded sgwcd also reads an old smfd's instance-0
  F-TEID when its interface type names the PGW, so a rolling upgrade in either order does not leak.
  Upgrade both in the same rollout all the same.

### Highlights
- **The nextgcore side of twelve AI-native and 6G demos** (NextgCoreLab/nextgsim#458). The
  thirteenth, D444C, runs in nextgsim alone. The core side covers:
  - NWDAF UE-mobility analytics, ML model provisioning and monitoring;
  - AMF paging strategies driven by the NWDAF and by the gNB's recommendation;
  - the PCF's congestion loop to Session-AMBR, and EES edge selection on a UPF-measured budget;
  - demo toggles, EKS and kind overlays, and `k8s/demo-check.sh`.

  See [Demos](#demos-feature-gated-off-by-default).
- **NF → NRF over TLS** in every shipped deployment: compose, Kind, Helm and the Kubernetes e2e
  (#1617). The AuthenticationSubscription is served only to a token with its TS 29.505 resource
  scope (#1811).
- **Safer defaults.** Listeners bind loopback unless configured (#1308, #1305), and a config that
  does not parse fails startup. amfd, smfd, nefd and ucmfd refuse a wildcard SBI bind with nothing
  to advertise. Every daemon accepts IPv6 listen addresses, and SBI URIs bracket IPv6 hosts.
- **Wire-format corrections that should be upgraded together:**
  - PFCP Apply Action, the Remote GTP-U Peer flags, and the NTP-era Recovery Time Stamp;
  - GTPv2-C S5/S8 F-TEID instances.

  See Upgrade notes.
- **Generated ASN.1 codecs.** NGAP, S1AP, NRPPa, LPP, NR RRC and LTE RRC are generated from the 3GPP
  ASN.1 by the NextgCoreLab/asn1-codegen compiler (pinned at v0.1.0) instead of being hand-written
  (PR #440, PR #519, PR #520, PR #579, PR #603). amfd, mmed, lmfd, smfd and mbsmfd encode and decode
  on them (#417, #514, #515 stage PRs below).
- **A real EPC.** mmed, sgwcd/sgwud, hssd and the PGW side of smfd complete an LTE attach with a
  nextgsim eNB and UE, and the EPC stage of the E2E asserts the attach and a 0%-loss ping (PR #509).
- **Paging and Service Request.** CM-IDLE UEs are paged; a Service Request from CM-IDLE or
  CM-CONNECTED re-activates the user plane and delivers the paged N1 (PR #516, PR #521, PR #550,
  PR #652, PR #683, PR #685).
- **EPS↔5GS interworking over N26**, idle and connected mode, both directions (PR #409, PR #416,
  PR #474, PR #477, PR #483, PR #598, PR #621, PR #624).
- **RACS**: a new UCMF NF (`nextgcore-ucmfd`) and the AMF side of RACS (PR #569, PR #578, PR #603).
- **EKS deployment** with `PROFILE=5g|epc|6g`, a UE-to-internet check and pod-restart recovery
  (PR #127, PR #656, PR #660, PR #663, PR #681).
- **Nightly gate** on the 0.2.0 UE flows: paging, idle uplink, de-registration, UDM re-registration
  (PR #651).

### Demos (feature-gated, off by default)
The core side of the 13 working demos: twelve have one, and D444C runs in nextgsim alone. Each
demo's page, with its components, run recipe and Results, is in the nextgsim book, linked from each
entry below. The models the demos load are in the models table of nextgcore's AI-stack page
(`docs-book/src/concepts/ai-stack.md`); PR #2335 adds that table:
<https://nextgcorelab.github.io/nextgcore/book/concepts/ai-stack.html#models-used-by-the-demos>.
- **Framework**
  - nextgcore-demo toggle crate and no-demo-in-shipped-profiles CI guard (#1394 → PR #1410)
  - EKS demo profile, demo overlays and k8s/demo-check.sh (#1395 → PR #1413)
  - Standalone two-gNB N2 handover compose, no published ports (TS 38.413 §9.3.1.5;
    NextgCoreLab/nextgsim#456 → PR #1414)
  - demo-check records the deployed images and SIM_SHA, not ../nextgsim's HEAD (PR #1434)
  - `demo-check.sh` takes `KIND_SKIP_INTERNET_TCP` to report the Docker Desktop kind internet-TCP
    check as SKIPPED (environment), instead of failing every verdict (#2325 → PR #2339).
  - `demo-check.sh` reports teardown as `unknown`, not `ok`, when it cannot ask the API server
    whether the namespace is gone, and fails the run. On macOS, the artefact scrub, the leak check
    and the `scrapes=` count work with BSD `sed`, `grep` and `wc`, even on a log with an invalid
    UTF-8 byte. The leak check also fails a run in which a 32-hex key survives the scrub (#2326,
    #2327 → PR #2342).
  - The AI-stack docs list the models the demos use, and what each AI piece really is (PR #2335).
- **D447A, live-state knowledge exposure (nkef-live)** (NextgCoreLab/nextgsim#488)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d447a-nkef-live.html)
  - demo-d447a-nkef-live overlay and scenario (NextgCoreLab/nextgsim#488 → PR #1426)
- **D440B, verified model loading** (NextgCoreLab/nextgsim#463)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d440b-model-verify.html)
  - Demo overlay demo-d440b-model-verify (NextgCoreLab/nextgsim#463 → PR #1427)
- **D446A, agent conflict over a booster cell** (NextgCoreLab/nextgsim#483)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d446a-agent-conflict.html)
  - Source gNB and cause in the HandoverRequired log, gNB id in HandoverFailure (TS 38.413 §9.3.1.6;
    NextgCoreLab/nextgsim#483 → PR #1418)
  - demo-d446a-agent-conflict overlay, a second gNB and the D446A scenario
    (NextgCoreLab/nextgsim#483 → PR #1423)
  - D446A scenario reads gNB-A's gnb container (NextgCoreLab/nextgsim#483 → PR #1437)
  - D446A UE pod sends a deterministic uplink burst before lb-1 is needed (#1630 → PR #1632)
  - D446A fails closed when the UE pod cannot turn IPv6 off (#1630 → PR #1649)
- **D441C, UE Mobility analytics from AMF location events** (NextgCoreLab/nextgsim#466)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d441c-amf-mobility.html)
  - UE_MOBILITY from AMF LOCATION_REPORT events, demo d441c-amf-mobility (TS 29.520 §4.3.2.2.2;
    NextgCoreLab/nextgsim#466 → PR #1425)
  - LOCATION_REPORT on HANDOVER NOTIFY and Path Switch (TS 23.502 §4.9.1.2.2;
    NextgCoreLab/nextgsim#466 → PR #1419)
- **D444A, app adaptation to a network-signalled Session-AMBR** (NextgCoreLab/nextgsim#477)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d444a-ambr-adapt.html)
  - demo-d444a-ambr-adapt overlay and scenario (NextgCoreLab/nextgsim#477 → PR #1446)
  - D444A capture survives UE log rotation (NextgCoreLab/nextgsim#477 → PR #1472)
- **D441A, RAN-fed User Data Congestion loop** (NextgCoreLab/nextgsim#465)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d441a-congestion-loop.html)
  - D441A RAN-fed User Data Congestion loop to Session-AMBR (TS 23.288 §6.8;
    NextgCoreLab/nextgsim#465 → PR #1447)
  - D441A scenario load saturates C, and its captures survive (NextgCoreLab/nextgsim#465 → PR #1477)
  - D441A restore hysteresis clears the throttled occupancy band (#1480 → PR #1481)
  - D441A scenario fails a broken or idle UE-B load step and bounds the restore (#1484 → PR #1485)
  - D441A congestion loop restore-path hardening (#1453 → PR #1530)
  - Tests:
    - One test context capacity, so the demo-d441a lib run no longer fills max UEs (#1714 →
      PR #1743)
- **D441E, MTLF→AnLF model provisioning and retrain** (NextgCoreLab/nextgsim#468)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d441e-model-retrain.html)
  - Versioned, content-addressed MLModelProvision artefacts and per-version Notify
    (TS 23.288 §6.2E.2; NextgCoreLab/nextgsim#468 → PR #1454)
  - AnLF model client with D440B's model verification (demo d441e-model-retrain), ModelProvisionExt
    negotiation, nwdaf.role (TS 29.500 §6.6.2; NextgCoreLab/nextgsim#463, NextgCoreLab/nextgsim#468
    → PR #1464)
  - Nnwdaf_MLModelMonitor (demo d441e-model-retrain): Register, Subscribe at the AnLF, accuracy
    Notify into FeedbackRegistry (NextgCoreLab/nextgsim#468 → PR #1473)
  - MTLF AR refit on an accuracy drop, re-provisioned as v2 (demo d441e-model-retrain)
    (TS 23.288 §6.2E.3.3; NextgCoreLab/nextgsim#468 → PR #1491)
  - D441E compose stack, check and revert arms, EKS overlay, CI job (NextgCoreLab/nextgsim#468 →
    PR #1495)
- **D445A, federated learning over real PDU sessions** (NextgCoreLab/nextgsim#480)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d445a-fl-t8.html)
  - D445A AF-specific UE ID retrieval and `extid-` GPSIs (TS 23.502 §4.15.10;
    NextgCoreLab/nextgsim#480 → PR #1490)
  - D445A EKS overlay, compose stack, revert arms and checks (NextgCoreLab/nextgsim#480 → PR #1492)
- **D441D, predictive N2 handover vs A3** (NextgCoreLab/nextgsim#467)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d441d-predictive-ho.html)
  - D441D overlay, scenario and images (NextgCoreLab/nextgsim#467 → PR #1782)
  - D441D scenario: every seed scored on bash 4.2; refusal arms wait for the new pod; restore drops
    resourceVersion (NextgCoreLab/nextgsim#467 → PR #1806)
  - The D441D overlay builds its images for the Docker server's architecture, with the ONNX Runtime
    pins taken from nextgsim's `scripts/ort-pins.env`. Every binary copied into an image must be an
    ELF file for that architecture, and the scenario scores lsq and onnx seeds with the 250 ms lead
    gate (NextgCoreLab/nextgsim#467 → PR #2341).
- **D440C, NWDAF UE-mobility analytics steer AMF paging** (NextgCoreLab/nextgsim#464)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d440c-nwdaf-paging.html)
  - paging.strategy nwdaf-mobility: page the gNB of the NWDAF-predicted cell first
    (TS 23.501 §5.4.3.1; NextgCoreLab/nextgsim#464 → PR #1456)
  - Paging Attempt Information under the staged paging strategies (TS 38.413 §9.3.1.72;
    NextgCoreLab/nextgsim#464 → PR #1466)
  - Demo d440c-nwdaf-paging: modes, demo log lines, assistance data from the NWDAF prediction
    (NextgCoreLab/nextgsim#464 → PR #1469)
  - D440C EKS overlay, scenario and arms (NextgCoreLab/nextgsim#464 → PR #1496)
- **D440A, gNB-predicted paging, recommended RAN nodes first** (NextgCoreLab/nextgsim#462)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d440a-ai-paging.html)
  - Demo d440a-ai-paging over recommended-first, and its devtest1 overlay (TS 38.413 §8.3.3.2;
    NextgCoreLab/nextgsim#462 → PR #1783)
- **D444C, task-oriented classification vs raw** (NextgCoreLab/nextgsim#479)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d444c-task-vs-raw.html)
  - No nextgcore change: the demo runs in nextgsim, as a crate and a portable Kubernetes Job.
- **D443A, the EES picks the edge server on a UPF-measured budget** (NextgCoreLab/nextgsim#471)
  - [Demo page](https://nextgcorelab.github.io/nextgsim/book/demos/d443a-edge-budget.html)
  - --nat-exclude and opt-in per-session byte counters (TS 23.502 §4.15.10; #1455,
    NextgCoreLab/nextgsim#471 → PR #1463)
  - Demo d443a-edge-budget, EES selection on a UPF-measured comm + compute budget
    (TS 24.558 §5.2.2.2; NextgCoreLab/nextgsim#471 → PR #1523)
  - D443A edge-budget overlay, arms and compose stack (TS 23.558 §6.2; #1648,
    NextgCoreLab/nextgsim#471 → PR #1555)
  - The D443A compose stack runs end to end (routable dn with no route off the host, EAS
    healthcheck, named netem preflight, EES instance id) (NextgCoreLab/nextgsim#580 → PR #2307)

### Known limitations / deferred to next release
These issues are open in this release:
- #2738 smfd: home-routed roaming and I-SMF sessions are not supported. `/pdu-sessions` answers 501.
- #2739 smfd: traffic is not steered to the DNAIs of an AF's traffic influence. The PCF gets a rule
  error (`DNAI_STEERING_ERROR`).
- #3544 smfd, upfd: PDU sessions of type Unstructured are refused.
- #3252 upfd: there is no MB-UPF function, so MBS sessions carry no user data.
- #3630 smfd: a UE cannot join a multicast MBS session.
- #3256 upfd: when buffering ends, a new downlink packet can overtake the buffered ones.
- #3257 upfd: the final usage report of a removed URR misses the packets forwarded before the rule is
  gone.
- #3692 amfd: the Network Slice Replacement of the NSSF is not used.
- #3705 nsacfd, amfd, smfd: slice admission of roaming UEs has VPLMN admission only, without the HPLMN.
- #3739 pcfd: URSP rules come from the configuration only, not from the guidance of an AF.
- #3247 nrfd: an SCP cannot ask for the complete NF profile with its authorization attributes.
- #3688 mmed: the requested PDN type is not compared with the subscribed one.
- #3687 sgwcd, mmed: the UE is not told that only single address bearers are allowed (cause 19).
- #3316 lmfd: the LCS user plane connection and the data exposure for AI/ML positioning are answered 501.
- #3756 dccfd: the data subscriptions of a UE that leaves the service area are not transferred.
- #3715 eesd: in the ECS role it issues no access tokens of the EECs for the EESs.
- #3732 pind: there is no PIN authorization procedure (TS 23.542 §8.10).
- #2932 metrics: no OpenTelemetry exporter is built in, so no traces are sent.

<details><summary>All 1276 changes by area (click to expand)</summary>

#### Generated ASN.1 codecs
- New crates `nextgcore-ngap-gen` (PR #440), `nextgcore-s1ap-gen` (PR #519), `nextgcore-nrppa-gen`
  and `nextgcore-lpp-gen` (PR #520), plus the NR/LTE RRC generated crates used by ucmfd (PR #603);
  the compiler is pinned to NextgCoreLab/asn1-codegen v0.1.0, no longer to a nextgsim commit
  (PR #579).
- amfd moved procedure families onto the generated NGAP codec, applying TS 38.413 §10.3.4 error
  handling: NG Setup (PR #443, PR #444), UE Context Release (PR #446), PDU Session Resource
  Release/Setup (PR #448, PR #449), Initial Context Setup (PR #458), NAS transport (PR #504), Paging
  (PR #513), NG Reset (PR #532), Overload Start/Stop (PR #534), the handover family (PR #539,
  PR #556, PR #562), Path Switch (PR #566), RAN Configuration Update (PR #571), Error Indication
  (PR #572), MBS (PR #574), PWS, NRPPa transport and PDU Session Resource Notify (PR #575).
  Production amfd no longer depends on `nextgcore-asn1c` (PR #576).
- smfd (PR #590) and mbsmfd (PR #597) build their N2 SM transfers on the generated codec; consumers
  outside amfd/smfd/mmed left the hand-written NGAP crate (PR #623).
- mmed moved all of S1AP onto the generated codec, applying TS 36.413 §10.3.4: S1 Setup (PR #523),
  NAS transport (PR #526), Initial Context Setup (PR #531), UE Context Release (PR #533), E-RAB
  management (PR #535), Paging (PR #538), handover (PR #543, PR #551), Reset and Error Indication
  (PR #545), Path Switch (PR #547), the rest (PR #552); the hand-written S1AP codec left production
  (PR #555).
- lmfd uses generated NRPPa (PR #522, PR #524) and LPP with NR capabilities and the Rel-18 time arms
  (PR #544).
- Codec fixes found on the way: extension bits, criticalities and object sets (PR #456, PR #463,
  PR #464, PR #470), 16,383-octet ceiling lifted (PR #460), misdecoded eNB TargetID (PR #556), NG
  Reset connection-list length form (PR #532).
- Modify family on the generated codec; relay each N2 SM container with its own type; answer Modify
  Indications (TS 29.502 §6.1.6.3.12; #525 → PR #528)
- Pin asn1-codegen aa0db6c, which no longer caps log at Info in release (#1433 → PR #1436)
- Pin nextgsim 2f27979, so LPP's NR methods survive the generated codec (#515 → PR #536)
- Memory headroom for the generated RRC codecs (#627 → PR #628)
- Drop the dead nextgcore-asn1c dev-dependency (#417 → PR #2194)
- Drop the last nextgcore-asn1c dev-dependency (#417 → PR #2252)
- Delete nextgcore-ngap and nextgcore-asn1c (#417 → PR #2253)
- Tests:
  - ngap_asn1's hand-written oracles become hand-derived NGAP goldens (#417 → PR #2241)

#### LTE / EPC
- S1-MME over SCTP (PR #153), uplink NAS dispatch into EMM/ESM (PR #154), a real NAS security
  context (PR #155), EMM abnormal cases (PR #156), config parsing (PR #158).
- S6a: freeDiameter `.conf` parsing (PR #159), AIR (PR #160), CLR/IDR (PR #161), ULR/ULA (PR #162,
  PR #163), APN matching (PR #164), multiplexed instead of serialised (PR #149); HSS-initiated
  CLR/NOR/DSR/RSR (PR #282); hssd opens the subscriber store at startup (PR #484).
- Attach end to end: S11 endpoint on the shared GTP codec (PR #316), accept content from negotiated
  state (PR #317), attach reaching S11 (PR #330), Create Session after the ULA with IMSI and PAA
  (PR #486), K_eNB derivation (PR #487), Bearer Contexts and Modify Bearer Request (PR #499),
  EBI/ESM octet packing (PR #498), ATTACH/PDN CONNECTIVITY REJECT on a refused Create Session
  (PR #494), S1 release after ATTACH REJECT (PR #473), protected downlink ESM (PR #503), and the E2E
  assertion (PR #509).
- SGW/PGW: GTP-C path management and restart restoration (PR #214), Sxa results gating S11 and DDN
  end to end (PR #312), S5/S8 on both legs (PR #318, PR #385, PR #388, PR #493, PR #507, PR #508),
  Create Session retransmission and configured addresses (PR #489), Delete/Modify Bearer Command
  relayed (PR #634), Commands closed on their triggered message (PR #611).
- sgwud: real Sxa PFCP transport (PR #302), Error Indication, BAR/DDN buffering, End Marker, QER
  (PR #216), path failure detection and Node Report (PR #218, PR #307), URR usage measurement and
  reports (PR #266, PR #269, PR #427).
- S1AP: missing elementary procedures (PR #168), setup failure/error indication handling (PR #165),
  Paging (PR #166), S1 Status Transfer, data forwarding and Handover Cancel (PR #337), interworking
  handover types and mapped QCI (PR #348); E-RAB Release/Modification Indication, Location Reporting
  (PR #598); Change Notification Request toward the PGW (PR #616).
- Diameter: application registry and CER/CEA negotiation (PR #150), Origin-State-Id and bounded
  answers (PR #148, PR #286), peer-restart detection (PR #366), failover with the T flag (PR #332),
  Message Length < 20 rejected (PR #617); pcrfd reacts to Event-Triggers and restarted PCEFs
  (PR #281, PR #372); hssd/pcrfd parse their YAML Diameter config (PR #147).
- mmed binds a configured IPv6 S1-MME address. Before, a bracketed IPv6 `mme.s1ap.server` address
  without a port (`[fd00::5]`) was dropped as unparsable, and the IPv6 server list `s1ap_list6` was
  never filled or read, so such a config fell back to `127.0.0.1:36412`. IPv6 entries now go in
  `s1ap_list6`, and the bind takes the first IPv4 entry, else the first IPv6 one. Loopback remains
  the default only when nothing is configured (PR #1314). The bracketed-IPv6 parse fix covers every
  mmed listen address read through the same parser: S11 (`mme.gtpc.server`), N26 (`mme.n26.server`)
  and SBc-AP (`mme.sbcap.server`, and the CBC allowlist). Those bind the same way: the first IPv4
  entry, else the first IPv6 one (#1312).
- **mmed: S1-MME binds `127.0.0.1:36412` when `mme.s1ap.server` is unset**, where it bound the
  wildcard `0.0.0.0` (PR #1299). Break risk: a deployment that relied on the implicit wildcard (no
  `mme.s1ap.server`) no longer accepts eNBs from other hosts; it logs a warning and needs
  `mme.s1ap.server` set. Every shipped config (`docker/rust/configs/epc/mme.yaml`, which the EKS EPC
  profile also uses) sets it.
- mmed serves SBc-AP toward a CBC when `mme.sbcap` is configured (TS 29.168: Write-Replace and Stop
  Warning, and the PWS Restart / Failure Indication relay of TS 23.007 §15A.1.2), off by default,
  CBC allowlist (#1071 → PR #1073, PR #1267, PR #1299).
- smfd (PGW-C) picks packet filter precedences under one allocator per PDN connection, and counts
  the precedences of procedures still in flight. A Bearer Resource Command's added filters are only
  stored once the SGW-C accepts them. Before, an activation or a Command on another bearer in that
  window could pick the same precedence, and the UE would delete one of the two filters
  (TS 24.301 §6.4.2.4 d) 2); PR #1307).
- smfd (PGW-C) gives the packet filters of a dedicated bearer precedences that no filter of the PDN
  connection uses, keeping their relative order. This applies to local PCC rules and to the filters
  a Bearer Resource Command adds or replaces. Before, every local rule numbered its filters 0, 1, ….
  A second rule on the same PDN connection then duplicated the first rule's precedences, and the UE
  deleted the older filters, or the whole bearer (TS 24.301 §6.4.2.4 d) 2)) (#1293 → PR #1296). A
  Delete Bearer Command whose bearers all have a Delete Bearer Request in flight is now answered
  with a Delete Bearer Failure Indication, cause `#101` "Collision with network initiated request"
  (TS 29.274 §7.2.17.2). Before, it got no answer (#619 → PR #1170, PR #1182, PR #1264, PR #1276,
  PR #1284, PR #1290).
- smfd (PGW-C) codes EPS bearer rates in kbit/s on S5/S8 and holds them in bit/s, as N4 and N2 read
  them (TS 29.274 §8.15, §8.16). The Create Session Request's Bearer QoS and a Bearer Resource
  Command's Flow QoS on an existing bearer were stored unconverted, so their MBR/GBR reached the
  PGW-U QER and the EPS→5GS mapping 1000 times too low. The Create Session Response and the Update
  Bearer Request sent the stored bit/s values as kbit/s, so the values seen on the wire change. A
  rate is rounded up to whole kbit/s and capped at the 5-octet field (#1165 → PR #1221).
- smfd (PGW-C): a Create Session Request for the [IMSI, EBI, interface type] of an existing PDN
  connection deletes that connection first, at the PGW-U too, and frees its PDN address
  (TS 29.274 §7.2.1). If the EBI belongs to a dedicated bearer, only that bearer and its PGW-U rules
  are deleted. Before, every MME or SGW-C restart left one more PGW-U session and address for the
  same UE. A dedicated bearer whose rules this PGW-C did not install (one that came over N26) cannot
  be removed alone, so its whole PDN connection goes: a deviation from §7.2.1, which deletes only
  the bearer. An SGW-C whose Restart counter moves ahead has the PDN connections of its old
  incarnation deleted (TS 23.007 §18, §17.1A.1): those set up under another counter, and those set
  up with no Recovery IE no later than the last message that showed the old counter. One set up
  after that, of unknown incarnation, is kept, so a same-address restart does not delete the new
  incarnation's live connections. The deletions run in the background, 16 at a time, after the
  message that showed the restart is answered (`smf_s5s8_sgw_restart_pdn_deleted_total`,
  `smf_s5s8_sgw_restart_deletions_running`). The counter is read from the Recovery IE of a Create
  Session Request or an Echo. Create Session Requests are served one at a time per IMSI. A
  retransmitted Create Session Request is answered with the response already sent (TS 29.274 §7.6)
  and is not served again (#1194 → PR #1198).
- **mmed**
  - Network-initiated dedicated bearer activation toward the eNB and the UE (TS 23.401 §5.4.1; #641
    → PR #1216)
  - E-RAB bit rates above 10 Gbit/s go in the Rel-15 Extended E-RAB Bit Rate IEs
    (TS 36.413 §9.2.1.18; #1250 → PR #1251)
  - The Serving GW's Update Bearer Request modifies the dedicated bearer toward the eNB and the UE
    (TS 23.401 §5.4.2.1; #641 → PR #1265)
  - The UE's bearer resource allocation / modification goes to the SGW as a Bearer Resource Command
    (TS 23.401 §5.4.5; #1282 → PR #1292)
  - A local PCC rule in the EPC PGW-C config, so every attach activates a dedicated bearer (#1336 →
    PR #1337)
  - Stop telling the CBC a public warning was broadcast when nothing was sent (TS 29.168 §5.1.2.2;
    PR #167)
  - Accept a minimal PDN CONNECTIVITY REQUEST, and process a protected ATTACH REQUEST the network
    cannot verify (TS 24.301 §4.4.4.3; #481 → PR #485)
  - A PGW-initiated Delete Bearer Request for the last PDN detaches the UE, re-attach required
    (TS 23.401 §5.4.4.1; #688 → PR #693)
  - A restarted Serving GW detaches its UEs, re-attach required (TS 23.007 §18; #689 → PR #699)
  - A SERVICE REJECT is followed by an S1 UE Context Release (TS 23.401 §5.3.4.1; #702 → PR #704)
  - A lost S6a connection to the HSS is redialled every Tc (#708 → PR #709)
  - Path Switch and Handover Notify tell the SGW the target eNB's S1-U F-TEIDs
    (TS 23.401 §5.5.1.1.2; #730 → PR #781)
  - Network-detach collisions (TS 24.301 §5.5.2.3.5) and the CLR detach type/T3422
    (TS 24.301 §5.5.2.3.5; #732, #733 → PR #828)
  - Retransmitted N26 initial messages are answered from the response cache (#735 → PR #840)
  - UE-associated S1AP messages are resolved by the sending eNB and the UE S1AP ID pair
    (TS 36.413 §10.6; #731 → PR #847)
  - An unanswered E-RAB modification is confirmed failed; endpoints written only when accepted (#736
    → PR #852)
  - Never log authentication vectors, keys or SQNs (PR #861)
  - PGW-initiated partial bearer delete reaches the eNB and UE before it is answered
    (TS 23.401 §5.4.4.1; #734 → PR #863)
  - The UE-AMBR is the sum of the active APN-AMBRs up to the subscribed value (TS 23.401 §4.7.3;
    #811 → PR #869)
  - Remaining UE-associated S1AP pair checks, and reused eNB UE S1AP IDs (TS 36.413 §10.6; #846 →
    PR #880)
  - A Cancel Location is ignored only during a CLR-started detach; T3422 expiry without S1 completes
    an overtaken detach; N26 cache tests (TS 24.301 §5.5.2.3.4; PR #897)
  - Extended UE-AMBR above 10 Gbit/s, deferral during ICS or handover, and a failure metric
    (TS 36.413 §9.2.1.20; PR #916)
  - The N26 peer T3/N3 are capped, and the CLR guard is documented (PR #943)
  - No endpoint write for a dead association; §8.2.4.4 abnormal indications release the UE
    (TS 36.413 §8.2.4.4; PR #949)
  - A stale S11 Recovery is verified by an Echo Request; a peer that lost its counter is a restart
    (TS 23.007 §18; PR #955)
  - EPC idle mode -- S1 release with RAB, DDN paging (T3413 repeat, Failure Indication), SERVICE
    REQUEST ICS + MBR (TS 23.401 §5.3.5; #956 → PR #961)
  - Page an ECM-IDLE UE before a reactivation-requested bearer deactivation (TS 23.401 §5.4.4.1;
    #862 → PR #984)
  - The stale-Recovery probe is rate-limited per peer; an S1-U rollback restores the previous
    endpoint only while the tunnel still holds this request's write (PR #987)
  - A deferred UE-AMBR change is dropped on ECM-IDLE and on ICS failure (PR #988)
  - An unprotected TAU does not answer a deactivation paging; every Modify Bearer write advances the
    tunnel generation (PR #1000)
  - An S1 release in progress takes no UE-AMBR modification (TS 23.401 §5.3.5; PR #1005)
  - Indexed MBR confirm, bounded release-page cycles, cause literals from the shared table (#1023 →
    PR #1049)
  - Export the TAC counter, and retire the value-only eNB lookup (#741 → PR #1057)
  - A capped DDN is answered "Unable to page UE", a rejected GTPv1 request is "System failure", and
    an orphan UE is removed (TS 29.274 §7.2.11.2; PR #1063)
  - An eNB's PWS RESTART INDICATION is dispatched and its warnings re-sent (TS 36.413 §8.13.3; #1068
    → PR #1069)
  - An eNB's PWS FAILURE INDICATION is dispatched, validated, counted and logged (TS 36.413 §8.12.4;
    PR #1076)
  - A PWS FAILURE INDICATION is acted on per TS 23.041, its cell list logged at debug (TS 23.041;
    PR #1077)
  - UE-initiated detach and re-attach delete the PDN connections at the gateways
    (TS 23.401 §5.3.8.2.1; #1103 → PR #1106)
  - A test-local context no longer purges the deferred UE-AMBR index (#1096, #1109 → PR #1119)
  - Stop-gap: a Create Bearer Request is refused "Service not supported", not dropped
    (TS 29.274 §7.2.4; #641 → PR #1153)
  - A TAU REQUEST's EPS bearer context status deactivates the bearers the UE reports inactive
    (TS 24.301 §5.5.3.2.4; #993 → PR #1166)
  - A local S1 release of a connected UE sends Release Access Bearers (TS 36.413 §10.6; #891 →
    PR #1167)
  - IPv6 and dual-stack S1-U eNB endpoints reach the Serving GW (TS 29.274 §8.22; #948 → PR #1169)
  - The TAU REQUEST parser reads the UE network capability at 0x58 and skips TV IEs by their fixed
    lengths (#1172 → PR #1177)
  - A dual-stack SGW S1-U endpoint goes to the eNB as a 160-bit Transport Layer Address
    (TS 36.413 §9.2.2.1; #1175 → PR #1184)
  - E-RAB ARP pre-emption flags follow TS 36.413 coding, not GTP's (TS 36.413; #1180 → PR #1186)
  - The APN-AMBR IE is coded in kbit/s from the session's bit/s, per TS 24.301 §9.9.4.2
    (TS 24.301 §9.9.4.2; #1181 → PR #1187)
  - An E-RAB GBR bit rate past 10 Gbit/s is sent as 10 Gbit/s (TS 36.413 §9.2.1.19; #1204 →
    PR #1207)
  - A late ACCEPT is deactivated; an activation is paused and re-attempted across a handover, and
    ends with its PDN connection (TS 24.301 §7.3.2 g); #641 → PR #1245)
  - An accepted TAU REQUEST no longer deadlocks the UE pool; the TAU ACCEPT goes out
    (TS 24.301 §5.5.3.2.6 c); #1249 → PR #1254)
  - The NAS Access Point Name IE is TS 23.003 labels (TS 23.003; #1350 → PR #1352)
  - The APN encoder refuses an invalid APN, the EKS verify loop fails closed, and smfd's durable
    state is documented (TS 23.003 §9.1; PR #1356)
  - An APN the NAS IE cannot carry rejects the attach with ESM `#27`, not an empty APN
    (TS 24.301 §6.5.1.4; PR #1361)
  - A completed detach marks the S1 release before the UE context goes (#1911 → PR #1951)
  - Tests:
    - A re-attach's AUTHENTICATION RESPONSE protected with a context the network dropped (#488 →
      PR #490)
    - Pin every S1AP IE criticality to the TS 36.413 object sets (TS 36.413; #737 → PR #855)
    - N26 socket test waits for the procedure; per-process config temp files (#934 → PR #942)
    - A UE context release in progress takes no UE-AMBR modification (PR #1045)
    - The path-switch failure tests wait for the detach, not for the DSR (TS 23.401 §5.3.8.3; #954 →
      PR #1133)
- **sgwcd**
  - The Session Establishment's Node ID and CP F-SEID name the configured node IP (#703 → PR #705)
  - Modify Bearer switches every bearer context, answers each, and waits for the SGW-U (#766, #838 →
    PR #839)
  - Roll back the DL endpoint on an SGW-U refusal, and hold parked EBIs (PR #937)
  - A per-tunnel generation guards the MBR rollback (PR #991)
  - Relay the MME's Delete Session Request to the PGW over S5/S8 (TS 29.274 §7.2.9.1; #1025 →
    PR #1032)
  - PFCPSMReq-Flags DROBU is bit 1; sgwud honours DROBU and SNDEM (TS 29.244 §8.2.31; #1041 →
    PR #1042)
  - Abandoned PGW sessions deleted, failed restorations counted, SGW-U-initiated association,
    release decided before the MBR answer (TS 29.244 §6.2.6.2.1; #1010 → PR #1052)
  - A colliding Create Session Request deletes the old PDN connection on the SGW-U
    (TS 29.274 §7.2.1; PR #1121)
  - An SGW-U-initiated association is recorded before the Association Setup Response
    (TS 29.244 §6.2.6.2.1; #1126 → PR #1128)
  - The MME's Update/Delete Bearer Response is relayed to the PGW (TS 23.401 §5.4.2.1; #607, #710 →
    PR #1146)
  - An IPv6-only S1-U eNodeB F-TEID gives the downlink FAR an IPv6 outer header (TS 29.274 §8.22;
    #936 → PR #1148)
  - The MME's Change Notification Request is relayed to the PGW, and the answer back
    (TS 23.401 §5.9.2; #614 → PR #1161)
  - An IPv6-only PGW-U S5/S8-U F-TEID gives the uplink FAR an IPv6 outer header (TS 29.274 §8.22;
    #1156 → PR #1183)
  - The PGW's Create Bearer Request sets up the dedicated bearer at the SGW-U and on both legs
    (TS 23.401 §5.4.1; #607 → PR #1189)
  - A Create Session the PGW never answers is answered Remote peer not responding and removed
    (TS 29.274 §8.4; #1152 → PR #1190)
  - The S11 Create Session Response carries the S5/S8-U PGW F-TEID at instance 2 (#1132 → PR #1193)
  - A PGW restart or S5/S8 path failure deletes the PDN connections anchored at it
    (TS 23.007 §16.1A.2; #1137 → PR #1195)
  - The abandoned-Create list is capped, evicting the oldest (#1152 → PR #1218)
  - Recovery IE on first contact with a peer; no foreign Recovery relayed (TS 29.274 §7.2.0; #1220 →
    PR #1223)
  - PGW restart/path-failure cleanup matches a PGW's IPv6 S5/S8-C address (TS 23.007 §16.1A.2; #1208
    → PR #1233)
  - Recovery is carried until the peer answers a request; responses with an optional Recovery are
    handled (TS 29.274 §7.2.0; PR #1248)
  - A PGW address is kept without a PAA, and IPv4-mapped peers match (TS 23.007 §16.1A.2; PR #1258)
  - Recovery after a peer restart; refused EBIs held; per-type T3, not N3 (TS 29.274 §7.2.0;
    PR #1263)
  - A Create Bearer Request during the session's Sxa establishment is held until it completes
    (TS 23.401 §5.4.1; #1283 → PR #1285)
  - The DDN send path no longer reverts the MME's Data Notification Delay (TS 29.274 §7.2.11.2;
    #2288 → PR #2290)
  - Tests:
    - A Node Report in spec bytes (Remote GTP-U Peer V4 = bit 2) releases the S1-U toward its IPv4
      peer (TS 29.244 §7.4.5.1; PR #1065)
    - The V6 case of a spec-bytes Node Report releases the S1-U toward its IPv6 peer (PR #1066)
    - The refusal-vs-later-write test waits on the SGW-U, not on arrival order (#1111 → PR #1122)
    - The CSR retransmission test waits for the response to complete the transaction
      (TS 29.274 §7.6; #909 → PR #1141)
    - The stand-in SGW-U counts distinct PFCP requests, not retransmissions (TS 29.244 §7.6; #1158 →
      PR #1160)
    - The association-lost test waits for the UE removal, not just the PGW's delete (#1197 →
      PR #1199)
    - DSR relay test asserts one PGW sequence number, not an exact retransmission count (#1209,
      #1219 → PR #1212)
    - PGW-cleanup tests wait for the local removal, not the DBR's arrival (#1213 → PR #1215)
    - The MME-silent CBR undo test waits for the SGW-U's removal (TS 29.274 §8.4; #1224 → PR #1231)
    - The N3-exhausted CSR test waits for the removal; three siblings wait for their own SGW-U
      records (#1272 → PR #1281)
- **sgwud**
  - Start at the configured log level, not env_logger's error-only default (PR #502)
  - An Establishment is matched to a session by the CP F-SEID, not the CP SEID (TS 29.244 §5.6.1;
    #700 → PR #701)
  - MBR token buckets go with their session and QER (#773 → PR #795)
  - GTP-U path-table leak, stranded BUFF packet, node-id window (TS 23.007 §20.3.1; #823 → PR #831)
  - A rejected Session Establishment removes the session it created (#836 → PR #875)
  - Answer a retransmitted PFCP request from a response cache (TS 29.244 §6.4; #905 → PR #908)
  - NOCP set means notify -- BUFF|NOCP reports the first buffered downlink packet
    (TS 29.244 §8.2.26; #972 → PR #973)
  - SNDEM sends End Markers only when the Update FAR switches the tunnel (TS 29.244 §8.2.31;
    PR #1054)
  - Tests:
    - Every test that writes the GTP-U path table holds its lock (#827 → PR #841)
    - Pin the BUFF->FORW flush wiring (#866 → PR #871)
    - Update FAR leaving BUFF, end to end over Sxa (#914 → PR #917)
    - A restart flushes pinned entries, in-flight requests count against the cap, and unhandled
      types are not cached (PR #1044)
    - A test's GTP-U server closes when the test ends (#1135 → PR #1136)
- **hssd**
  - A busy answer spends no attempt and is age-capped; REOPEN timing pinned (PR #967)
  - S6a requests resent by the sweep or on reconnect carry the Diameter T flag (#1021 → PR #1149)
  - Tests:
    - Tests that set the SWx init flag hold one lock (#2259 → PR #2262)
- **pcrfd**
  - Open the subscriber store at startup, so a CCA-I carries the provisioned policy (#1459 →
    PR #1539)
  - Fail store reads fast for 3 s after an outage read (TS 29.212 §4.5.1; #1553 → PR #1589)
  - A freeDiameter directive whose value does not parse is warned about (#1536 → PR #1647)
  - pcrf.md describes the parsed pcrf.diameter and pcrf.freeDiameter (#1536 → PR #1622)
- **diameter**
  - Device-Watchdog on the Diameter session; a silent HSS is redialled (RFC 6733 §5.5) (#729 →
    PR #816)
  - REOPEN uses NumDWA and Throwaway; a Tw parse warning (PR #899)

#### Paging and Service Request
- Page CM-IDLE UEs and let the Service Request answer the page (PR #516); deliver the paged N1 and
  re-activate uplink sessions (PR #521); network-triggered service and idle-mode user-plane
  resumption end to end (PR #550); a page after a Service Request from CM-IDLE reaches the UE
  (PR #652).
- Service Request from CM-CONNECTED re-activates the user plane (PR #683), with the Service Accept
  in the PDU Session Resource Setup Request (PR #685); N1N2MessageTransfer and Resource Release to a
  CM-CONNECTED UE (PR #671); an integrity-protected Registration Request from CM-IDLE (PR #650).
- NAS fixes behind these flows: Service Request ngKSI/service-type half-octet order (PR #553), TV
  IEs and the ESR M-TMSI (PR #639), fixed-layout IEs within their length (PR #631), every decoder
  returns `Err` on short input (PR #612).

#### EPS↔5GS interworking (N26)
- Non-N26 seam (PR #345), EBI assignment over Namf and Mapped EPS bearer contexts (PR #290,
  PR #297).
- Idle-mode 5GS→EPS context transfer (PR #409), connected-mode Forward Relocation (PR #416).
- EPS→5GS handover with this AMF as target (PR #474), the PGW-C+SMF side (PR #477), 5GS→EPS Handover
  Command with the F-Container type (PR #483), ueEpsPdnConnection consumed on CreateSMContext
  (PR #419).
- mmed as EPS→5GS source (PR #598), data-forwarding tunnels and every EPS bearer as a QoS flow
  (PR #621), Relocation Cancel (PR #624), N26/S10 transactions close (PR #632).

#### RACS (TS 23.501 §5.4.4.1a)
- New NF `nextgcore-ucmfd` with Nucmf_UECapabilityManagement and Nucmf_Provisioning (PR #569);
  TS 36.331/38.331 transcoding, paging derivation and delete notification (PR #603).
- amfd: Nucmf client, NGAP UE Radio Capability ID mapping and info indication, IE 264, NAS ID
  (PR #578).

#### 5GC control plane
- amfd: gNB-initiated NGAP dispatch arms (PR #120, PR #222), N2/Xn mobility control plane (PR #333)
  and the {NH, NCC} chain (PR #213), the unwired 5GMM procedures (PR #354), one authoritative UE
  store (PR #374) and one AmfContext (PR #371), UE context retrieval from the old AMF (PR #390),
  unauthenticated emergency registration under operator policy (PR #389), PWS (PR #401, PR #405),
  Namf producer surface and event fire points (PR #398, PR #402, PR #407, PR #410), UDM dereg-notify
  handling (PR #605, PR #626), AM policy termination on every deregistration (PR #640), one UE id
  space (PR #644), several lock-order and deadlock fixes (PR #604, PR #638, PR #646, PR #647).
- amfd **refuses to start** in two cases:
  - a `plmn_support` entry with no usable S-NSSAI (none, or only `sst: 0`; TS 38.413 §9.3.1.17);
  - a `plmn_support` or `guami` list that resolves to nothing (TS 38.413 §9.2.6.2).

  Check configs before upgrading (PR #1060, PR #1070).
- smfd: UE-initiated 5GSM procedures (PR #224), SM context registration/404s/N2 handover/DDN paging
  (PR #283), UDM interaction and event exposure (PR #292, PR #298), durable PFCP/binding/IP-pool
  store (PR #279), URR quotas over N4 (PR #376), dual connectivity and Notify-released sessions
  (PR #633), UPF restart releases with reactivation (PR #672), graceful restart keeps the PFCP
  association (PR #678), `UPF_PFCP_ADDR` accepts a hostname (PR #665), subscribed default DNN
  (PR #265, PR #364).
- udmd/udrd/pcfd/nrfd/nssfd/bsfd/nsacfd conformance passes (PR #219, PR #220, PR #227, PR #228,
  PR #229, PR #230, PR #231, PR #232, PR #237, PR #238, PR #239, PR #240, PR #241, PR #243, PR #253,
  PR #263, PR #311, PR #339, PR #350, PR #377); RFC 3339 migration onto `nextgcore_sbi::datetime`
  (PR #246, PR #247, PR #248, PR #249, PR #250).
- Other NFs: nefd (PR #33, PR #199, PR #268), easdfd (PR #35, PR #277, PR #288), tsctsf (PR #37,
  PR #285, PR #322), lmfd (PR #278, PR #324, PR #358, PR #559), eesd (PR #270, PR #274, PR #323),
  dccfd (PR #275), mbsmfd (PR #294, PR #300, PR #309, PR #379), nwdafd (PR #169, PR #170, PR #173,
  PR #174, PR #176, PR #177, PR #198), seppd (PR #202, PR #271), scpd (PR #152, PR #255, PR #256,
  PR #257, PR #258, PR #260).
- **amfd**
  - amfd records when it learnt a UE's location (NextgCoreLab/nextgsim#488 → PR #1422). Every User
    Location Information the RAN reports (InitialUEMessage, Uplink NAS Transport, Handover Notify,
    Path Switch) stamps `ue_location_timestamp`, so on the default path
    `NrLocation.ueLocationTimestamp` (TS 29.571 §5.4.4.9) appears in LOCATION_REPORT and
    ProvideLocationInfo, ProvideLocationInfo reports `locationAge`, and Namf_MT domain selection
    info reports `lastActTime` for a connected UE. All three are optional fields, omitted while the
    time is unknown. The UE context store persists the stamp (`location_timestamp`, defaulted, so
    older records still load); a corrupt or implausible stamp is treated as unknown.
  - amfd refuses to start on a config it cannot serve NG Setup with. It used to start an AMF that
    failed every NG Setup. The cases:
    - a `plmn_support` entry with no usable S-NSSAI, meaning none configured or every one `sst: 0`.
      The Slice Support List must hold at least one slice (TS 38.413 §9.3.1.17);
    - a `plmn_support` or `guami` list that resolves to nothing: empty, or no entry with a usable
      PLMN ID. The NG Setup Response's PLMN Support List and Served GUAMI List are SIZE(1..)
      (TS 38.413 §9.2.6.2).

    The error names the file, and the PLMN as MCC/MNC. A refused config applies nothing. These are
    the exceptions to lenient config loading (PR #1060, PR #1070).
  - amfd: a `guami`, `tai`, `plmn_support`, `integrity_order` or `ciphering_order` list in the
    config replaces the AMF's list instead of being appended to it (PR #1070).
  - Pin nextgsim 6b97b4b and drop the NextgCoreLab/nextgsim#218 iE-Extensions guards
    (TS 38.413 §10.3.4.2; #417, NextgCoreLab/nextgsim#218 → PR #454)
  - Pin nextgsim aa3dc2b, so short Transport Layer Addresses agree (#417 → PR #471)
  - Pin nextgsim f545a28, and keep QFI and BitRate inside what the specs define (TS 23.501 §5.7.1.1;
    #417 → PR #501)
  - Pin nextgsim f2d8a59, so short AMF and RAN node names agree (#417 → PR #511)
  - Registered UE contexts survive an AMF restart (same-AMF restoration) (TS 23.501 §5.21.2.3; #686
    → PR #1176)
  - Another AMF of the AMF Set takes over the UE of a failed AMF (TS 23.501 §5.21.2.3; #686 →
    PR #1185)
  - UE context store wiring (Helm/EKS/Docker), real-binary AMF restart proof, DL COUNT margin 127
    (#686 → PR #1201)
  - Store Recommended RAN Nodes for Paging; paging.strategy recommended-first (TS 38.413 §8.3.3.2,
    TS 23.502 §4.2.3.3; #1442 → PR #1448)
  - Derive T3512 from config instead of hardcoding it (TS 24.008 §10.5.7.4; PR #133)
  - Read the amf.time timer keys the shipped configs declare (PR #145)
  - Convey the real subscriber and serving network on N11 SmContextCreate (#73 → PR #203)
  - Decode the full PEI and refuse a SUPI derived from a protected SUCI (TS 24.501 §9.11.3.4; #73 →
    PR #206)
  - Retrieve the GPSI from am-data and convey it on N11 (#205 → PR #261)
  - NIA0 emergency-only, TUAK, key zeroization, SNPN SN name (TS 33.501 §6.7.2; #115 → PR #331)
  - A refusal whose NAS reject cannot be sent must still release the UE (#359 → PR #362)
  - The unhandled-procedure Error Indication carries the UE's NGAP IDs (TS 38.413 §9.2.7.1; #447 →
    PR #452)
  - Dispatch UE Context Release Request on procedure 42, not 41 (#451 → PR #453)
  - An initial Registration on a connection with no NAS context gets one (TS 24.501 §5.5.1.2; #675 →
    PR #676)
  - Deliver N1N2 PDU_RES_SETUP_REQ / PDU_RES_MOD_REQ; page when idle; re-check CM-IDLE at drain
    (TS 29.518 §5.2.2.3.1; #757 → PR #778)
  - A source-leg Release Complete after a handover leaves the UE connected (TS 38.413 §9.2.2.6; #738
    → PR #782)
  - Relay the RAN status to the target under the target's RAN UE NGAP ID (TS 38.413 §8.4.2.2; #740 →
    PR #787)
  - UECM registration under the pinnable nfInstanceId; ignore dereg-notify for a registration no
    longer held (TS 29.503 §5.3.2.2.2; #753 → PR #789)
  - Prune per-session state when a UE or PDU session goes away (TS 23.502 §4.2.2.3; #756 → PR #799)
  - An abandoned handover preparation leaves no session transfer behind (TS 23.502 §4.9.1.3.3; #742
    → PR #800)
  - Error Indication, not a fresh NAS context, for an unallocated AMF UE NGAP ID (TS 38.413 §10.6;
    #758 → PR #808)
  - An unusable Release Complete never supervises a CONNECTED UE (TS 38.413 §10.3.4.2; #802 →
    PR #815)
  - mobility/periodic Registration honours PDU session status and Uplink data status
    (TS 24.501 §5.5.1.3.4; #759 → PR #826)
  - A Path Switch Request with a duplicated PDU Session ID is failed (TS 38.413 §8.4.4.4; #745 →
    PR #830)
  - The Handover Request carries each PDU session's own S-NSSAI (TS 38.413 §9.2.3.4; #743 → PR #833)
  - A Handover Required for an unsupported type or target gets a Preparation Failure
    (TS 38.413 §8.4.1.3; #744 → PR #844)
  - NG Reset moves its registered UEs to CM-IDLE with the user plane deactivated
    (TS 38.413 §8.7.4.2.1; #754 → PR #848)
  - The N26 server answers retransmitted requests from its response cache (TS 29.274 §7.6; #755 →
    PR #851)
  - N26 Target Identification per TS 29.274 §8.51 (TS 29.274 §8.51; #741, #882 → PR #858)
  - UE-associated NGAP on its own SCTP stream (TS 38.412 §7; #813 → PR #870)
  - A PDU session establishment while no SMF is reachable is retried, then answered 5GMM `#90`
    (TS 23.502 §4.3.2.2.1; #796 → PR #877)
  - A RACS Configuration Update Command never replaces the pending NAS retransmission
    (TS 24.501 §5.4.4.6; #746 → PR #893)
  - A session with no S-NSSAI is never handed over as SST 0 (TS 23.501 §5.15.2.2; #743 → PR #920)
  - Bounded RACS retired-ID set; Mapping Request UCMF lookups off the NGAP task
    (TS 38.413 §8.14.3.3; #747 → PR #925)
  - An initial registration of a genuine UE releases the subscriber's earlier sessions
    (TS 24.501 §5.5.1.2.8 f); #774 → PR #926)
  - An unusable Release Complete arms no UE (TS 24.501 §5.3.7; #921 → PR #929)
  - NRF NF status subscriptions for the cached peer types, renewed; the callback only evicts
    (TS 29.510 §5.2.2.5; #668 → PR #940)
  - A discovered LMF is kept, so AMF→LMF positioning works through the NRF (TS 29.510 §6.2.3.2.3.1;
    #938 → PR #977)
  - N2 handover goes through the SMF both ways (TS 23.502 §4.9.1.3.2; #804, #964 → PR #978)
  - N2 handover legs: Notify only from the target, intra-gNB source, step 6a timer
    (TS 38.413 §8.4.3; #803, #805, #806 → PR #986)
  - EPS→5GS execution sends the FRCN before any SMF COMPLETED (TS 23.502 §4.11.1.2.2.3; #945 →
    PR #996)
  - An SMF's PREPARED without an EPS Bearer Setup List moves no bearer (TS 23.502 §4.11.1.2.2.2;
    #946 → PR #1002)
  - One UE-association gate for UE-associated NGAP (TS 38.413 §10.6; #739 → PR #1009)
  - An undecodable NGAP message is answered with Error Indication (TS 38.413 §10.2; #999 → PR #1012)
  - Re-read the outbound stream count of a new or restarted association (PR #1027)
  - Handover refusal cleanup and cause precedence (TS 38.413 §10.3.4.2; #744 → PR #1043)
  - RACS re-assigns a retired UE radio capability ID, and honours TAC-keyed deletions
    (TS 23.501 §5.4.4.1; #748 → PR #1046)
  - An NG Setup, an SCTP restart or an association loss resets the gNB's UE connections
    (TS 38.413 §8.7.1.1; #1039 → PR #1048)
  - The PREPARED wait counts against TNGRELOCprep; a failed Completed is retried once; PREPARED is
    written back (TS 38.413 §8.4.1.2; PR #1062)
  - The UP-active flag ends where the user plane does (PR #1067)
  - Abort paths release the UE's PDU sessions at the SMF before forgetting it (TS 23.502 §4.2.2.3.2;
    #845 → PR #1078)
  - An N1N2 transfer while the UE is already being paged is refused 409, not overwriting the first
    (TS 23.502 §4.2.3.3; #749 → PR #1079)
  - The first CreateSMContext and a UE-requested release run off the NGAP task (#922 → PR #1081)
  - A registration update from CM-IDLE with no follow-on request releases the connection once
    complete (TS 24.501 §5.3.1.3 b); #653 → PR #1084)
  - The remaining NGAP-handler N11 calls run off the NGAP task (TS 23.502 §4.3.3.2; #922 → PR #1086)
  - An N1N2 retry after a paging conflict stops once the session is released, and honours the full
    retryAfter (TS 29.518 §5.2.2.3.1; PR #1088)
  - Namf readers take the UE's CM state from the live NGAP record; a CM-IDLE UE's positioning
    transfer pages it (#1087 → PR #1089)
  - A replaced association is dropped at every layer and shut down (TS 38.413 §8.7.1.1; PR #1093)
  - A registration update's ICS records its sessions, and the registration answers the page
    (TS 24.501 §5.6.2.2.1; #1102 → PR #1105)
  - Re-select on NF_FAILOVER/503; 5GSM cause `#26` carries a back-off timer (TS 24.501 §6.4.1.4.3;
    #1101 → PR #1107)
  - An initial request for a PSI the AMF holds releases that session first (TS 24.501 §5.4.5.2.5 a)
    12)) (TS 24.501 §5.4.5.2.5 a); #1036 → PR #1118)
  - A UE Context Release Command with no usable Release Complete is completed locally
    (TS 38.413 §10.3.4.2; #923 → PR #1120)
  - A UE Context Release Complete aborts the UE's running NAS procedure (#885 → PR #1124)
  - LMF selection by served area, priority and capacity (TS 23.273 §5.1; #997 → PR #1127)
  - An off-task SBI answer ends the NGAP poll's receive wait (#981 → PR #1129)
  - The last NGAP-handler N11 calls run off the NGAP task (TS 23.502 §4.3.4.2; #922 → PR #1138)
  - A UE radio capability ID counts as delivered only on its REGISTRATION or CONFIGURATION UPDATE
    COMPLETE (TS 24.501 §5.4.4.6 c); #889 → PR #1139)
  - A Handover Cancel during a 5GS→EPS preparation sends the target MME a Relocation Cancel Request
    (TS 23.502 §4.11.1.2.3; #963 → PR #1143)
  - A handover's gNB target matches PLMN, gNB ID and its bit length (TS 38.413 §9.3.1.6; #1140 →
    PR #1155)
  - Namf_Location CancelLocation reaches the LMF holding the location request (TS 23.273 §6.3.3;
    #1157 → PR #1159)
  - An SMF's Handover Preparation Unsuccessful Transfer reaches the source (TS 29.502 §5.2.2.3.4.2;
    #1171 → PR #1196)
  - SHUTDOWN on stop, ABORT for out-of-the-blue packets (RFC 9260 §9.2, §8.4) (#1142 → PR #1234)
  - An AMF Set takeover re-points the UDM SDM subscription and the PCF policy associations
    (TS 23.501 §5.21.2.3; #1210 → PR #1237)
  - AM/UE policy notifications follow TS 29.507 / 29.525 (TS 29.507; #1247 → PR #1257)
  - A policy termination for an association the UE does not hold is refused (#1247 → PR #1260)
  - A PWS Restart Indication is forwarded to every CBC (TS 23.527 §7.3; #686 → PR #1266)
  - An N26 preparation's guard removes only its own in-progress record (TS 23.502 §4.11.1.2.2.3;
    #1274 → PR #1289)
  - The YAML listen addresses are honoured, the command line overriding them (#1311 → PR #1313)
  - A restart restore re-points the UE's UDM, SMFs and PCF at the new process (TS 23.501 §5.21.2.3;
    #1329 → PR #1330)
  - SmContextCreateData carries servingNfId (#1331 → PR #1335)
  - Peer-update retries scoped, no key or permit held across backoff, bounded restore (#1329 →
    PR #1344)
  - Log a delivered Namf_EventExposure notify at INFO (TS 29.518 §5.3.2.4; #1433 → PR #1435)
  - Relay PDU SESSION MODIFICATION COMPLETE (0xCC) and COMMAND REJECT (0xCD) to the SMF
    (TS 23.502 §4.3.3.2; #1465 → PR #1470)
  - Nwdaf-mobility reaches the NWDAF: keep discovered NWDAF profiles; ask for a pure prediction
    (TS 23.501 §6.3.13; #1504 → PR #1507)
  - Statistics are not a prediction; restore the SBI globals the #1504 test changed (#1504, #1508 →
    PR #1544)
  - Relay the UE's other 5GSM messages to the SMF, and answer them (TS 24.501 §5.4.5.2.3 a); #1471 →
    PR #1548)
  - LOCATION_REPORT at Registration and Service Request goes through locationFilterList (#1424 →
    PR #1550)
  - A Path Switch fires PRESENCE_IN_AOI_REPORT and UES_IN_AREA_REPORT (TS 29.518 §6.2; #1420 →
    PR #1551)
  - A CM-IDLE drop is tested, and log continuations fixed (#1471 → PR #1569)
  - The UE-requested modification's fallback reject is MODIFICATION REJECT (0xCA), not COMPLETE
    (0xCC) (#1546 → PR #1591)
  - A registration update fires PRESENCE_IN_AOI_REPORT and UES_IN_AREA_REPORT (TS 29.518 §6.2; #1549
    → PR #1594)
  - Admit the UDM's token-less dereg-notify on an OAuth2-required listener by its verified mTLS
    identity (#1522 → PR #1601)
  - Serialise the paging-strategy tests with the tests that queue a page (#1588 → PR #1619)
  - A UE-requested modification the SMF refuses gets the SMF's own MODIFICATION REJECT
    (TS 29.502 §5.2.2.3.1; #1590 → PR #1623)
  - A registration update from CM-IDLE fires CONNECTIVITY_STATE_REPORT and REACHABILITY_REPORT
    (TS 29.518 §6.2; #1593 → PR #1624)
  - Tokened callback URIs admitted without a bearer on OAuth2 listeners (TS 33.501 §13.4.1; #1518 →
    PR #1625)
  - Remove the tests' any-UE event subscriptions when they end (#1614, #1638 → PR #1626)
  - Forward a UE's PDU SESSION RELEASE REQUEST to the SMF and relay its answer (TS 23.502 §4.3.4.2;
    #1637 → PR #1643)
  - Refuse an N1 over 65,535 octets instead of truncating it, and cap SMF response bodies
    (TS 24.501 §9.11.3.39; #1636 → PR #1670)
  - Cap every peer client's answer bodies, and refuse an over-long N1 before it is answered (#1674 →
    PR #1683)
  - REACHABILITY_REPORT follows the subscription's reachabilityFilter (#1641 → PR #1687)
  - A deregistration stops the UE's paging at once and notifies the requester (TS 24.501 §5.6.2.2.1;
    #1650 → PR #1689)
  - An inter-AMF arrival reports CONNECTED once, and a release before that report reports no IDLE
    (TS 23.502 §4.2.2.2.2; #1645 → PR #1695)
  - A DEREGISTRATION REQUEST from 5GMM-IDLE deregisters the UE (TS 24.501 §5.5.2.2.1; #1691 →
    PR #1703)
  - A successful initial registration stops the page it answered (TS 29.518 §5.2.2.3.2; #1698 →
    PR #1708)
  - An N1N2 504 sends no failure notification; a skipped N1 is a 200 (#1704 → PR #1720)
  - The CM-IDLE report fires with the mobile reachable timer disabled (TS 29.518 §6.2; #1701 →
    PR #1722)
  - A 5G-TMSI is unique within the AMF, through a registry with a grace release (TS 23.003 §2.10.1;
    #1692 → PR #1723)
  - An EPS->5GS arrival is registered, so its mobility update gets no second Initial Context Setup
    (TS 33.501 §8.4.2; #1700 → PR #1725)
  - An inter-AMF registration takes over the transferred event subscriptions (TS 29.518 §6.1.6.2.25;
    #1699 → PR #1726)
  - An initial registration's Accept reports LOCATION_REPORT again (#1716 → PR #1730)
  - An EPS->5GS handover marks its sessions up, so a registration update does not set them up again
    (TS 24.501 §5.5.1.3.2; #1728 → PR #1744)
  - A pre-#1518 context moves to tokened callbacks once each peer accepts the re-issued URI
    (TS 29.507 §4.2.3.1; #1518, #1642 → PR #1756)
  - A LOCATION_REPORT subscription is first told where the UE is (TS 29.518 §5.3.2.2.2; #1737 →
    PR #1759)
  - The UDM's SDM data change notification is served on a tokened callbackReference and applied
    (#1748 → PR #1764)
  - An inter-AMF registration commits the context transfer once the UE is authenticated
    (TS 23.502 §4.2.2.2.2; #1731 → PR #1765)
  - The UEContextTransfer answer carries the UE's event subscriptions (TS 29.518 §6.1.6.2.25; #1727
    → PR #1770)
  - An SBI callback while authentication waits on the AUSF is applied, not refused (#1774 →
    PR #1789)
  - RegistrationStatusUpdates to one old AMF are sent in order, latest wins (TS 23.502 §4.2.2.2.2;
    #1769 → PR #1804)
  - A LOCATION_REPORT for a CM-IDLE UE pages it first; ONE_TIME is told once (TS 29.518 §5.3.2.2.2;
    #1760 → PR #1810)
  - A ContextDelete releases only the broadcast context it names (#1818 → PR #1830)
  - A PERIODIC LOCATION_REPORT is reported on its repPeriod (TS 29.518 §5.3.2.2.2; #1819 → PR #1833)
  - A UE-AMBR change for a CM-CONNECTED UE is sent to NG-RAN in a UE Context Modification
    (TS 23.502 §4.5.1; #1776 → PR #1846)
  - A timed-out RegistrationStatusUpdate cannot be the last one applied (TS 29.518 §5.2.2.2.2; #1820
    → PR #1847)
  - Racing transfer pages never overwrite each other; a joined LMF is told the page failed
    (TS 23.502 §4.2.3.3; #1837 → PR #1850)
  - Namf_MBSBroadcast drives NGAP Broadcast Session Setup / Release (TS 23.247 §7.3; #1796 →
    PR #1853)
  - MaxReports is honoured, and PERIODIC covers every event with a state (#1832 → PR #1882)
  - MbsContextRef is unique across restarts, and broadcast contexts are bounded (#1856 → PR #1888)
  - The status lane's unsettled window outlives the lane, and 502-504 are not answers
    (TS 29.500 §6.10; #1857 → PR #1893)
  - The two #1818 tests take MBS_CONTEXT_LOCK, so main is green again (#1818, #1880 → PR #1894)
  - An SM transfer takes over a positioning-only page; LMF transfers sharing one callback URI are
    each told (TS 23.502 §4.2.3.3; #1858 → PR #1895)
  - Count a UE out at the NSACF on deregistration, removal and a denied registration, with a
    reconciler (TS 23.502 §4.2.11.2; #1876 → PR #1940)
  - NSAC rejects only the denied S-NSSAI, the registration goes on with the others
    (TS 23.502 §4.2.11.2; #1942 → PR #1995)
  - An NG Reset that supersedes waiting SMF activations closes their join (#1924 → PR #2001)
  - An NSAC INCREASE's wait covers the DECREASE, and a late DECREASE is re-counted (#1945 →
    PR #2002)
  - The NSAC Rejected NSSAI is reported once; degrade-open policy documented (TS 23.502 §4.2.11.2;
    #1999 → PR #2017)
  - A deregistration during the NSAC re-count is counted out after it; the DECREASE bound covers the
    token fetch (TS 23.502 §4.2.11.2; #2005 → PR #2034)
  - An unauthenticated emergency registration gets its Accept: the ICS names the emergency S-NSSAI
    (TS 23.501 §5.16.4.1; #2033 → PR #2037)
  - Clear rejected_nssai at registration start, tested on the NSAC-less path (#2022 → PR #2040)
  - The NSAC admitting slot is held by a guard, counted, and parks what it owes (#2036 → PR #2046)
  - A UE registered for emergency services gets emergency PDU sessions only (TS 24.501 §3.1; #2041 →
    PR #2051)
  - An "existing emergency PDU session" request goes to its emergency session's SMF
    (TS 24.501 §5.4.5.2.5 a); #2058, #2071 → PR #2072)
  - Refuse a numeric or malformed MCC/MNC instead of padding it (TS 23.003 §2.2; #2115 → PR #2127)
  - Route uplink LPP by its Additional information, not the last LMF (TS 24.501 §5.4.5.3.2; #2256 →
    PR #2261)
  - The CM-CONNECTED Service Accept's PDU session status is parsed, the AMF's own, and present when
    TS 24.501 says (TS 24.501; #2298 → PR #2299)
  - Follow a session's SMF instance and release a session its SMF lost (TS 23.502 §4.3.2.2.1; #2309
    → PR #2311)
  - Decode the gNB's own encoded PDU Session Resource Notify, not our own builder's
    (NextgCoreLab/nextgsim#98 → PR #357)
  - The emergency context is keyed by the full AMF UE NGAP ID, not a truncated u32
    (TS 38.413 §9.3.3.1; #353 → PR #355)
  - Release the emergency context when the UE goes away (#356 → PR #360)
  - NGAP domain values move into amfd; nextgcore-ngap leaves amfd, smfd and mmed (#417 → PR #2248)
  - The UE_MOBILITY query carries endTs only (TS 29.520 §4.3.2.2.2; #1511 → PR #1545)
  - Tests:
    - Handler-level tests for the connected Service Request user plane and Accept-in-Setup
      (TS 23.502 §4.2.3.2; #760 → PR #768)
    - Capture the NGAP a handler sends (test seam) (PR #769)
    - NGAP capture records the SCTP stream; delete the bypassing NgapServerHandle::send
      (TS 38.412 §7; PR #825)
    - The SMF-restart SM Context Create test runs in its own process; await the SBI teardown (#673 →
      PR #868)
    - Path Switch duplicate PSI reaches no SMF; unswitched sessions are released (#745 → PR #901)
    - Reject paths of RCU, PWS indication, Uplink NRPPa and Notify driven through the handler; §10.2
      Error Indication (TS 38.413 §10.2; #752 → PR #910)
    - The #600 AMF-UE-NGAP-ID key test reads only its own records (#600, #927 → PR #970)
    - The N26 response cache is purged by the next request (PR #1051)
    - Three amfd test races: SMF env reader, freed down-SMF port, in-flight budget (#1034, #1050 →
      PR #1064)
    - NG Reset offload asserts wait for the permits instead of racing them (#1056 → PR #1080)
    - An async test guard or tokio test lock is always awaited (PR #1082)
    - SMF-down ports are held bound in tests, and the config is validated before it is loaded
      (TS 23.502 §4.9.1.3.2; PR #1083)
    - The await scan derives its locks and guards, covers cross-crate users, ignores comments and
      strings (PR #1085)
    - The #1095 and #1056-class flakes wait on state, not on timing windows (#1056, #1095 →
      PR #1123)
    - The NG Reset offload test counts only its own SMF requests (#1205 → PR #1226)
    - A dropped SbiOffload aborts the work it spawned (test builds) (#1238 → PR #1240)
    - The event sink counts only its own notify path; NSACF degrade test dials a refused port (#1315
      → PR #1318)
    - A Service Request's ACTIVATING is not even one backoff late (PR #1347)
    - The #981 wake tests bound their turns by 5 s, not the 100 ms receive timeout (#981, #1566 →
      PR #1587)
    - Every test that adds or pumps pages holds PAGING_MAP_TEST_LOCK (#1693 → PR #1709)
    - One lock order for the dereg-queue and NF-cache test locks (#1711 → PR #1712)
    - Every test that resolves the PCF holds the PCF env lock (#1933 → PR #1973)
    - Every test of the shared UE store, NGAP queues and AUSF endpoint takes the lock beside it,
      enforced; a failed NAS-timer abort no longer ends the sweep (#1974 → PR #2007)
    - Root-cause the amfd flakes left after #2007 (#2008 → PR #2038)
    - A taken metrics port is retried on a fresh one in demo_config (#1963 → PR #2055)
    - MBS and PWS oracles and stand-ins are hand-derived NGAP goldens (#417 → PR #2207)
    - UE-associated and handover gNB stand-ins are hand-derived NGAP PDUs (#417 → PR #2213)
    - No test releases the shared association or swaps the served GUAMIs outside CONTEXT_GUARD
      (#2039 → PR #2224)
    - Four session and PWS builders pinned as whole hand-derived PDUs (#417, #2219 → PR #2247)
  - amfd releases a PDU session with a recorded SMF instance on a 404 CONTEXT_NOT_FOUND only when
    the answer's `3gpp-Sbi-Producer-Id` names that instance, and smfd names itself as the producer
    (TS 29.500, TS 23.502 §4.3.2.2.1; #2312 → PR #2338).
- **smfd**
  - smfd keeps each SM context's UPF N3 uplink F-TEID in the durable snapshot (`upfUlEndpoints`), so
    a restored PDU session can still have its user plane activated, be paged for downlink data, or
    be handed over (#1230 → PR #1241). Before, a restart lost it, and those all failed: activation
    was answered 500, and the paging transfer had no UL NG-U tunnel (TS 38.413 §9.3.4.1). A Downlink
    Data Report for a restored session now pages the UE. **Upgrade:** smfd 0.1.0 had no durable
    state. The snapshots affected are 0.2.0-dev ones written before #1230, which have no endpoints.
    No session is released for that. A native 5G session's endpoint is recovered from the UPF the
    first time it is needed: PDR 1 is removed and created again with the UPF choosing the F-TEID,
    once per session even when requests race. That happens at the UP activation, the paging, a
    handover preparation or a Modify Indication. For a session that is still connected and handed
    over before going idle, uplink is lost from that point until the UE has moved. An
    EPS→5GS-migrated session from such a snapshot is released at boot with 5GSM cause `#39`
    "reactivation requested", and its UE re-establishes it (TS 24.501 §6.3.3). **Rollback:** the
    snapshot version stays 2, and `upfUlEndpoints` is an extra field that a pre-#1230 build ignores.
    That build reads the file and drops the field at its next write, and the next upgrade recovers
    the endpoints as above.
  - smfd sends a restored session's boot "RELEASED" notifications (#193 → PR #320) after boot, 16 at
    a time, and writes the snapshot once for all of them. Before, it wrote it once per session and
    waited for each AMF in turn, all before the SMF served anything.
  - smfd's PDU SESSION ESTABLISHMENT REJECT leaves out the Back-off timer value IE for 5GSM causes
    `#26` and `#69` when the request is for emergency services (SmContextCreateData `requestType`
    INITIAL_EMERGENCY_REQUEST or EXISTING_EMERGENCY_PDU_SESSION), and for causes `#26`, `#27` and
    `#69` when the UE is configured for high priority access, so the UE can retry at once
    (TS 24.501 §6.4.1.4.1). High priority access is the AMF's `3gpp-Sbi-Message-Priority` header
    with a higher priority than the default 24, i.e. a numerically lower value, 0 being the highest
    (TS 23.502 §4.3.2.2.1 step 3, TS 29.500 §5.2.3.2.2, §6.8.4), which amfd sets for a priority UE
    (#1222 → PR #1232), or `priorityUserInd` (TS 29.502, home-routed and V-SMF insertion) (#1188 →
    PR #1217, PR #1287).
  - smfd's EBI assignment request (`Namf_Communication_EBIAssignment`) now gives the default flow's
    ARP as NOT_PREEMPT / NOT_PREEMPTABLE, the same ARP the N2 default QoS flow carries. Before, it
    said PREEMPTABLE, so the AMF could revoke the EBI for a higher-priority request that the RAN
    would never pre-empt (TS 23.502 §4.11.1.4.1). Both now come from one source,
    `n2_transfer::Arp::default_flow` (#1179 → PR #1214, PR #1280). Its priority level is clamped
    into 1..=15 there, so a policy level of 0 or above 15 is the same clamped value on N2 as in the
    EBI assignment (#1179).
  - smfd's N1N2MessageTransfer for a network-triggered Service Request (buffered downlink data) now
    carries the session's PDUSessionResourceSetupRequestTransfer, as an `application/vnd.3gpp.ngap`
    part that `ngapData` references. It includes the UPF N3 tunnel, every QoS flow and the
    Session-AMBR (TS 23.502 §4.2.3.3 step 3a, TS 29.518 §6.1.6.2.27). It also carries the paged
    flow's `5qi` and `arp` (§6.1.6.2.18). The non-conformant JSON `ngapData: {qfi}` is gone. With no
    recorded user plane, no policy binding, or a transfer that fails to encode, no
    N1N2MessageTransfer is sent: paging a UE for a session that cannot be activated only drains its
    battery, and an `n2InfoContent` without `ngapData` (M) is malformed. The data stays buffered and
    the error names the session (#1162 → PR #1202).
  - smfd discovers the NSACF per S-NSSAI. NRF discovery carries the session's `snssais`
    (TS 29.510 §6.2.3.2.3.1), and the instance taken is one whose `sNssais` or `perPlmnSnssaiList`
    serves it. A profile with neither serves any slice (§6.1.6.2.2). The discovery cache is keyed by
    the S-NSSAI too. Before, the first NSACF was used for every slice (TS 23.501 §5.15.11).
    `NSACF_URI` still names one NSACF for all slices (#1164 → PR #1206, PR #1242, PR #1288).
  - smfd sends a PDU session's NSACF DECREASE to the NSACF that admitted it, recorded on its policy
    binding (and in the durable snapshot), instead of re-discovering one: with two NSACFs for a
    slice and the NRF's order changed, the count leaked on the first. The NSACF discovery also
    honours the `nnsacf-nsac` service's own `sNssais` / `perPlmnSnssaiList` (TS 29.510 §6.1.6.2.3),
    reads a `perPlmnSnssaiList` for the serving PLMN only, skips an instance whose endpoint cannot
    be read (and reaches an FQDN-only one by its FQDN) rather than giving up, and an SM Context
    Create whose S-NSSAI SD is not 6 hex digits (TS 29.571 §5.4.4.2) is answered 400
    INVALID_MSG_FORMAT (#1164). That answer is an SmContextCreateError carrying the N1 PDU SESSION
    ESTABLISHMENT REJECT (5GSM cause `#31`) when the request carried an N1 SM message
    (TS 29.502 §5.2.2.2.1), so the UE is answered at once rather than running out T3580. A DECREASE
    that has to resolve its NSACF again (no NSACF recorded) resolves it for the serving PLMN the
    session was admitted in, which the policy binding now records (#1164).
  - smfd ignores the Recovery Time Stamp in a PFCP Association Setup Response, and keeps a UPF's
    Recovery Time Stamp in memory only (TS 23.007 §19A; TS 29.244 Table 7.4.4.2-1 NOTE). A new
    association starts with no stored stamp, and its first Heartbeat stamp is the baseline. Whether
    a UPF that re-associates still holds the SMF's sessions is answered by session retention: no
    PSREI in the response releases them (#718 → PR #809). Before, a changed stamp at Association
    Setup was taken as a restart, and the stamp was persisted as `upfRecoveryTimeStamps` in the
    durable snapshot to seed that check after an SMF restart. A snapshot's `upfRecoveryTimeStamps`
    is now ignored on load and dropped at the next write. The stored stamp is forgotten when the
    association goes down. A session request answered with cause 72 "No established PFCP
    Association" (a UPF that restarted after the Association Setup) tears the association down and
    releases that UPF's sessions, so it is set up again (#966). Only the association the request was
    sent on: a late cause 72 answering a request sent before a re-association leaves the association
    set up since, and its sessions, in place. The association is the one the request left on, read
    as each transmission is sent (#966).
  - smfd takes its durable snapshot through a poisoned lock: the maps and the IPv4 pool are read as
    the panicking writer left them, and the poison is logged. Before, a poisoned map was written as
    empty over the last good snapshot, and the next restart restored nothing (#1178 → PR #1211,
    PR #1236, PR #1273, PR #1279). The poison is then cleared, so the map's writers (which skip a
    poisoned lock) and the IPv4 pool's allocation resume, and it is logged once per poisoning rather
    than at every write. That holds with the durable state off too (the default, where no snapshot
    is taken): every `persist()` heals a poisoned context map, and the IPv4 pool uses its bitmap
    through a poison and clears it at every allocation and release (#1178). Every lock of the SMF
    context, and the global context's own, is now taken through a poison and cleared at its next
    use, so a reader or writer that skipped a poisoned lock no longer waits for anything else to
    heal it (#1178).
  - smfd answers its own SM Context Create and Update errors as SmContextCreateError /
    SmContextUpdateError (TS 29.502 Tables 6.1.3.2.3.1-3, 6.1.3.3.4.2.2-2): the ProblemDetails is
    under `error`, at `application/json`. A failed activation adds `upCnxState: DEACTIVATED`, and a
    failed handover preparation adds `hoState: NONE` with a Handover Preparation Unsuccessful
    Transfer. N1/N2 SM information that is missing is 400 MANDATORY_IE_MISSING, and present but
    erroneous 403 N1_SM_ERROR / N2_SM_ERROR. A UDM that cannot be reached is 500 SYSTEM_FAILURE, or
    504 PEER_NOT_RESPONDING when it did not answer. Causes now come from the TS 29.502 / 29.500
    tables: SSC_NOT_SUPPORTED, PDUTYPE_NOT_SUPPORTED, 500 INSUFFICIENT_RESOURCES_SLICE (an NSACF
    refusal), SUBSCRIPTION_DENIED (a PCF refusal) and PEER_NOT_RESPONDING (no PCF answer). A
    third-party AMF that read a top-level `cause` must read `error.cause` (#1097 → PR #1144). The
    UE's PDU SESSION ESTABLISHMENT REJECT for an NSACF refusal carries 5GSM `#69` "insufficient
    resources for specific slice" (TS 24.501 §4.6.3.1, §6.2.8); it was #67, the S-NSSAI+DNN cause.
  - Indirect data forwarding for an intra-5GS N2 handover (TS 23.502 §4.9.1.3.2; #982 → PR #1174)
  - PDU session establishment counters; shared families on smfd/upfd (TS 29.502 §5.2.2.2; #1368 →
    PR #1377)
  - QOS_MON event exposure through per QoS flow QoS monitoring (N4 SRR, N2 id 181)
    (TS 29.508 §4.2.2.2; #1390 → PR #1468)
  - Provision N6 delay measurement over N4 association and consume N6DR reports (TS 29.244 §5.33.8;
    #1502 → PR #1503)
  - The PCF's QoS monitoring policy at the PSA, with GTPUPM and IE 271 (TS 29.244 §8.2.167; #2208 →
    PR #2220)
  - Insert a configured I-UPF on N9, with the PSA buffering idle sessions (TS 23.502 §4.3.5.4; #2208
    → PR #2243)
  - Correct 5QI 82-85 against TS 23.501 and remove the duplicate table (TS 23.501; PR #132)
  - Report SE_AMBR_CH so a subscription change reaches a live session (TS 29.519 §5.6.2; #310 →
    PR #375)
  - A PGW-U restart deletes each EPC PDN connection toward its SGW (TS 23.007 §16; #687 → PR #695)
  - A UPF-restart reactivation release terminates the SM Policy Association (TS 23.502 §4.3.4.2;
    #719 → PR #817)
  - EPS-to-5GS PREPARED race and leaked forwarding/step-6 rules (TS 29.502 §5.2.2.3.4.4; #750, #751
    → PR #894)
  - Startup state-file guard not held across an await (#884 → PR #904)
  - Every release path does the full cleanup, once (TS 23.502 §4.3.4.2; #853, #854 → PR #912)
  - A UPF restart seen on N4 is answered first; its releases run off the receive task
    (TS 29.244 §6.2.2; #721 → PR #928)
  - A hostname UPF's durable Recovery Time Stamp is keyed by its name (TS 23.527 §4.2; #722 →
    PR #930)
  - Bounded shutdown fan-out of 5GSM cause `#39`, compose stop_grace_period, §6.2.8 cites, 12 s
    timing (TS 29.244 §6.2.8; #933 → PR #941)
  - N4 admits PFCP only from this SMF's UPFs (TS 23.007 §19; #971 → PR #974)
  - A restored session keeps its UPF in a pool: the session→UPF identity is durable (#1031 →
    PR #1059)
  - Every release counts the session out at the NSACF (#959 → PR #1072)
  - Orphan address-keyed recovery stamps are pruned after the boot seed, and an EPC session no
    longer leaks (#1090 → PR #1091)
  - The 5GSM tick never waits on the AMF; bounded fan-outs; PCF 429 retried; policy DELETEs drained
    at shutdown (TS 29.500 §5.2.7.2; #874 → PR #1145)
  - The PDU Session Resource Setup Request Transfer carries the Session-AMBR and every QoS flow
    (TS 38.413 §9.3.4.1; #992 → PR #1147)
  - Coalesced durable writes, indexed durable-SEID check, one-pass session scope, NSACF nfId and
    discovery reuse (TS 23.502 §4.2.11.2; #1075 → PR #1150)
  - HANDOVER_RES_ALLOC_FAIL is answered with the step 4b SmContextUpdateError
    (TS 29.502 §5.2.2.3.4.2; #1203 → PR #1252)
  - One lock order for the dedicated-bearer allocators (PR #1309)
  - Refused PFCP Association Setup retried after 1/2/4/8 s, not a fixed 10 s (#1341 → PR #1343)
  - Per-peer association backoff (#1341 → PR #1349)
  - An SM policy UpdateNotify is applied as a delta, not a replacement from config defaults
    (TS 29.512 §4.2.3.2; #1387 → PR #1401)
  - A PCF-changed Session-AMBR / 5QI is sent to the UE and the NG-RAN (N1N2MessageTransfer)
    (TS 23.502 §4.3.3.2; #1385, #1408 → PR #1406)
  - T3591 resends the N2 Modify Request Transfer; an ARP-only policy change is signalled
    (TS 23.502 §4.3.3.2; #1409 → PR #1431)
  - QoS Monitoring T3591 retransmissions take a #874 fan-out slot; a NotSent request keeps a due one
    (TS 24.501 §6.3.2.5 a); #874, #1486 → PR #1489)
  - Refuse Node Reports from a UPF with no established association; count, never store, their N6
    delay reports (TS 29.244 §8.2.1; #1505 → PR #1510)
  - Refuse Session Reports from a UPF with no established association (cause 72) (TS 29.244 §5.8.3;
    #1509 → PR #1561)
  - T3592 resends the N2 PDU_RES_REL_CMD the release command went out with (TS 23.502 §4.3.4.2;
    #1430 → PR #1564)
  - An Npcf_SMPolicyControl_Update answer is merged as a delta, not parsed from config defaults
    (TS 29.512 §4.2.6.1; #1399 → PR #1565)
  - A non-GBR EPS bearer carries no MBR or GBR, so none is left on the PGW-U (TS 23.401 §4.7.3;
    #1538 → PR #1567)
  - A Session Report Response carries the UPF's SEID, not the SMF's own (TS 29.244 §7.2.2.4.1; #1559
    → PR #1595)
  - A PDU Session Release carries the N2 Resource Release only for an active UP connection
    (TS 23.502 §4.3.4.2; #1563 → PR #1599)
  - The RES_MO_RE leg applies the merged default 5QI/ARP and keeps SmfSess.session_ambr
    (TS 29.512 §4.2.4.17; #1573 → PR #1600)
  - Record UP connection ACTIVATING, and DEACTIVATED on a failed activation (TS 29.502 §5.2.2.3.2.2;
    #1606 → PR #1618)
  - A create is ACTIVATING, and a late ACTIVATING removes the old AN tunnel (TS 29.502 §5.2.2.2;
    #1629 → PR #1635)
  - Outbound service requests carry the NRF-issued OAuth2 token (TS 33.501 §13.4.1.1.2; #1648 →
    PR #1669)
  - SM policy and SDM notification URIs carry a per-binding token (TS 33.501 §13.4.1; #1518 →
    PR #1694)
  - Network-triggered ACTIVATING, re-paging rule and n1n2FailureTxfNotifURI; upfd backlog report
    (TS 23.502 §4.2.3.3; #1631 → PR #1702)
  - Each EASDF DNS context reports to its own tokened URI (TS 33.501 §13.4.1; #1518 → PR #1713)
  - An SM policy notification is admitted only from the association's PCF or its set
    (TS 29.512 §5.6.2.2; #1518 → PR #1717)
  - A paging in progress is re-sent to a new AMF (TS 23.502 §4.2.3.3; #1705 → PR #1746)
  - A temporarily rejected paging transfer waits for the next AMF message (TS 23.502 §4.2.3.3; #1706
    → PR #1762)
  - An unreachable UE is not paged until the AMF reports it reachable (TS 23.502 §4.2.3.3; #1707 →
    PR #1773)
  - A CreateSMContext dropped by its AMF leaves nothing behind (TS 29.502 §5.2.2.2.1; #1874 →
    PR #1890)
  - SM contexts are bound to the serving AMF; smContextRef is unguessable (#1860, #1891 → PR #1899)
  - Release-side cleanups that fail are reconciled until delivered (TS 23.502 §4.2.11.4; #1875 →
    PR #1900)
  - The S-NSSAI SD is matched in either case, with no fallback to another slice (TS 29.571 §5.4.4.2;
    #1878 → PR #1906)
  - A cancelled UpdateSMContext undoes its AMF change; amfd pins servingNfId to its token identity
    (#1931 → PR #2003)
  - A blackholed peer cannot starve the parked cleanups behind it (#1961 → PR #2010)
  - An AMF change needs a caller verified as an AMF (#2078 → PR #2090)
  - An S5/S8-C TEID finds its session under a boot epoch; shuffle-order test fixes
    (TS 29.274 §5.5.2; #2161, #2164 → PR #2176)
  - I-UPF failure handling: loss/restart, path failure, Session Reports, deletion retry
    (TS 23.527 §4.3.4; #2225 → PR #2268)
  - An I-UPF deletion resend pass sends only under the association it started under (#2277 →
    PR #2283)
  - No session or bearer copy held across an await is written back whole (#2291 → PR #2292)
  - Decide the SMF's session model, and wire the EPS procedures that make it real (#223 → PR #384)
  - A failed assertion no longer leaks the test teardown hold; QER rates and the step-2b hoState are
    asserted (TS 29.274 §8.7; PR #1262)
  - Cite TS 29.512 §4.2.2.5 / §4.2.3.5 / §4.2.4.4 for the PCF's Session-AMBR authority, not
    TS 23.503 §6.1.3.2 (TS 29.512 §4.2.2.5, TS 23.503 §6.1.3.2; #1542 → PR #1568)
  - Tests:
    - Give the N4 path a UPF stand-in so the post-establishment tail is reachable (#289 → PR #296)
    - Tests that reach the PFCP teardown hold both test locks (#723, #761, #775 → PR #762)
    - Every process-wide context wipe holds the ambient test lock (#779 → PR #879)
    - EPS-to-5GS E2E test waits for its asynchronous N4 effects (#791 → PR #900)
    - The hostname-stamp test waits for the detached 5GSM cause `#39` fan-out (#1006 → PR #1003)
    - Test locks know their holder; releasing the ambient lock checks for leaked UEs, sessions and
      bindings (#979, #1092 → PR #1200)
    - Concurrent stamp detectors start each round from a baseline (TS 23.007 §19; #1229, #1235 →
      PR #1239)
    - The shutdown-flush test proves its path on a paused clock (#1381 → PR #1382)
    - Order the #1390 DELETE/new-subscription SRR interleaving deterministically (#1390, #1997 →
      PR #2024)
    - N2 SM transfer oracles are hand-derived X.691 goldens (#417 → PR #2193)
    - A released session's S5/S8-C TEID leaves the index and can be reused (#2184 → PR #2206)
    - The per-flow delay through an I-UPF, end to end in process (TS 38.415 §5.5.2.2; #2208 →
      PR #2249)
    - Every test that sets a process-global restores it; the I-UPF tests wait for the UPF's state
      (#2270 → PR #2285)
- **pcfd**
  - pcfd's `resourceUri`, in AM and UE PolicyUpdates (notifications and Update responses) and in SM
    policy notifications, is now the complete resource URI `{apiRoot}/<apiName>/...`
    (TS 29.501 §4.4.1), with the configured FQDN as host when there is one. Before, it was the bare
    path. The TS 29.507 / 29.512 / 29.525 notes let a consumer use either the complete URI or its
    apiSpecificResourceUriPart (#1277 → PR #1291, PR #1300).
  - pcfd now acts on a change of the UE's policy data at the UDR (the policy-data notification it
    already subscribes to) for the UE's AM and UE policy associations, not only its SM sessions
    (TS 29.513 §5.1.2.2, §5.6.2.2.2). A changed AM policy is pushed to the AMF with
    Npcf_AMPolicyControl_UpdateNotify, `POST {notificationUri}/update`, whose PolicyUpdate carries
    only the changed `rfsp`/`servAreaRes` (TS 29.507 §4.2.4.2, §4.2.3.3). `ueAmbr` is not sent: this
    PCF does not negotiate UE-AMBR_Authorization. A changed URSP is delivered to the UE as a new
    MANAGE UE POLICY COMMAND over N1N2. Nothing is sent when nothing changed, or when the UDR read
    fails. Before, nothing in pcfd sent a PCF-initiated AM or UE policy change. A new UE policy
    delivery now stops the T3501 loop of the one it replaces, so the old command is not
    retransmitted. A UE policy association whose request names no serving PLMN (`servingPlmn` or
    `guami`) gets no MANAGE UE POLICY COMMAND, where it used to get a section for the test PLMN
    001-01 (#1261 → PR #1271).
  - Persist policy associations, sessions and app sessions (#192 → PR #200)
  - /metrics for the remaining six NFs (TS 29.509 §5.2; #1334 → PR #1367)
  - VPLMN-QoS-Control, bound the decision by vplmnQos (TS 29.512 §4.2.2.5; #1541 → PR #1585)
  - pcf.policy.udr_required decides a create with no UDR known and the NRF silent
    (TS 29.512 §4.2.2.2; #1639 → PR #1718)
  - The authorised QoS monitoring policy (qosMonDecs / refQosMon) from an AF's QOS_MONITORING
    subscription (TS 29.512 §4.2.3.25.1; #2221 → PR #2263)
  - A poisoned index turned every removal into a silent no-op (#338 → PR #343)
  - One poison semantics for the whole context — lookups, adds, the load gauge, and the snapshot
    (#344 → PR #351)
  - SM policy delete terminates the AF app sessions (TS 29.514 §4.2.5.3; #767 → PR #814)
  - Terminate AF sessions only after removing them; no index leak; UE removal terminates (#767 →
    PR #878)
  - A UE's SM-policy context goes with its last session (#892 → PR #944)
  - A colliding SM Policy Create follows the origination timestamp (TS 29.512 §4.2.7; #975 →
    PR #980)
  - UpdateNotify and SM-policy GET read the session's real subscriber (TS 29.512 §5.6.2.5; #1383 →
    PR #1396)
  - The SE_AMBR_CH arm re-evaluates from the stored decision on a DB error (TS 29.512 §4.2.6.1;
    #1403 → PR #1405)
  - Open the subscriber store at startup, so SM policy reads the provisioned Session-AMBR
    (TS 29.512 §4.2.2; #1457 → PR #1461)
  - Retry the UDR policy-data subscription until it succeeds, and keep it alive (TS 29.519 §5.2.10;
    #1458 → PR #1467)
  - Publish the self instance and NRF URI before *_sbi_open returns (TS 29.510 §5.2.2.2.1; #1479 →
    PR #1483)
  - Gate AM ueAmbr and UE_AMBR_CH on UE-AMBR_Authorization (TS 29.507 §4.2.2.2; #1524 → PR #1579)
  - Identify the P-CSCF restoration session per TS 29.514 §4.2.2.27 (TS 29.514 §4.2.2.27; #1527 →
    PR #1582)
  - A UDR 5xx during a policy create is an outage, not "not provisioned" (#1597 → PR #1607)
  - Negotiate a SupportedFeatures longer than 64 bits (TS 29.571 §5.2.2; #1596 → PR #1608)
  - Answer servAreaRes/rfsp only when the AMF sent them (TS 29.507 §4.2.2.2; #1580 → PR #1609)
  - Bind an AF session by every attribute it names, incl. ipDomain (TS 29.514 §4.2.2.2; #1583 →
    PR #1612)
  - A discovered UDR that gives no answer is an outage at create (#1613 → PR #1621)
  - A 404 evicts the remembered UDR only when it says the NF instance is gone; the lookup-error path
    is tested (TS 29.510 §5.2.2.9; #1653 → PR #1668)
  - Policy-data and UE-policy callbacks carry per-object tokens, admitted on them
    (TS 29.519 §5.2.10; #1518 → PR #1715)
  - A BSF binding that lands after its policy went is deregistered, and failed deregistrations are
    retried (#1877 → PR #1976)
  - Policy associations and app sessions are managed only by their creator (#1937 → PR #1988)
  - P-CSCF restoration is asked only by the session's SMF or an AF that owns an app session on it
    (TS 29.514 §4.2.2.27; #1991 → PR #1996)
  - Ownerless restored records lapse; a relocating AMF takes over its association; the guard covers
    every pcfd manage route (TS 29.507 §4.2.3.2; #1992 → PR #2013)
  - P-CSCF restoration answers a non-owner as for no session (TS 29.514 §4.2.2.27; #2016 → PR #2027)
  - No empty maps in the removal notification; a modify replaces the pre-upgrade AF rule at the SMF
    (TS 29.512 §4.2.6.1; #2269 → PR #2278)
  - Delete the unreachable C-port FSM and handlers that re-took the PCF context lock (#655 →
    PR #783)
  - policy_data_subscription waits for pcfd's SBI listener, respawns on a lost bind (#1497 →
    PR #1520)
  - An AM policy with no subscribed UE-AMBR carries none, not an invented 1 Gbps
    (TS 29.507 §4.2.2.2; #1460 → PR #1526)
  - P-CSCF restoration carries pcscfRestIndication; smfd releases the session for reactivation
    (TS 29.512 §4.2.3.18; #1398 → PR #1528)
  - One pcf.policy.session_ambr_cap on Create, UpdateNotify and SE_AMBR_CH (#1402 → PR #1543)
  - Tests:
    - Observe the three notification producers arriving, closing the #90/#96/#98 verification
      ceilings (#90 → PR #251)
    - Bound the BSF-binding waits by a budget, not an iteration count (#370 → PR #373)
    - Isolate the delivery kill switch and the shared SBI client cache (#529, #541 → PR #561)
    - BSF wire tests declare the Dev SBI profile instead of inheriting it (#594 → PR #620)
- **udmd**
  - Subscribe at the serving AMF for LOSS_OF_CONNECTIVITY (TS 23.502 §4.15.3.2.3; #1440 → PR #1449)
  - Advertise and call Nudm_SDM at v2 per TS 29.503 (TS 29.503; PR #129)
  - The AMF's dereg-notify token never reaches a log line (#1026 → PR #1035)
  - udm_sbi_close clears the NF cache before it returns (#898 → PR #1117)
  - Deliver Nudm_EE reports by subscribed eventType (TS 29.503 §5.5.2.2; #1438 → PR #1445)
  - Namf_MT and Nausf SoR/UPU carry the NRF-issued token (#1659 → PR #1745)
  - A provisioned am-data change reaches the AMF's SDM subscription (TS 23.502 §4.5.1; #1775 →
    PR #1798)
  - Nudm_UEAU (KAUSF) is served to the AUSF only (TS 29.503 §5.4.2.2.2; #1866 → PR #1887)
  - A state write appends only the records it changed (#1896 → PR #1925)
  - A reconcile a restart overtook writes nothing; a delivery that ends without an answer is resent
    (PR #1941)
  - An EE unsubscribe the consumer drops still releases the AMF subscription, and a failed AMF
    unsubscribe is retried (#1877 → PR #1954)
  - Dead AMFs ahead do not delay a healthy parked unsubscribe (#1987 → PR #2028)
  - A UECM registration the UDR does not take is not answered 2xx (#2100 → PR #2107)
  - A UECM deregistration the UDR does not take is not answered 204 (TS 29.503 §6.2.7; #2109 →
    PR #2124)
  - An EE subscription lapses at its granted reportingOptions.expiry (TS 29.503 §5.5.2.2.2; #2125 →
    PR #2144)
  - The AMF leg lapses with its EE subscription, a shortened grant is reported, a lapsed DELETE is
    404, the sweep is per AMF (#2149 → PR #2155)
  - The AMF leg follows the AMF's grant and is renewed, a leg is always bounded, the grant
    convention is pinned (#2156 → PR #2182)
  - A reconcile spawned before a restart keeps nothing after it (PR #2296)
  - Fix CI test flake — guard context-mutating tests, poison-proof CONTEXT_GUARD (PR #32)
  - Tests:
    - The anyUE EE test is isolated from concurrent UECM tests (TS 29.503 §5.5.2.2; #1357 →
      PR #1362)
    - The Namf_MT gate test clears the stale AMFs other tests cache (#1771 → PR #1802)
    - Deregistration: the 503 cause, and a refused deregistration notifies nobody
      (TS 29.503 §5.3.2.4.2; #2129 → PR #2142)
    - The backoff test counts accepted attempts; the EAC test holds the context lock (#2196 →
      PR #2217)
    - The 1836-migration test owns its consumer and state directory, and names who removed a queue
      (#2211 → PR #2229)
    - The parallel leg-renewal test reads overlap from held AMFs, not a 300 ms window (#2235 →
      PR #2246)
    - Document and pin the manual-only test backoff clock (PR #2258)
- **udrd**
  - Align Nudr_DataRepository on v2 per TS 29.504 (TS 29.504; PR #130)
  - Report PATCH failures and persist the AuthEvent (#86 → PR #141)
  - A subscriber-store outage is 500 SYSTEM_FAILURE, not 404 (#1534 → PR #1592)
  - A DataChangeNotify never carries authentication key material (TS 29.505 §5.4.2.6; #1797 →
    PR #1812)
  - Monitored resource URIs cover a change by whole segments only (#1814 → PR #1842)
  - Every subscription belongs to its creator; unguessable IDs (#1861 → PR #1903)
  - Only the UDM writes its context data and authentication status (TS 29.505 §5.2.6.1; #2079 →
    PR #2108)
  - Only the NEF reads or writes the Ranging/SL UE ID mappings (TS 29.519 §6.2.26; #2303 → PR #2306)
  - Tests:
    - test_varueid_routing enables the dbi test store it relies on, under the lock declared beside
      it (#1686 → PR #1772)
- **ausfd**
  - Route Nausf Deregister, clear the stale KAUSF, and serve the auth context as HAL
    (TS 33.501 §6.14.1; #82 → PR #178)
  - Unguessable restart-unique authCtxId, bound to the creating AMF (TS 33.501 §13.4.1.2; #1872 →
    PR #1905)
  - No stale authCtxId revival; one identity rule; Deregister bound (TS 33.501 §13.4.1.2; #1907 →
    PR #1919)
  - Pure-SCP exemption, DELETE spares a re-authentication, no anonymous Deregister
    (TS 33.501 §6.14.1; #1928 → PR #1946)
  - Deregister admits a UDM via the SCP on the nausf-auth:ue-authentications resource scope (#1918 →
    PR #1962)
  - Authenticate is the AMF's; resource-scoped tokens are pinned to their evaluated producers (#1964
    → PR #1981)
  - Admit a roaming authentication relayed by the home SEPP, no wider than a SEPP relays
    (TS 33.501 §13.4.1.2; #1948 → PR #2054)
  - Delete the unreachable C-port UE FSM that re-took the AUSF context lock (#654 → PR #776)
  - Adopt the shared verified_nf_type (#2126 → PR #2141)
- **nrfd**
  - Stop minting AMF-audience OAuth2 tokens for unrecognised NF types (TS 33.501 §13.4.1; PR #131)
  - Identity-based producer selection, OPc derivation, and a test race (TS 33.501 §6.1; #67 →
    PR #139)
  - Map producerNsiList and producerNfSetId to the right NFProfile members (TS 29.510 §6.3.5.2.4;
    #64 → PR #183)
  - Repair main after the 11-PR merge — the offset assertion and a doc naming deleted functions
    (PR #254)
  - Access-token endpoint fails closed with no authorizing producer (TS 33.501 §13.4.1.1.2; #1391,
    #1404 → PR #1393)
  - Bind NFRegister/NFUpdate/NFDeregister to the caller's verified identity (TS 33.501 §5.9.2.2;
    #1611 → PR #1620)
  - The nrfd-06 OAuth2 gate checks the token's scope and audience (TS 29.500 §6.7.3; #1634 →
    PR #1644)
  - One registry entry per NF, however its UUID is cased (TS 29.510 §5.2.2.2.2; #1633 → PR #1652)
  - The token endpoint and registrant binding compare NF Instance IDs as the registry keys them
    (TS 29.510 §5.2.2.2.2; #1633 → PR #1657)
  - An unproven token sub is canonical; case-variant trust-store entries with different keys are
    trusted neither (PR #1678)
  - No access token for a targetNfType outside the TS 29.510 NFType enum (TS 29.510; #1753 →
    PR #1786)
  - NF Set IDs compare case-insensitively, and nrf.nf_set_allowlist binds a registrant's sets
    (TS 23.003 §28.12; #1719 → PR #1803)
  - The unregistered-NF bootstrap token names this NRF's instance as aud (TS 33.501 §13.4.1.1.2;
    #1750 → PR #1807)
  - Dropping the restored self entry notifies NF_DEREGISTERED (TS 29.510 §5.2.2.6.1; #1821 →
    PR #1829)
  - Bind subscriptions to the consumer that created them (#1809 → PR #1831)
  - Production refuses http nfStatusNotificationUris; nwdafd's callback follows its listener (#1869
    → PR #1897)
  - Grant a resource scope only when every candidate producer allows it (#1828 → PR #1922)
  - Under production, NF management needs the NF type from the caller's own certificate (#1917 →
    PR #1935)
  - Verified callers are required wherever the NRF can verify them, not only under production
    (#1917, #1926 → PR #1949)
  - Discovery evaluates the supiRanges/gpsiRanges pattern form (TS 29.510 §6.1.6.2.9; #1879 →
    PR #1957)
  - The bootstrap token needs a verified nfType where types are required; a declared terminator
    binds subscriptions (#1952 → PR #1978)
  - A trusted XFCC Cert= proves the forwarded registrant's NF types; the NF-type rule reads its
    policy (#1979 → PR #1990)
  - XFCC terminator matched on any URI SAN; no NF types without XFCC (#2000 → PR #2009)
  - XFCC terminator entries match case-insensitively only UUID to UUID; entries must be unique
    (#2012 → PR #2032)
  - A GUAMI is listed only within one AMF Set; refuse SEPP-relayed AMF relocation
    (TS 23.003 §2.10.1; #2035 → PR #2044)
  - Tests:
    - The 1821/1822 NFStatusNotify restore tests set the dev profile themselves (#2227 → PR #2232)
- **nssfd**
  - Derive the Allowed NSSAI from the subscribed S-NSSAIs in the request (TS 29.531; PR #1499)
  - NS Selection Get no longer writes request values into the shared NSI (TS 29.501 §4.2.2 c); #1500
    → PR #1512)
  - A present requestedNssai with no valid S-NSSAI is OPTIONAL_IE_INCORRECT (TS 23.501 §5.15.5.2.1;
    #1515 → PR #1517)
  - The H-NSSF NSSelection query carries the NRF-issued token (#1660 → PR #1777)
  - Bind nssai-availability DELETE to its NF; one caller rule (#1937 → PR #1955)
  - Tests:
    - Drive a subscription-confirmed PDU-session selection to its 200 (#1501 → PR #1516)
- **nsacfd**
  - The admin quota routes move off the SBI to a loopback admin listener (#1864 → PR #1912)
  - slices/local-configs/update needs nnsacf-nsac:local-configs-update and an NSACF caller (#1892 →
    PR #1934)
  - Tests:
    - The create handler refuses an unreadable expiry (PR #965)
- **bsfd**
  - Nbsf_Management wire conformance — all six defects (#97 → PR #142)
  - Three binding-persistence failures were logged below the level operators run at (PR #196)
  - PCF bindings are updated and deregistered only by their PCF (TS 29.521 §5.2.2.4; #1937 →
    PR #1959)
  - Bindings keep their deadline across a restart; Nbsf_Management subscriptions are bounded and
    expire (#2084 → PR #2105)
  - A PATCH clearing a binding's expiry keeps a deadline; a past suggested subscription expiry is
    refused (#2106 → PR #2116)
  - Decide the durability question — memory-only, stated and guarded (PR #252)
- **nefd**
  - Persist monitoring subscriptions and triggering transactions (TS 29.122 §5.3; #192 → PR #197)
  - Nnef_UEId UE ID mapping retrieval; lmfd resolves applicationLayerID through the NEF
    (TS 23.502 §5.2.6.27.3; #2271 → PR #2300)
  - Forward each producer report under its own event type (TS 29.518 §6.2.6.2.5; #1439 → PR #1441)
  - T8 lossOfConnectReason is the TS 29.522 §4.4.2 integer (TS 29.522 §4.4.2; #1444 → PR #1602)
  - Forward only a REACHABLE AMF report as T8 UE_REACHABILITY (#1443 → PR #1603)
  - The producer callback carries a per-subscription token, admitted on it from a verified notifier
    (TS 33.501 §13.4.1; #1518 → PR #1724)
  - Southbound UDM/AMF/BSF requests carry the NRF-issued token (TS 29.500 §6.10.7; #1661 → PR #1763)
  - The ueid and ran_congestion bearer gates answer as the shared gate does (TS 29.500 §6.7.3; #1780
    → PR #1839)
  - A monitoring subscription create or delete the AF drops leaves no producer subscription behind
    (#1877 → PR #1947)
  - A blackholed producer cannot starve other parked unsubscribes (#1877 → PR #1972)
  - An owed southbound unsubscribe survives a restart (#2086 → PR #2101)
  - Southbound subscriptions ask for an expiry and are refreshed, so an unrecorded one lapses (#2102
    → PR #2128)
  - The caller identity is the shared verified identity (TS 33.501 §13.3.1; #2132 → PR #2159)
  - The UCMF discovers the NEF but gets no NEF service token; behavioural startup tests
    (TS 29.510 §6.1.6.2.3; #2160 → PR #2174)
  - Device triggering bound to the verified SCS/AS, every TS 29.122 verb, stub stated (TS 29.122;
    #2276 → PR #2279)
  - Device triggering: standard causes, the Priority enum, ownerless transactions denied (#2276 →
    PR #2284)
  - Tests:
    - The subscription API tag survives a restart; the old-udmd fallback fires only on a path
      refusal (#2163 → PR #2169)
    - The API-tag restart test holds the NEF state lock (#2267 → PR #2273)
  - The #1877 abandoned-create test polls exactly once, so it no longer races (#2329 → PR #2334).
- **nwdafd**
  - Advertise nwdafInfo.mlAnalyticsList for the MTLF role (#1570 → PR #1577)
  - AllowedNfTypes per TS 29.520 §4.3.1.3.2, configurable (TS 29.520 §4.3.1.3.2; #1412 → PR #1416)
  - Log each AnalyticsInfo answer with its event, status and cells (#1494 → PR #1554)
  - An AnLF logs its role, not a false 'no exportable form' WARN (TS 29.520 §4.5.1.2; #1493 →
    PR #1556)
  - A 404 from an ML-provision notifUri ends the subscription (TS 29.500 §6.2.3; #1474 → PR #1557)
  - MLModelProvision provisions NF_LOAD only; other events are failEventReports (#1452 → PR #1558)
  - Bound the per-SUPI UE mobility history, least recently reported evicted (#1428 → PR #1560)
  - Per-service allowedNfTypes; EventsSubscription admits the CEF and the UPF (#1415 → PR #1562)
  - An EventsSubscription Notify answered 404 ends the subscription (TS 29.500 §6.2.3; #1571 →
    PR #1576)
  - MLModelMonitor registrations and subscriptions are managed only by their owner (#1937 →
    PR #2047)
  - MLModelMonitor retransmitted creates are answered from the TS 29.500 idempotency-key (TS 29.500;
    #2048 → PR #2059)
  - Only the NRF, on a correlated callback, feeds NF_LOAD under production (TS 33.501 §13.4.1; #2081
    → PR #2091)
  - One NFStatusNotify callback token per subscription; an SCP presenting it is accepted (#2093 →
    PR #2119)
  - TokenBook: the relay rule for a mixed certificate, no tokenless subscribe, the lapse check
    pinned (#2131 → PR #2147)
  - Only an NRF-only certificate acts as the NRF for NFStatusNotify (#2153 → PR #2171)
  - The router takes its SBI profile explicitly; runtime backstop for the NFStatusNotify sender
    check (#2215 → PR #2238)
  - Every check in the router runs under the passed SBI profile (#2239 → PR #2244)
  - Tests:
    - The tokenised-route forged-token test passes alone (#2121 → PR #2140)
  - `predict_mobility` breaks a tie between candidate cells by the most recent transition, so the
    predicted cell no longer depends on HashMap order (#2328 → PR #2333, PR #2344).
- **lmfd**
  - lmfd reads an NRPPa E-UTRA AoA (`valueAngleOfArrival-EUTRA`, 0..719) per TS 36.133 Table
    10.2.1-1: 0.5 degree bins, counter-clockwise from North (TS 36.214 §5.2.7). It is turned into
    the AoA solver's clockwise bearing, at the bin midpoint. Before, it took the report value as the
    angle, which was both twice too large and the wrong way round (#1269 → PR #1304).
  - lmfd reads the LPP NR PRS-RSRP of a Multi-RTT or DL-TDOA measurement (`nr-DL-PRS-RSRP-Result`)
    as `v − 157` dBm, the lower edge of TS 38.133 Table 10.1.24.3.1-1. It read `v − 140`, the E-UTRA
    RSRP offset, which put every PRS-RSRP 16-17 dB too high (#1278 → PR #1294).
  - lmfd decodes the NR E-CID quantities of an NRPPa E-CID report into physical values, so NR E-CID
    against a real NR gNB gives a fix where it gave 500 `POSITIONING_FAILED`. NR-TADV is the round
    trip of TS 38.133 §13.5.1 Table 13.5.1-1, used as the E-CID timing term (bin midpoint). The
    serving cell's SS/CSI-RSRP and RSRQ rank the cell (§10.1.6.1, §10.1.11.1), a GCS AoA NR becomes
    a bearing (§13.4.1), and the UE Rx-Tx (§10.1.25.3.1, k = 5) is decoded but ranges nothing (#859
    → PR #1134, PR #1268).
  - lmfd decodes NR-RSTD, UE Rx-Tx and gNB Rx-Tx reports (LPP and NRPPa) to the bin midpoint of
    TS 38.133 Tables 10.1.23.3.1-x, 10.1.25.3.1-x and 13.2.1-x. Before, it took the upper edge, a
    bias of half a reporting step (8 ns, about 2.4 m, at k = 5). NR SS/CSI-RSRP reads as the bin's
    lower edge, `v − 157` dBm (Table 10.1.6.1-1), where it read the upper edge (#1270 → PR #1286).
  - NR Multi-RTT gNB half — NRPPa TRP Information, Positioning Information/Activation, Measurement
    (TS 38.305 §8.10.3.2; #807 → PR #903)
  - Ask the UE for its LPP capabilities before positioning it (TS 37.355 §5.1.1; #906 → PR #989)
  - Send NR DL-PRS assistance data before a Multi-RTT/DL-TDOA request (TS 38.305 §8.10.3.2; #911 →
    PR #990)
  - Generated SLPP codec from TS 38.355 V19.2.0 (TS 38.355; #557 → PR #2251)
  - SLPP sidelink positioning replaces the EPDU ranging payload (TS 24.501 §9.11.3.40; #557 →
    PR #2254)
  - NR E-CID for NR access, ueRxTxReq for E-UTRA E-CID, ECID vs NR_ECID (TS 38.133 §10.1.6.1; #715 →
    PR #834)
  - Decode the E-CID timing term from its own report mapping (TS 36.133 §10.3.1; #832 → PR #865)
  - Session bounds and reaper, early E-UTRA solve, transaction fallback, E-CID flavour by capability
    (#824 → PR #907)
  - The OAuth2 tests take the process-state test lock (CI flake) (PR #1029)
  - A late ProvideCapabilities is still filed, and per-UE capabilities are one cache entry per SUPI
    (#998 → PR #1030)
  - The AMF notify callbacks carry a per-subscription token, admitted on it alone
    (TS 33.501 §13.4.1; #1518 → PR #1736)
  - An AMF subscription created for a request that went away is still recorded (TS 29.518 §5.2.2.6;
    #1877 → PR #1993)
  - An LDR is replaced and cancelled only by its verified owner (TS 29.572 §5.2.2.5; #2077 →
    PR #2094)
  - Failed AMF unsubscribes are retried, Location ids recorded, shutdown unsubscribes (#2085 →
    PR #2098)
  - Location ids are validated; parked unsubscribes are sent at shutdown; the backoff prune is
    tested (#2104 → PR #2111)
  - DetermineLocation admits only a verified AMF; production refusal and scheme tests (#2214 →
    PR #2233)
  - An SL-RTT applicationLayerID is the one the 5GC maps to the UE (TS 23.502 §4.15.6.7; #2260 →
    PR #2265)
  - lmfd names its nfId in the LPP/SLPP N1 container; a declaration no longer captures an anonymous
    correlation (#2256 → PR #2280)
  - Tests:
    - An E-CID fallback session gets no DL-PRS assistance data (TS 38.305 §8.10.3.2; #1013 →
      PR #1131)
    - A test's context init clears the DL-PRS IDs (#1784 → PR #1840)
    - Six order-dependent tests set their own SBI profile and start from a clean fix cache (#1884 →
      PR #1914)
    - The 17 order-masked tests pass alone; shuffle-order fixes (#2157, #2180, #2191 → PR #2190)
    - Outcome tests of the AMF unsubscribe reconciler no longer race a 500 ms pass (#2230 →
      PR #2240)
    - Multi-type certificate and GMLC-token refusal tests (#2237 → PR #2250)
- **ucmfd**
  - No wire-reachable panic under the state lock, and recover a poisoned one (#725 → PR #785)
  - Capacity limits, indexed lookups and write-behind snapshot (#786 → PR #843)
  - Refuse at counter tops, a poison-recovery metric, and a category-0 golden (#725, #726 → PR #857)
  - Unsubscribe only by the subscriber; unguessable subscription IDs (#1862 → PR #1910)
  - Nucmf_Provisioning is the NEF's and the AF's, and a provisioning is managed by its creator only
    (#1916 → PR #1938)
  - A restored ownerless subscription lapses within 24 h (#1937 → PR #1975)
  - Cache the trusted-AF NEF NRF lookup, fail closed; document allowedNfTypes (#1998, #2025 →
    PR #2020)
  - The snapshot shares dictionary entries (Arc) instead of copying them under the lock (PR #939)
  - Tests:
    - X.691 golden bytes for the RRC transcoding and paging derivation (#726 → PR #794)
- **mbsmfd**
  - Namf_MBSBroadcast ContextCreate carries the NRF-issued token (#1662 → PR #1757)
  - An MBS session release deletes the AMF broadcast MBS contexts it created (#1758 → PR #1800)
  - ContextCreate and ContextDelete run one at a time per (AMF, TMGI) (#1854 → PR #1883)
  - TMGIs and MBS sessions belong to the consumer that allocated or created them
    (TS 29.532 §5.2.2.3; #1863 → PR #1943)
  - A dropped ContextDelete leaves no notify token behind (#1930 → PR #1984)
  - A parked ContextDelete keeps its context's notify tokens until the context ends
    (TS 29.518 §5.6.2.4; #1985 → PR #2014)
  - The token cap never reclaims a parked context's token; held check atomic with the record (#2015
    → PR #2045)
  - Debug member join/leave and activate are the session creator's only (TS 23.247 §7.2.1.3; #1944 →
    PR #2057)
  - A cancelled ContextCreate frees its notify token (#2062 → PR #2067)
  - A ContextUpdate joins or terminates only the calling NF's nfcInstanceId (#2060 → PR #2070)
  - An aborted create parks its unrecorded AMF context (#2068 → PR #2074)
  - Aborted release retries park their undelivered deletes (#2075 → PR #2083)
  - ReleasedInd drop is one critical section; the fast-retry test records during the held delete
    (#2274 → PR #2281)
  - Tests:
    - The cancelled-pass re-park test asserts on its own record (#2175 → PR #2212)
    - No release-retry task outlives its test's lock; the #1817 tests assert per record (#1817,
      #2236 → PR #2245)
    - The #2015 cap tests run at small caps; the mint-race test fits its guard (#2015, #2266 →
      PR #2272)
- **eesd**
  - The EES registers as an AF and presents an NRF token to the SMF (TS 23.558 §6.2; #1529 →
    PR #1581)
  - Compare respTime (s) with maxRespTime (ms) in common units (TS 24.558 §5.2.2.2; #1384 →
    PR #1397)
  - EASServiceKPI uses the spec keys avail, avlStrg, connBand (#1388 → PR #1400)
  - The per-route OAuth2 gate honours registered callback exemptions (TS 33.501 §13.4.1; #1525 →
    PR #1552)
  - EndPoint carries no port member; the EES registers its uri (#1540 → PR #1578)
  - The EEC context relocation pull carries an NRF-issued token (TS 29.558 §10.2; #1664 → PR #1751)
  - Collections list only the caller's records; ECS registrations bound to their EES (#1937 →
    PR #2049)
  - ECS routes require a verified caller, by mTLS or a scoped token (#2050 → PR #2053)
  - The ECS reads the SBI profile once per request; refusal tests pin their rule (#2162 → PR #2173)
  - Tests:
    - Pin the certificate-decides rule, the renewal floor and the stale-timer guard; document [EES]
      NFTypes (#2226 → PR #2242)
- **easdfd**
  - The SBI listener follows NEXTGCORE_SBI_PROFILE, so production serves mTLS and OAuth2
    (TS 33.501 §13.1.0; #1677 → PR #1790)
- **dccfd**
  - The producer notificationURI carries a per-subscription token, admitted only from that producer
    (TS 33.501 §13.4.1; #1518 → PR #1747)
  - Coordination's producer subscriptions carry the NRF-issued token (TS 29.501 §4.4.1; #1663 →
    PR #1761)
  - A consumer subscribe cancelled mid-POST no longer leaks the producer subscription (#1755 →
    PR #1794)
  - A consumer subscribe cancelled before it answers is rolled back (#1808 → PR #1813)
  - Tests:
    - Isolate two tests from process-global state left by siblings (PR #430)
    - The data-management tests select the Dev SBI profile themselves (#1785 → PR #1801)
- **tsctsf**
  - Npcf_PolicyAuthorization carries the NRF-issued token (TS 29.500 §6.10.7; #1658 → PR #1742)
  - A failed or cancelled Npcf_PolicyAuthorization Create/Delete no longer orphans the PCF app
    session (#1754 → PR #1793)
  - Reconcile deletes that outlived their retry budget (#1817 → PR #1823)
  - Configs, ASTI and QoS/TSC sessions are managed by their creator (#1937 → PR #1969)
  - Serve admin/capability-change only on a loopback admin listener (#1971 → PR #1980)
- **pind**
  - Refuse --trust-caller-supi-header under the production profile (#1849 → PR #1886)
  - Restart-unique IDs; heartbeat and relay bound to the PIN path and the caller (#1873 → PR #1950)
  - An element's host is its authenticated registrant; verified token subject; random ID seed;
    guarded element GET (TS 23.542 §8.4; #1953 → PR #1967)
  - Consumer-Info wording after #2118: a test name and features.html (TS 29.500 §5.2.3.3.7; #2122 →
    PR #2143)
- **shared crates**
  - Shared NF metrics families and the AMF /metrics endpoint (#1334 → PR #1359)
  - Request-derived labels bounded, lock-free SBI recording, and the NRF /metrics endpoint (#1334 →
    PR #1364)
  - Make --kill fail loudly instead of exiting 0 without signalling anything (PR #180)
  - A corrupt NF state snapshot no longer destroys itself, in one shared store (#66 → PR #190)
  - Correct all four Paging IE ids (TS 38.413 §9.3.1; #69 → PR #340)
  - build_ng_setup_failure and build_initial_ue_message no longer drop input fields
    (TS 38.413 §9.2.6.3; #445 → PR #450)
  - A syntactically incorrect optional IE is absent, not a message failure (TS 24.501 §7.7.1; #630 →
    PR #764)
  - Every NF honours RUST_LOG the same way; a test keeps it so (#691 → PR #788)
  - Hex and percent decoders never panic on hostile input (#765 → PR #801)
  - Opaque and unknown optional IEs are framed by their own length (#784 → PR #829)
  - UPDS decoders follow TS 24.501 D.8.6 for unknown and repeated IEs (TS 24.501; #763 → PR #835)
  - EPS decoders ignore an unknown optional IE and keep walking (TS 24.301 §7.6.1; #810 → PR #895)
  - Every NF reads its config's logger.level -- RUST_LOG > --log-level > logger.level > info (#691 →
    PR #1022)
  - No NF logs a consumer's callback URI whole; the scanner enforces it (#1018 → PR #1047)
  - GlobalNgEnbId keeps its ngENB-ID length; ng-eNB targets match (PLMN, kind, value)
    (TS 38.413 §9.3.1.8; #876 → PR #1130)
  - EPS TAU Request, Detach Request, BRM Request and CS Service Notification read their optional IEs
    (#931 → PR #1173)
  - A Bit Rate past 4000000000000 is sent as 4000000000000 (TS 38.413 §9.3.1.4; #1163 → PR #1192)
  - Validate ueId type prefixes against the supported set (PR #1498)
  - A subscriber slice stored without an sd reads back as "no SD" (TS 23.003 §28.4.2; #1514 →
    PR #1533)
  - Bound every subscriber-store server selection at 1 s unless the URI sets one (#1462 → PR #1537)
  - A stored S-NSSAI SD must be exactly 6 hex digits (#1547 → PR #1584)
  - One shared reconciler backoff; pruned; cap and clear tested; eviction takes the oldest (#1994,
    #2029 → PR #2042)
  - A configured listener that cannot be bound is fatal at start-up under production (#2056 →
    PR #2063)
  - N26 is the documented exception to fatal-on-bind; the listener guard checks each call site
    (TS 23.501 §5.17.2.3; #2073 → PR #2088)
  - Concurrent persists never tear and publish in snapshot order; lapse DELETEs are bounded (#2148,
    #2151 → PR #2165)
  - Stale temporaries are swept at load; concurrent persists group-commit; a cross-process tear test
    (#2170 → PR #2181)
  - Tests:
    - Pin the #829 TV arms and UPDS first-instance / CR handling; UPDS docs (PR #890)
    - Eviction-proof log watches for the sbi log tests (#1360 → PR #1363)
    - The log-redaction guard reads a let initialiser to its real end (#1927 → PR #1965)
    - Log-redaction guard reads struct-literal, block and if-expression initialisers (#1966 →
      PR #2011)
    - The group-commit result map drains after concurrent persists with panicking leaders (#2188 →
      PR #2198)

#### User plane (upfd, GTP-U, PFCP)
- **upfd**
  - GTP-U path QoS monitoring (GPQM): Echo probes, RTT/2, Node Report (off by default)
    (TS 29.244 §5.24.5.2; #1389 → PR #1417)
  - N6 delay measurement (UN6DM): STAMP Session-Sender, Node Report N6DR (off by default)
    (TS 29.244 §5.33.8; #1389 → PR #1429)
  - Per QoS flow per UE QoS monitoring (QFQM), off by default (TS 29.244 §5.24.4.3; #1389 →
    PR #1451)
  - N9 I-UPF role, Transport Delay Reporting (IE 271) and GTPUPM per-flow delay
    (TS 29.244 §5.24.5.3; #1450 → PR #2197)
  - Scope PFCP peer-failure teardown to the peer that failed (TS 29.244 §6.2.6; PR #134)
  - Carry the QER's reflective-QoS and paging-policy markings onto the downlink header
    (TS 23.501 §5.7.5; #81 → PR #225)
  - Apply a Session Modification's rule operations instead of accepting them (#306 → PR #315)
  - Report data-plane stats on the TUN path (#581 → PR #589)
  - Periodic URR harvest no longer self-deadlocks (TS 29.244 §5.2.2.2.1; #724, #771 → PR #780)
  - McastContext lock-order inversion (#770 → PR #790)
  - Every usage report takes its usage and adjusts (not re-grants) quotas/thresholds
    (TS 29.244 §5.2.2.3.1; #819, #821 → PR #842)
  - A DL-tunnel modification updates the live session in place (#822 → PR #849)
  - The GTP-U Recovery value is ignored, not read as a restart (TS 29.281 §8.2; PR #873)
  - DL-tunnel move under the FAR lock; IPv6 gNB (#883 → PR #886)
  - Accept only Echo Responses that answer our Echo Requests (TS 29.281 §7.2.1; #887 → PR #896)
  - Periodic reports on the period schedule, empty periods reported, 1 s harvest
    (TS 29.244 §5.2.2.2.1; #772 → PR #951)
  - Time thresholds and quotas on measured time, evaluated on the harvest tick (TS 29.244 §5.2.2.2;
    #820 → PR #952)
  - Usage Reports carry Start/End Time, Duration Measurement and first/last packet times (#818 →
    PR #953)
  - Report N3 path failure and recovery in a PFCP Node Report (TS 29.244 §7.4.5.1; #935 → PR #958)
  - Downlink to an IPv6 gNB -- IPv6 OHC address and IPv6 GTP-U socket (#918 → PR #960)
  - A quota/threshold re-base cannot lose a concurrent packet (#902 → PR #962)
  - Accept PFCP session messages only from the associated CP function (security) (TS 29.244 §5.8.3;
    PR #968)
  - N3 over IPv6 in both directions (local F-TEID, Error Indication peer, outer Traffic Class)
    (TS 29.244 §8.2.3; #985 → PR #1125)
  - A rule creation/modification failure names the rule in a Failed Rule ID (#1154 → PR #1227)
  - Every data-plane drop names its reason (#1345 → PR #1351)
  - Drop lines keep UE addresses at debug (#1345 → PR #1355)
  - A new session is published only with the rules its Establishment created (TS 29.244 §5.2.1;
    #1348 → PR #1358)
  - Read the PFCP QER MBR/GBR in kbit/s, as the policer takes it (TS 29.244 §8.2.8; #1475 →
    PR #1476)
  - A refused path Node Report is not delivered; re-report the path state (TS 29.244 §6.2.9.2; #1513
    → PR #1531)
  - An Update QER changes only the IEs it carries; a short MBR/GBR is refused (#1478 → PR #1535)
  - A malformed Create PDR, FAR or URR rejects the Session Establishment (TS 29.244 §7.6.8; #1532 →
    PR #1586)
  - A missing rule ID is cause 66/67 with the ID, not 69 (#1598 → PR #1610)
  - A too-short PDR, FAR or URR ID refuses the request, not rule 0 (TS 29.244 §8.2.36; #1605 →
    PR #1615)
  - A short Precedence, FAR ID, URR ID or QER ID in a PDR is Mandatory IE incorrect
    (TS 29.244 §8.2.11; #1616 → PR #1656)
  - An Update PDR changes only what it carries, and a null FAR/URR/QER ID removes it
    (TS 29.244 §5.6.3; #1673 → PR #1675)
  - Every QER a PDR lists is enforced, and a null FAR ID in an Update PDR is refused (#1672 →
    PR #1685)
  - An Update PDR's new F-TEID, CHOOSE or UE IP moves the tunnel map and UE-IP binding (#1682 →
    PR #1729)
  - A rejected Session Modification takes no usage and writes no rule ID (TS 29.244 §6.3.3; #1741 →
    PR #1792)
  - TEIDs chosen for a rejected request go back to a real pool (TS 29.244 §6.3.3; #1815 → PR #1825)
  - QAURR beside a Query URR is rejected and applies nothing (#1816 → PR #1826)
  - A Query URR Reference is echoed in the usage reports its query triggers (TS 29.244 §5.2.2.3.1;
    #1835 → PR #1841)
  - An SMF-named F-TEID is reserved in the TEID pool, and a collision is refused (TS 29.244 §5.5.3;
    #1834 → PR #1843)
  - A retransmitted PFCP request gets its original response (#1851 → PR #1859)
  - A removed URR's final report answers a query that covers it (TS 29.244 §5.2.2.3.1; #1852 →
    PR #1923)
  - Every PFCP response goes through reply(); the dup cache's queue is bounded (#1898 → PR #1929)
  - A usage report's bytes and packets are one measurement; the harvest-race test forces its
    interleaving (TS 29.244 §5.2.2.3.1; #1902 → PR #1956)
  - An unknown TEID gets an Error Indication whatever its inner source (TS 29.281 §7.3.1; #2234 →
    PR #2257)
  - A GTPUPM period's round trip is its DL plus its UL; the I-UPF tests leave no process state
    behind when they fail (TS 29.244 §5.24.5.4; #2270 → PR #2282)
  - Answer a PFCP Session Establishment, Modification or Deletion once the change is in effect in
    the data plane (#2287 → PR #2289)
  - Queue an answer before its event is sent, and hold no report behind a Deletion's (#2301 →
    PR #2302)
  - A Session Deletion Response's final usage includes what the session forwarded while the deletion
    was applied (TS 29.244 §6.3.4.3; #2304 → PR #2305)
  - Drop upfd's self dev-dependency so `--features nextgcore-upfd/<feature>` applies, and fail CI
    when a profile build leaves a feature off (#2308 → PR #2310)
  - Honour the explicit Query URR IE, not only the QAURR flag (PR #428)
  - A library target, so a UPF runs in-process in other crates' tests (#2208 → PR #2231)
  - Tests:
    - The session-visibility test waits for its reader instead of hoping it runs (#1373 → PR #1376)
    - The reader thread is always joined; the forwarding target binds a free address (#1373 →
      PR #1379)
    - Deterministic pacing for the #1475 Session-AMBR test (#1475, #1487 → PR #1488)
- **gtp**
  - Command sequence numbers set the MSB (TS 29.274 §7.6; #727 → PR #792)
  - A lower SGW Recovery value is discarded, not a restart (TS 23.007 §18; #728 → PR #798)
  - S11 sequence numbers clear of legacy Command numbers; smfd counter bounded (TS 29.274 §7.6;
    PR #872)
  - One TS 29.274 Table 8.4-1 cause table in nextgcore-gtp; sgwcd and smfd wrong cause values fixed
    (TS 29.274; #1024, #1037 → PR #1038)
  - One GTPv1 cause table (TS 29.060 §7.7.1) in nextgcore-gtp; smfd's wrong copy removed
    (TS 29.060 §7.7.1; #1053 → PR #1055)
  - Paging-dependent bearer Requests get their own N3; MME/SGW/PGW windows nest at 50/54/60 s
    (TS 29.274 §7.6; #1228 → PR #1243)
- **pfcp**
  - Typed codecs for QoS-monitoring (242-248), GTP-U path (238-241, 271) and N6-delay (354-358) IEs,
    minimal-length UP Function Features (#1386 → PR #1411)
  - Complete the Cause table and stop failing whole messages on unknown values (TS 29.244 §8.2.1;
    PR #128)
  - Model Update/Remove QER and URR on a Session Modification (#304 → PR #305)
  - Give 5GS-TSN a wire, and correct 65 IE numbers (#321 → PR #327)
  - Path recovery Node Report uses the Path Recovery Report IE 187 (#957 → PR #969)

#### SBI and security
- Production SBI security profile on by default for the core NFs, outbound calls follow it (PR #188,
  PR #189); fail closed when an OAuth2 token cannot be obtained (PR #181); UDR audience binding
  (PR #182).
- nrfd: authenticated token requester (PR #185), persisted ES256 signing key (PR #184), x5c in the
  CCA bound to the NF Instance ID (PR #395); identity from a verified TLS peer certificate
  (PR #195).
- One NFProfile per startup (PR #394), deregister on shutdown and a validityPeriod-bounded discovery
  cache (PR #244), re-register on a 404 heartbeat (PR #437), evict a cached profile on transport
  failure (PR #438), redial a dead pooled connection (PR #565), resend to a peer restarted at a new
  address (PR #670), route SM Context Update/Release to the SMF holding the context (PR #679).
- §6.4.2.2 overload abatement by default (PR #383); OAuth2 overlay shows the secure posture
  (PR #391).
- Hybrid X25519MLKEM768 TLS under the `pqc-tls` feature (PR #30).
- webui no longer returns subscriber keys, authenticates `/api`, and has no default admin (PR #179);
  SQN stored as BSON Int64 (PR #137).
- **Breaking:** udrd serves the AuthenticationSubscription resource
  (`.../authentication-data/authentication-subscription`: K, OPc/TOPc, SQN) only to a token that
  also carries its TS 29.505 resource scope. GET needs
  `nudr-dr:subscription-data:authentication-subscription:read`; PATCH and the provisioning PUT need
  `...:modify`. Anything else is refused `403 insufficient_scope` before anything is read (#1811 →
  PR #1824, TS 33.501 §13.4.1). udrd registers `allowedOperationsPerNfType` on `nudr-dr` that grants
  the two scopes to the UDM only, and nrfd grants resource scopes per TS 29.510 Table 6.1.6.2.3-1
  NOTE 11. Upgrade impact:
  - Upgrade nrfd and udmd with or before udrd. An older NRF drops the resource scope, and an older
    udmd does not request it. Either way udrd refuses the UDM's GET with 403, so 5G AKA fails and
    registrations stop.
  - The provisioning PUT, with OAuth2 on, needs a token carrying `:modify`. The NRF grants that only
    to a UDM.
  - A UDM reached through an SCP in Model D without attestation loses AKA (403). With no
    `3gpp-Sbi-Client-Credentials` from the consumer, the SCP's token is SCP-attested, and the UDR
    grants the SCP `nudr-dr` only. No shipped stack routes UDM to UDR through the SCP: udmd sends
    Nudr directly. The SCP's `trust_requester_identity` (code-only, off) would assert the consumer's
    identity unattested. That lets any SCP client claim to be a UDM and obtain a K-read token, so
    leave it off.
  - A UDR registered with a custom `allowedOperationsPerNfType` must list every NF type it serves
    with its scopes. A type left out is barred from `nudr-dr` entirely.
- **Breaking:** nrfd refuses NFRegister / NFUpdate / NFDeregister from a caller with no verified
  client certificate identity (`urn:uuid:` URI SAN, TS 33.310 §6.1.3c.3), plaintext included:
  `400 INVALID_CLIENT`, nothing stored (#1617 → PR #1655, PR #1690, PR #1696, PR #1710, PR #1740,
  PR #1752, PR #1778, PR #1787, PR #1799, PR #1827). There is no opt-out. Every shipped stack
  (compose, Kind, EKS overlays, Helm) already presents NF certificates; a cleartext NRF now serves
  discovery and tokens only, and WARNs at startup. The d445a scenario's probe consumers register
  from a `probe` sidecar on the nrf pod with their own certificates (rows `probe-af`,
  `probe-nwdaf`). An NRF that does not register itself drops its own entry restored from the state
  file. Tests that run a real nrfd use `nextgcore_sbi::test_support::DevPki`.
- The compose stacks run NF -> NRF over TLS (#1617). Each stack's NRF serves TLS on its one SBI
  listener and asks every client for a certificate (`client_auth: optional`). A new one-shot
  `sbi-tls` service issues the dev PKI (`certs/generate-dev-certs.sh`) into a volume only it mounts,
  then gives each NRF client its own volume with its certificate and its key, `0400` and owned by
  that container's user. Every NRF client dials `https://` with `NEXTGCORE_NRF_TLS_CA` /
  `_CLIENT_CERT` / `_CLIENT_KEY` and pins the nfInstanceId its certificate names, the nextgsim AFs
  of the demo stacks included (new `nf-identities.txt` rows). No NF bind-mounts `docker/rust/certs/`
  any more, and the inert `TLS_CERT` / `TLS_KEY` / `TLS_CA` variables are gone. `nextgcore-core` now
  ships `openssl`. A client still dialling `http://` the NRF fails at the TLS handshake: point it at
  `https://` and give it the CA.
- The Kubernetes deployments run NF -> NRF over TLS too (#1617): the Kind manifests (`k8s/`), every
  EKS profile with an NRF, and the demo overlays. The NRF's `nrf.yaml` serves TLS with
  `client_auth: optional`. `k8s/deploy.sh` and `deploy-eks.sh` run the new `k8s/nf-tls-secrets.sh`,
  which issues the Secrets for each NRF client and the NRF (its certificate, key and the CA
  certificate; never the CA key) under names versioned by their CA (`nf-tls-<name>-<version>`),
  keeps them on a re-run while they are current, and never modifies a version in use, so a failed or
  interrupted re-issue leaves the stack on its CA. Each NRF client mounts only its own Secret
  (`0440`, pod `fsGroup`), dials `https://`, sets `NEXTGCORE_NRF_TLS_CA` / `_CLIENT_CERT` /
  `_CLIENT_KEY` and `NEXTGCORE_NRF_TLS_SERVER_NAME=nrf` (the URIs name the cluster FQDN; `nrf.crt`
  names `DNS:nrf`), and pins the nfInstanceId its certificate names; the NRF pins its own. New
  `nf-identities.txt` row `gnb-exporter` (the d441a gNB congestion exporter). The demo scripts that
  curl the NRF use `https://nrf:7777` with `--cacert`. `deploy-eks.sh`'s data-plane UPF swap now
  keeps the volumes a sidecar mounts. `check-nf-identities.py --k8s` (CI `manifests`) checks every
  rendered kustomization. A client still dialling `http://` the NRF fails at the TLS handshake.
- The Helm chart runs NF -> NRF over TLS (#1617). Its NRF serves TLS with `client_auth: optional`;
  every NF dials `https://<release>-nrf...` and mounts Secret
  `nf-tls-<nf>-<global.nrfTls.secretVersion>` (`0440`, pod `fsGroup`) with `NEXTGCORE_NRF_TLS_*` and
  server name `global.nrfTls.serverName` (default `nrf`). Every NF, the NRF included, now pins a
  derived `nfInstanceId` (the AMF's is unchanged for the same `global.siteId`), overridable per NF
  with `<nf>.nfInstanceId`, and the rendered ConfigMap `<release>-nf-identities` lists each NF's ID
  and type. The new `deploy/helm/nf-tls-secrets.sh` issues the dev Secrets for those IDs and prints
  the version; production PKIs issue each NF a certificate naming its `urn:uuid` (also required for
  `global.sbiProfile=production` with OAuth2, #1667 → PR #1749). `k8s/nf-tls-secrets.sh` gains
  `--ids` (another identity table) and `--prune <namespace> <version>`, which deletes superseded
  Secret versions unless something still mounts them. **Breaking for Helm users:** the render fails
  with an empty `global.siteId` unless every `nfInstanceId` is pinned (the `lookup` fallback to the
  kube-system UID is gone: it was empty under `helm template`, so certificates would name IDs the
  install does not pin; to keep an AMF ID derived that way, pin `amf.nfInstanceId`);
  `global.sbi.scheme` other than `https` fails the render; a pinned `<nf>.nfInstanceId`,
  `amf.nfInstanceId` included (which used to accept any string), must be a lower-case UUID version 4
  (TS 29.571 §5.3.2); the NRF and every NRF client refuse `replicas > 1`, and the clients roll out
  with strategy Recreate. `check-nf-identities.py --helm` (CI `manifests`) checks the renders and
  refusals.
- The image HEALTHCHECK works (#1617). `Dockerfile.core` probed
  `curl -sf http://localhost:7777/health`, an HTTP/1.1 request the h2-only SBI server never answers,
  so a plain `docker run` of any NF image reported unhealthy, and the NRF now serves only TLS. The
  new `/usr/local/bin/nf-healthcheck` asks for `/health` over HTTP/2: h2c first, then TLS verified
  against `/etc/nextgcore/certs/ca.crt` as `nrf` for the NRF (`NF_HEALTH_TLS_NAME` / `_TLS_CA` /
  `NF_HEALTH_ADDR` / `_PORT` for others); it never skips verification. The compose stacks and the
  Kubernetes probes keep their own checks.
- The Kubernetes e2e checks NF -> NRF over TLS (#1617): `k8s/e2e-test.sh` and
  `deploy/eks/e2e-internet.sh` (every profile with an NRF, so every `k8s/demo-check.sh` run) run the
  new `k8s/nrf-tls-gate.sh`: each core NF type REGISTERED at the NRF and
  `nrf_nf_management_unverified_total` 0 at registration and after heartbeats, read inside the NRF
  pod. `check-nf-identities.py --helm` renders NOTES.txt offline (no kube context is ever
  contacted), and CI pins helm v3.17.0.
- **sbi**
  - One shared bounded per-peer sweep; nefd, udmd and lmfd passes migrated (#2186 → PR #2216)
  - Percent-encode SBI query parameters, so structured discovery factors survive Uri::parse (#101 →
    PR #201)
  - Decode query params, react to overload, drain on stop, keep repeated headers (#65 → PR #272)
  - Serve a pre-bound listener so no test port is unbound before use (#313 → PR #319)
  - Preserve the request authority beside the path, not inside it (TS 29.500 §6.10.7; #259 →
    PR #382)
  - A peer's DateTime never panics the RFC 3339 parser (#881 → PR #856)
  - A request cut off mid-body is never dispatched as a complete one (#867 → PR #1017)
  - Log HTTP/2 connection ends with the peer and a level (#1338 → PR #1339)
  - Test the TLS probe path, back off on accept errors (#1338 → PR #1342)
  - Retry a failed initial NFRegister with bounded backoff (TS 29.510 §5.2.2.2.1; #1482 → PR #1574)
  - bound_listener and down_port never reissue a port within the process (#1640 → PR #1646)
  - Every NF installs its outbound OAuth2 client under the production profile (#1665 → PR #1732)
  - Peripheral NF peer clients follow the SBI profile (#1666 → PR #1735)
  - A producer's 401 invalid_token evicts the cached OAuth2 token and resends once (#1676 →
    PR #1767)
  - publish_cca_public_jwk writes the trust-store entry atomically (#1684 → PR #1768)
  - Each OAuth2 bearer refusal gets its own status and challenge (TS 29.500 §6.7.3; #1766 →
    PR #1779)
  - NfType::Mbsmf is "MB_SMF" on the wire, as TS 29.510 spells it (TS 29.510; #1680 → PR #1781)
  - The token fetch, the JWKS fetch and the shared clients read answers with a bound
    (TS 29.510 §6.3.5.2.2; #1681 → PR #1788)
  - Every NF advertises the scheme its SBI listener serves in its NFProfile (TS 29.510 §6.1.6.2.3;
    #1791 → PR #1805)
  - Every NF's SBI listener follows NEXTGCORE_SBI_PROFILE (#1795 → PR #1845)
  - The token-failure log redacts the request URI (#1867 → PR #1904)
  - Redirect and alternate targets pass a target check before any dial (#1915 → PR #1921)
  - Subscriptions are managed only by the consumer that created them, in every NF (#1865, #1909 →
    PR #1936)
  - Redirect targets unmap IPv4-mapped IPv6 and refuse unbracketed IPv6 (#1932 → PR #1977)
  - An encoded `/` inside a path segment is accepted again; empty and dot segments stay refused
    (#1939 → PR #1989)
  - A persistent invalid_token backs off the evict-and-resend (#1986 → PR #2019)
  - The invalid_token backoff is keyed by the refusing producer instance (#2023 → PR #2030)
  - Bound the per-instance invalid_token backoff, key it by nfinst, ignore a mismatching Producer-Id
    (TS 29.500 §5.2.3.2; #2031 → PR #2043)
  - An untyped certificate is no identity under production; ausfd freezes unbound contexts (#2065 →
    PR #2089)
  - A certificate naming a relay type plus another NF type is the consumer's; udrd on the shared
    verified_nf_type (TS 33.310 §6.1.3c); #2113, #2138 → PR #2123)
  - The verified-NF-type cache keys on the NRF URI; type isolation pinned (#2120 → PR #2134)
  - Only the NRF, or an SCP with the subscription's token, may deliver NFStatusNotify (#2172 →
    PR #2177)
  - One NEF profile for nefd and nrfd's tests; the startup path pinned to start_serving (#2178 →
    PR #2189)
  - NF-type gates on the shared verified-NF-type rule; untyped certificates are logged (#2082 →
    PR #2195)
  - One NF type per certificate; eesd on the shared rule (TS 33.310 §6.1.3; #2210 → PR #2218)
  - The serial multi-peer reconcilers run on the shared sweep (#2223 → PR #2255)
  - CI diagnoses the next failure after the simulator fix (PR #411; confirms
    NextgCoreLab/nextgsim#197)
  - Admit token-less notifications on registered callback routes (TS 33.501 §13.4.1; #1421 →
    PR #1519)
  - One verified-NF-type rule, cached, on a shared NRF client (#2097, #2099 → PR #2117)
  - Tests:
    - Assert stop()'s drain ordering instead of a wall-clock bound (#326 → PR #334)
    - Tests that dial a dead port use one no bind(:0) can be handed (#1316 → PR #1320)
    - A changed NRF URI asks the new NRF, end to end; nf_type_key's comment gives the real reason
      (#2139 → PR #2166)
    - The NFStatusNotify guard checks per route and catches renamed receivers; amfd SCP token cases
      (#2179 → PR #2187)
- **scpd**
  - Mint the delegated Model D token for the consumer, not the SCP (TS 33.501 §13.4.1.3.2; #101 →
    PR #212)
  - Production forwarding is https-only with the SCP's own client certificate (TS 33.501 §13.4.1.2;
    #1868 → PR #1889)
  - Caller-identity headers are the SCP's own (#2080 → PR #2095)
  - 3gpp-Sbi-Consumer-Info is forwarded and never an identity; the NRF allowlist exemption is
    key-path scoped (TS 29.500 §5.2.3.3.7; #2103 → PR #2118)
  - Tests:
    - Drive the circuit breaker by an explicit clock, not a 200 ms window (#1392 → PR #1604)
- **seppd**
  - Refuse the N32 lab flags under the production profile (TS 33.501 §13.2.2.2; #1848 → PR #1881)
  - N32-f forwards only to https targets inside this PLMN, with TLS material; one test lock
    (TS 23.003 §28.2; #1870 → PR #1901)
  - N32-c claims bound to the peer certificate's FQDN; bounded n32f-error, PRINS kid state and
    exporter secrets (TS 33.310 §6.1.4a); #2076, #2087 → PR #2092)
  - Replacement prune tested, secret after node allocation, no context-existence oracle (#2096 →
    PR #2110)
  - A foreign n32f-terminate takes the unknown context's path, not just its answer (#2112 →
    PR #2135)
  - Tests:
    - The foreign n32f-terminate test compares headers and every log line, with and without a
      certificate (#2137 → PR #2146)
- **crypt**
  - Tests:
    - Pin milenage_opc argument order to the TS 35.208 vector (TS 35.208; PR #144)

#### Deployment
- **Operational change:** smfd registers with the NRF as `UNDISCOVERABLE`. It turns `REGISTERED`
  only once the N4 association its new sessions use is up, and goes back to `UNDISCOVERABLE` while
  that association is down (TS 29.510 Table 6.1.6.3.7-1, §5.2.2.3.2). A restarted SMF is no longer
  discovered before it has a UPF.
  - amfd re-selects an SMF on a 504 UPF_NOT_RESPONDING within the #796 window, instead of answering
    5GSM `#26`.
  - upfd holds a Setup from an address its host-named PFCP allowlist does not list, while the names
    are re-resolved off the receive task, and judges it against the fresh answer. Still fail-closed
    (#1112 → PR #1115).
- smfd answers PFCP Node Reports and acts on user plane path failure and recovery; a path still down
  after `SMF_UP_PATH_FAILURE_HOLD_SECS` (default 120 s) releases its sessions with 5GSM cause `#39`
  (#994 → PR #1028).
- **Operational change:** smfd, sgwcd, upfd, sgwud and mbsmfd refuse to start when the local clock
  reads before 2020-01-01, because their PFCP Recovery Time Stamp, now NTP-era seconds per
  TS 29.244 §8.2.65 (#995 → PR #1004), would be wrong. On RTC-less hosts, start them after
  `time-sync.target`, give the pod an NTP-wait init container, or rely on the restart policy
  (PR #1040). See the configuration overview, "A set clock is required". 0.2.0 does not read a 0.1.x
  peer's Unix-seconds stamp: upgrade the user plane, then the control plane, in one window. See
  "Upgrade notes" above (#1033).
- EKS overlay for the matched-pair E2E on a shared cluster (PR #127), image tags by git SHA
  (PR #146, PR #431), rollout reporting (PR #439).
- `deploy/eks` script interface `PROFILE=5g|epc|6g` (PR #656), `e2e-internet.sh` UE-to-internet
  check (PR #660), re-runs keep live MongoDB storage and UPF data-plane modes (PR #663), 5G peers
  addressed by Service name with the pinned-peer restarts dropped (PR #681).
- k8s base advertises pod IPs and seeds idempotently (PR #135); the Helm chart renders a working 5GC
  control plane (PR #136); SBI-profile opt-out fixed in k8s/Helm (PR #432).
- Docker: UDR durable state on by default (PR #194), PGW-C/PGW-U deployed for S5/S8 (PR #385),
  pinned builder toolchain (PR #138), scoped build-context ignore (PR #140).
- udmd's durable state file (#1836 → PR #1855) gets a volume on Kubernetes (#1885 → PR #1920). The
  Helm chart's `udm.durableState` (off by default) mounts a ReadWriteOnce claim, or an emptyDir, at
  `/var/lib/nextgcore` and sets `NEXTGCORE_UDM_STATE_FILE`; the kustomize components
  `k8s/components/udm-durable-state[-emptydir]` do the same for `k8s/`, and
  `UDM_DURABLE_STATE=pvc|emptydir` for `deploy-eks.sh` (gp3; `auto` keeps the live mode). One writer
  per file: one `Recreate` replica, and the chart refuses `udm.replicas > 1` or a ReadWriteMany
  claim with durable state on. An emptyDir survives a container restart, not a pod reschedule. CI
  renders every mode offline and checks the volume, mount and env appear only when enabled.
- The `docker/webui` image runs on Node 22 LTS (was the end-of-life Node 19) as the `node` user, and
  no longer downloads the docker-compose-wait binary at build time. Order its start after MongoDB
  with compose `depends_on` health conditions (#420 → PR #1301).
- A configuration file that does not parse now fails startup with the parse error, where it was
  ignored and the daemon fell back to its defaults (loopback binds among them). Affects amfd, nrfd,
  ausfd, bsfd, nssfd, pcfd, udmd, udrd, smfd, dccfd, eesd, lmfd, mbsmfd, nsacfd, nwdafd and pind. A
  missing file is still no configuration (#1312 → PR #1317).
- dccfd, eesd, lmfd, mbsmfd, nsacfd, nwdafd and pind bind `<nf>.sbi.server[0]` from their YAML when
  `--sbi-addr` / `--sbi-port` are not given; the flags still win (#1312).
- **ausfd, bsfd, nssfd, pcfd, udmd and udrd: `--sbi-addr` / `--sbi-port` now beat
  `<nf>.sbi.server[0]`**, which used to override them; the order is the flags, then the YAML, then
  `127.0.0.1` (#1312). No shipped deployment passes the flags, so none changes its bind.
- The SBI host registered with the NRF and put in callback URIs is set apart from the bind (#1312):
  `--sbi-advertise`, else `NEXTGCORE_SBI_ADVERTISE`, else `<nf>.sbi.server[0].advertise`, else the
  bind address when it is not a wildcard. A wildcard is never advertised: an NF that binds `0.0.0.0`
  or `::` with nothing to advertise does not register with the NRF, and logs why. pcfd then also
  publishes no self identity, so it builds no callback URI, absolute resourceUri or BSF PcfBinding
  endpoint on the wildcard (each is skipped). Applies to ausfd, bsfd, nssfd, pcfd, udmd, udrd,
  dccfd, lmfd, mbsmfd, nsacfd and nwdafd, and to eesd's ECS registration. The k8s manifests, the EKS
  profiles (which build on them) and the Helm chart set `NEXTGCORE_SBI_ADVERTISE` to the pod IP for
  the first six.
- Every NF's NFProfile puts its advertised host where its type belongs (TS 29.510 §6.1.6.2.2, #1324
  → PR #1328, PR #1375): an IPv4 literal in `ipv4Addresses`, an IPv6 literal (unbracketed) in
  `ipv6Addresses`, an FQDN as `fqdn`, and each NFService `ipEndPoints` entry as `ipv4Address`,
  `ipv6Address`, or port only for an FQDN. Before, an IPv6 or FQDN advertise host went into
  `ipv4Addresses` and gave the NRF an invalid profile. One helper, `nextgcore_sbi::nf_addressing`,
  serves amfd, ausfd, bsfd, dccfd, easdfd, lmfd, mbsmfd, nefd, nrfd, nsacfd, nssfd, nwdafd, pcfd,
  smfd, tsctsf, ucmfd, udmd, udrd and upfd, and their self NF instances. IPv4 profiles are
  unchanged. The consumers read a peer's address the same way: an endpoint's `ipv4Address` or
  `ipv6Address`, else the service's or the NF's `fqdn`, `ipv4Addresses` or `ipv6Addresses`. Before,
  almost all of them read only IPv4, so an IPv6 or FQDN peer could not be resolved (amfd, ausfd,
  dccfd, lmfd, mbsmfd, nssfd, pcfd, smfd, tsctsf, udmd, and `NfInstance::endpoint_for`). upfd's N3
  `interfaceUpfInfoList` entry carries `ipv4EndpointAddresses`, `ipv6EndpointAddresses` or
  `endpointFqdn` by type, and pcfd's PcfBinding `pcfIpEndPoints` uses `ipv6Address` for an IPv6 host
  and `pcfFqdn` for an FQDN.
- **amfd, smfd, nefd and ucmfd refuse to start on a wildcard SBI bind with nothing to advertise**,
  where they put `0.0.0.0` (amfd, nefd, ucmfd), `127.0.0.1` or `::` (smfd) in the callback URIs,
  `Location` / resource URIs and NFProfiles they hand peers (#1322 → PR #1323, PR #1332). The
  advertised host is `NEXTGCORE_SBI_ADVERTISE` (and `--sbi-advertise` for nefd and ucmfd), else
  `<nf>.sbi.server[0].advertise` (amfd, smfd), else the bind when it is not a wildcard.
  `SMF_SBI_ADVERTISE_URI` and nefd's `--notify-base` still win, and are refused when they name no
  host or a wildcard. amfd's callback URIs now follow `amf.sbi.server[0]` too; they used
  `AMF_SBI_ADDR` or `127.0.0.1` even when the YAML set the bind. easdfd and tsctsf take
  `--sbi-advertise` and skip NRF registration rather than register a wildcard. pcfd no longer sends
  a BSF PcfBinding when it has no advertised host (logged once). The k8s, EKS and Helm manifests set
  `NEXTGCORE_SBI_ADVERTISE` to the pod IP for amf and smf as well. No shipped deployment binds these
  NFs to a wildcard with nothing to advertise.
- The inert `metrics.server` blocks are gone from the shipped configs and both ConfigMaps: no daemon
  read them. The metrics listeners are set by environment variables, listed in
  `docs-book/src/observability.md` (#1312).
- The shipped-config parse tests also parse each NF config as the Helm chart renders it; CI installs
  helm for them (#1312 → PR #1321).
- An IPv6 SBI address goes in square brackets in every URI a daemon builds from it
  (RFC 3986 §3.2.2): pcfd's apiRoot and callback URIs; the apiRoot or self/callback base of amfd,
  ausfd, lmfd, nefd, nrfd, nwdafd, smfd, ucmfd, udmd and udrd; seppd's N32f forward URI; and the SBI
  client's and SCP's base URI and connect address. Before, an IPv6 address gave
  `http://fd00::1:7777/...`, which is not a valid URI. The shared helper
  `nextgcore_sbi::uri_encode::uri_authority` does the bracketing (#1277 → PR #1300). The URIs its
  first change missed, and the bind-address parse, are covered by the listen-address entry below
  (#1298 → PR #1306).
- Every daemon's listen addresses accept an IPv6 address, bracketed or not:
  - the SBI bind of amfd, ausfd, bsfd, dccfd, easdfd, eesd, lmfd, mbsmfd, nefd, nrfd, nsacfd, nssfd,
    nwdafd, pcfd, pind, smfd, tsctsf, ucmfd, udmd and udrd;
  - smfd's PFCP bind, easdfd's DNS/UDP bind, amfd's N26 bind and the metrics servers. Before,
    `format!("{addr}:{port}")` made `fd00::1:7777`, which is not a socket address, and the daemon
    failed at startup. Something that is not an IP literal is still refused at startup with an error
    naming the value, and never replaced by a wildcard. The defaults are unchanged. The remaining
    unbracketed URIs are bracketed as well: nwdafd's NRF callback, seppd's N32f client URI and local
    apiRoot, and scpd's forward target URI and its client, OAuth2-client and circuit-breaker keys.
    An IPv6 producer behind the SCP is now reached (#1298 → PR #1306).
- **eks**
  - PROFILE=epc on EKS (nextg-epc), kernel SCTP S1, internet e2e and restart recovery (PR #711)
  - PROFILE=6g, the 6G feature build in nextg-6g, with a feature smoke (#1325 → PR #1333)
  - Binaries check before STS, per-profile build hint; amf-probes comment (#716, #717 → PR #777)
  - e2e-internet.sh finds the UE's uesimtun* interface (#1326 → PR #1327)
  - A 6g build hint, a reused capture container, and an NES probe (#1325 → PR #1340)
  - Re-check not-Ready replacements before failing the deploy (#1353 → PR #1354)
  - Correct the README against main and document PROFILE=epc operations (PR #712)
- **k8s**
  - Stop seeding the admin/1423 WebUI account (#692 → PR #698)
  - EKS release fixes: no conflict markers in the UPF manifest (and a CI job that refuses them), the
    gNB/UE image build context, and the Grafana admin Secret (#1098, #1099, #1100 → PR #1104)
  - Every Service is ClusterIP; CI fails on any published port (#1365 → PR #1366)
  - deploy.sh stops on a failed Secret lookup instead of taking it for absent (PR #1380)
  - Every netcat wait probe sets a 2 s connect timeout with `-w 2` (#1506 → PR #1572)
  - Rollout waits fail fast on a crash-looping pod (#1651 → PR #1671)
- **deploy**
  - The exposure check scans List items and ephemeralContainers (#1365 → PR #1370)
  - helm and k8s provision the AMF in nrf.nf_set_allowlist (TS 23.003 §2.10.1; #2052 → PR #2064)
  - Quote and validate the chart's PLMN, refuse a numeric MCC/MNC (#2069 → PR #2114)
  - An empty or non-string global.sbiProfile fails the render, not dev (#2069 → PR #2130)
  - A null sbiProfile renders dev; every dev alias is render-tested (#2136 → PR #2150)
- **docker**
  - Start eesd without the removed --nrf-uri, so the ees container comes up (#694 → PR #707)
  - Certificate identities for nextgsim's SBI round-trip client (PR #2294)
  - Host publishes are loopback by default, the RAN by NEXTGCORE_RAN_PUBLISH_ADDR (PR #976)
- **webui**
  - --insecure-dev is refused under the production SBI profile (#1871 → PR #1908)
  - WEBUI_INSECURE_DEV is honoured only under the dev SBI profile (TS 33.117 §4.2.5.1; #1913 →
    PR #1968)
  - Mongoose debug logging is dev-profile only and redacts key material (#1970 → PR #1982)
  - Mongoose debug redactor gaps (#1983 → PR #2004)
  - Debug-redactor leftovers: toJSON, guard subdirectories and variable keys, create-admin DEBUG
    (#2006 → PR #2018)
  - The debug redactor redacts an account's password hash and salt (#2021 → PR #2026)
- **monitoring**
  - A MongoDB exporter, and MongoDbDown back on a real series (#1369 → PR #1378)

#### CI and release
- Cross-repo E2E runs nightly (PR #378); a nightly gate on the 0.2.0 UE flows (PR #651).
- Each E2E run records the (nextgcore, nextgsim) commit pair it validated (PR #425); a release is
  cut by promoting an E2E-validated pair (PR #426).
- A failed NF image build fails `docker-build` (PR #424); every cargo feature compiles and CI checks
  all features (PR #466); EPC bring-up asserted on real readiness (PR #381).
- Releases publish their container images to Docker Hub (#420). On a version tag, `release.yml`
  pushes every image in `docker/release-images.json` as `<namespace>/<image>:<version>`, then moves
  `latest` once every versioned push has succeeded. The images are `nextgcore-core`, one
  `nextgcore-<nf>` per daemon (28) and `nextgcore-webui`. nextgsim publishes its gNB, UE, eNB and
  LTE UE images the same way. Publishing needs the `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`
  repository secrets, and is skipped with a notice without them. A CI check fails when a daemon,
  Dockerfile or deployed image is missing from the list. See `docs/ci-and-release.md`, "Docker Hub
  images".
- **ci**
  - Every queried series is exported, promtool-checked; all scrape targets up (#1334 → PR #1371)
  - Assert the gNB TEID value, not a log sentence PR #222 renamed (PR #433)
  - Two e2e-test.sh assertions that could never pass, so ./e2e.sh exits 0 again (#697 → PR #706)
  - The series check takes names only from exposition code (#1334 → PR #1372)
  - The series check reads only metric-name positions (#1334 → PR #1374)
  - The #403 Service Request step asserts what TS 29.518 owes a same-cell return (TS 29.518; #403,
    #1734 → PR #1738)
  - Swap headroom for the jobs that run the release builder (PR #2295)
  - Clear warn-level lints outside amfd/smfd (PR #625)
  - Serial smfd step keeps workspace features; explain a test-lock abort (PR #793)
  - Workspace clean on all targets; CI gates on -D warnings (#643 → PR #915)
  - Lint and test the kernel-sctp build; box NgapTransport's userspace variant (PR #1094)
  - Test and lint the 6G / research features; fix http3 test lint (PR #1108)
  - Acceptance leg, GTP-U path and N6 delay under tc netem (nightly) (TS 29.281 §7.2.2; #1389 →
    PR #1432)
  - Least-privilege CI token, every action SHA-pinned, mdBook refuses a missing chapter (#2185 →
    PR #2192)
  - Bump docker/login-action from 4.7.0 to 4.8.0 (PR #2199)
  - Bump actions/configure-pages from 5.0.0 to 6.0.0 (PR #2200)
  - Bump azure/setup-helm from 4.3.1 to 5.1.0 (PR #2201)
  - Bump actions/download-artifact from 4.3.0 to 8.0.2 (PR #2202)
  - Bump actions/checkout from 4.4.0 to 7.0.1 (PR #2203)
  - Bump actions/upload-artifact from 4.6.2 to 7.0.2 (PR #2204)
  - Bump azure/setup-kubectl from 4.0.1 to 5.2.0 (PR #2205)
  - Real-binary smfd + I-UPF/PSA upfd per-flow delay run (#2222 → PR #2264)
  - Nightly per-flow delay run: a validated RUN_ID, cleanup by label, a stale sweep (PR #2275)
  - Nightly per-flow delay run: a renewed lease, CLEAN_UNSTAMPED spares live runs, lease errors told
    apart (PR #2286)
  - Bump actions/deploy-pages from 4.0.5 to 5.0.1 (PR #2293)
  - With the simulator fix, the UE reaches CM-IDLE; the #403 E2E now stops at the resume (#403 →
    PR #412; confirms NextgCoreLab/nextgsim#199)
  - With the simulator fix, the UE sends a real RRCResumeRequest1; the #403 E2E now stops at the
    resume not completing (#403 → PR #413; confirms NextgCoreLab/nextgsim#201)
  - The SERVICE REQUEST fire point is proven, and the #403 coverage is now a blocking check (#403 →
    PR #414)
  - Tests:
    - The SERVICE REQUEST Namf fire-point assertion (#403 → PR #404; blocked on
      NextgCoreLab/nextgsim#197)
    - Network-rereg notifies the deregCallbackUri the AMF registered (#947 → PR #950)
    - Surface a lost PDU session where it happens, and keep the evidence (PR #2297)
- **docs**
  - Updates to README.md (PR #121)
  - WEBUI_BIND_ADDR for the docker/webui image; derive check reads one-line variants and key
    newtypes (PR #1016)
  - Build the mdBook in pages.yml with mdBook 0.5.4; docs/book is no longer committed (#2168 →
    PR #2183)
  - A first draft of this changelog section (PR #690)
  - Align nextgcore docs with main before 0.2.0 (PR #696)
  - global.siteId first for the AMF id salt; CI checks the replicas>1 refusal (#753 → PR #860)
  - Owner binding coverage, NF-set limit and SCP fail-closed rule (#1937 → PR #2061)
  - Rebuild the committed book from docs-book; pin.md's token-sub wording (#2145 → PR #2167)
- **tests**
  - Tests:
    - One shared ephemeral-port helper instead of 21 hand-rolled copies (PR #143)
    - Shared NfSpawn waits for the bind and respawns on a lost port (#1521 → PR #1575)
    - Tests for six unguarded behaviours (upfd TSC gate, amfd and dccfd test locks, nrfd restore
      strip, dccfd claim reuse, udmd AMF cache), each revert-verified (#1822 → PR #1838)

#### Fuzzing
- `src/fuzz` builds as its own workspace and every target drives the real decoders, including the
  generated NGAP/S1AP/NRPPa/LPP codecs (PR #599).

#### SCTP
- The patched pure-Rust `sctp-proto` lives in `src/vendor/sctp-proto` and the userspace backend
  carries the PPID verbatim (PR #468); the kernel backend reassembles partial deliveries until
  `MSG_EOR` (PR #517), pins its structs against libc's ABI (PR #429, PR #442); the dead userspace
  client was removed and the kernel client kept (PR #441). Diameter over kernel SCTP behind a
  default-off feature (PR #151).
- The userspace server reads every readable inbound stream (TS 38.412 §7; #864 → PR #1116)
- Rate-limit out-of-the-blue answers; §8.4 rules inspect every chunk (#1142 → PR #1246)
- The kernel SCTP notification types are `<linux/sctp.h>`'s, so close and restart notifications are
  recognised (#1297 → PR #1303)
- Tests:
  - The flood test reads each ABORT as it comes (#1142 → PR #1259)

#### 6G research prototypes (feature-gated, off by default)
- HTTP/3 SBI transport spike (PR #28), ISAC sensing pipeline (PR #29), NTN timing advance (PR #31),
  compute-aware UPF selection (PR #34), per-NF energy metrics (PR #36), intent-driven policy loop
  (PR #38), network-state snapshot (PR #39), NWDAF inference with an ONNX subset (PR #40), slice-SLA
  observe loop (PR #41).

#### Removed
- Hand-written codecs: E1AP/F1AP/XnAP modules in `nextgcore-asn1c` (PR #459), the hand-written LPP
  codec and its UPER engine (PR #563), the hand-written NRPPa codec (PR #527), the hand-written S1AP
  oracle (PR #560).
- Dead code that read as working: the udmd state-machine SBI half (PR #262) and a second Nudm
  implementation (PR #243), bsfd/nwdafd registries (PR #245), upfd rule and session models (PR #336,
  PR #342), seppd security modules (PR #271).

#### Fixed (test isolation)
- Process-global test locks declared beside their globals and fixtures in per-process temp dirs
  (PR #314, PR #367, PR #369, PR #567, PR #568, PR #604, PR #610, PR #615, PR #642, PR #674).

</details>

### Validation
- Validated by the nextgcore CI run named as `validated_run_id` in the GitHub release's Provenance
  table. The release contains the commit pair that run validated; commits merged after it were not
  through that run.

## [0.1.0] — 2026-07-02

First release aligning the core with the 3GPP Rel-15/16/17/18 procedures and adding a
full matched-simulator data-plane validation path. 25 NF binaries + 17 shared libraries,
zero C dependencies. Dual 5G-SA / 4G-EPS (5GS↔EPS interworking retained).

### Added
- **One-command matched-sim E2E** (`docker/rust/e2e.sh`): disk preflight (#269 guard) →
  build → registration + PDU session + user-plane ping through the GTP-U tunnel. **84/84 green.**
- **Positioning** (lmfd↔amfd): LMF-initiated LPP/NRPPa over Namf_Communication N1N2,
  uplink NRPPa ingest, measurement-derived location fixes (TS 23.273 / 29.572 / 37.355 / 38.455).
- **UE policy** (pcfd): URSP delivery via a real UPDP codec and N1 chain (TS 24.501 Annex D / 24.526).
- **SoR/UPU Part B** (udmd/ausfd): SoR-MAC-IAUSF / UPU-MAC-IAUSF (TS 33.501 §6.14/6.15).
- **SIDF** (udmd): SUCI de-concealment at the UDM; the UDR only ever sees the SUPI (§6.12).
- **NRF security** (nrfd): CCA ES256-JWS verification + token-requester transport auth (TS 29.510 §13.3.8.3).
- **SEPP** (seppd): N32-c certificate signing-key path.
- **Standard OAuth2** on the SBI layer (`/oauth2/token`, TS 29.510).
- **Edge** (eesd): spec-exact ACInfoSubscription / EECContextPush bodies + notifier.
- **MBS** (mbsmfd): N2 multipart ContextUpdate + NGAP MBS transfer ASN.1 (TS 29.532).
- **Analytics** (nwdafd): real per-NF NF_LOAD ingestion via NRF NFStatusSubscribe (TS 29.520).
- **Slice admission** (nsacfd): slice-quota provisioning from config (TS 29.536 §6.1.3.4).
- **Test infrastructure**: amfd/pcfd/udmd/ausfd/bsfd split into lib+bin so cross-NF tests
  drive the peer's real handler; hand-derived golden byte-vectors for the wire encoders.

### Fixed
- **nsacfd** did not provision its configured slice quotas → 403'd every PDU session
  (5GSM cause #67), taking down the whole data plane. Now provisioned per TS 29.536, with an
  SST-wide quota covering SD-specific requests.
- **amfd** never discovered the NSACF on-demand and dropped NSACF NRF profiles → slice admission
  was silently degrade-open. On-demand NRF discovery added (TS 29.510).
- NAS/NGAP/PFCP wire fixes across the fleet (e.g. amfd T3512 GPRS-timer unit, smfd PFCP PDI
  UE-IP S/D flag, udrd SQN side-effects).
- CI-flaky tests sharing a process-global NF context / env under parallel `cargo test`
  serialized on a per-crate test guard (nsacfd, udmd, ausfd).

### Changed
- **smfd enforces the PCF's PCC rules at the UPF by default** (#2507). `smf.policy.pcc_sdf_enforcement`
  is `true` unless configured; until now smfd accepted the rules and enforced none unless told to. A
  rule on the default QoS flow with a downlink MBR gets its DL PDRs and a QER; the PCF is told of a rule
  smfd cannot enforce (uplink parts are only logged). **To keep the old behaviour set it to `false`.**
- **Demo D443A: eesd ranks on the median of the last three QOS_MON reports of the UE** (#2589), for the
  N3 round trip and for each N6 delay. One noisy report could push a server over the deadline and
  give a 404. A lasting change is taken up at its second report, one report period later than before.
  Only with `d443a-edge-budget` on.
- **Demos D443A and D443B judge the 15 ms deadline over the whole arm** (#2589): at least 95 % of the
  jobs that should be on time are, and every late one is printed. Which server is selected, and that
  the job ran there, stay strict per job; a job without an answer still fails. D443A's Act 1 runs 20
  jobs and D443B's Act 2 ten per step, so that 95 % means something. D443B did not check the deadline
  before, except for one job.
- Documentation synced with the code (getting-started, docker/E2E, per-component gap docs, NF table).
- Honesty pass: dropped "production-ready" framing; 6G/Rel-20 items are research prototypes.

### Validation
- `cargo test --workspace`: 5170 passed / 0 failed · `clippy`: 0 errors · `fmt`: clean · Docker E2E: 84/84.

## [0.0.1] — 2026-03-08
- Initial public tag.
