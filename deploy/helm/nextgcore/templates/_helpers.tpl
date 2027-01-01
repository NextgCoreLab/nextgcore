{{/*
Common labels
*/}}
{{- define "nextgcore.labels" -}}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: nextgcore
{{- end }}

{{/*
NF labels
*/}}
{{- define "nextgcore.nfLabels" -}}
{{ include "nextgcore.labels" . }}
app.kubernetes.io/name: {{ .nfName }}
app.kubernetes.io/instance: {{ .Release.Name }}-{{ .nfName }}
app.kubernetes.io/component: {{ .nfComponent | default "control-plane" }}
{{- end }}

{{/*
NF image reference
*/}}
{{- define "nextgcore.image" -}}
{{- if .global.image.registry -}}
{{ .global.image.registry }}/{{ .nf.image.repository }}:{{ .nf.image.tag }}
{{- else -}}
{{ .nf.image.repository }}:{{ .nf.image.tag }}
{{- end -}}
{{- end }}

{{/*
Name of the ConfigMap carrying every NF config.
*/}}
{{- define "nextgcore.configMapName" -}}
{{ .Release.Name }}-configs
{{- end }}

{{/*
In-cluster host of the NRF Service. Release-scoped, so two releases in one
namespace do not cross-register.
*/}}
{{- define "nextgcore.nrfHost" -}}
{{ .Release.Name }}-nrf.{{ .Release.Namespace }}.svc.cluster.local
{{- end }}

{{/*
The NRF serves TLS (#1617): every NF dials it over https, presenting its own
certificate. There is no plaintext NRF to opt back into: the NRF refuses NF
management from a client without a verified certificate identity. An explicit
global.sbi.scheme other than https fails the render rather than being ignored.
*/}}
{{- define "nextgcore.nrfUri" -}}
{{- if and .Values.global.sbi.scheme (ne .Values.global.sbi.scheme "https") -}}
{{- fail (printf "global.sbi.scheme=%s: the NRF serves TLS only (#1617), so every NF dials https://; unset it" .Values.global.sbi.scheme) -}}
{{- end -}}
https://{{ include "nextgcore.nrfHost" . }}:{{ .Values.global.sbi.port }}
{{- end }}

{{/*
#3995: values of the 0.1.0 chart that this one does not read. Left without a word, the
core would run with the default pool and PLMN in place of the ones in the file.
*/}}
{{- define "nextgcore.refuseOldValues" -}}
{{- $old := list }}
{{- range list
    (list "amf" "plmn" "global.plmn")
    (list "amf" "guami" "amf.config.amfId")
    (list "smf" "subnet" "global.session[].subnet")
    (list "smf" "dnn" "in the subscriber records, subscriber.dnn for the seeded one")
    (list "upf" "tunIp" "global.session[].gateway")
    (list "upf" "tunPrefix" "global.session[].subnet") }}
{{- if hasKey ((index $.Values (index . 0)).config | default dict) (index . 1) }}
{{- $old = append $old (printf "%s.config.%s (now %s)" (index . 0) (index . 1) (index . 2)) }}
{{- end }}
{{- end }}
{{- if hasKey .Values.mongodb "auth" }}
{{- $old = append $old "mongodb.auth (the MongoDB of this chart is another one than the Bitnami subchart of 0.1.0: it starts empty and has no access control. For the database with your subscribers set mongodb.enabled=false and mongodb.uriSecret.name)" }}
{{- end }}
{{- if $old }}
{{- fail (printf "the chart no longer reads these values: %s. Move them and remove the old keys; start from the values.yaml of this chart, not from the one of 0.1.0" (join ", " $old)) }}
{{- end }}
{{- end }}

{{/*
Refuses a MongoDB URI from the values that carries a user or a password: values end
up in a ConfigMap or a pod spec, which more people may read than Secrets (#3159).
Call with (dict "uri" <the URI> "value" <its name in the values> "secret" <the value
that names a Secret instead> "name" <name of the Secret in the example>). The message
never repeats the URI.
*/}}
{{- define "nextgcore.refuseDbCredentials" -}}
{{- if or (contains "@" .uri) (regexMatch "(?i)(password|session_token)" .uri) }}
{{- fail (printf "%s contains credentials. The chart writes this value to a ConfigMap or a pod spec, so it takes no user or password. Put the URI in a Secret in the namespace of the release: kubectl create secret generic %s --from-file=uri=<file with the URI, without a line break at its end>. Then remove %s from the values and set %s.name=%s. Change the password: the ConfigMap and the Helm history of the release still hold the old one." .value .name .value .secret .name) }}
{{- end }}
{{- end }}

{{/*
The checks of the values that say where MongoDB is. In configmap.yaml, which every
render includes.
*/}}
{{- define "nextgcore.checkDb" -}}
{{- $db := .Values.mongodb }}
{{- include "nextgcore.refuseDbCredentials" (dict "uri" ($db.externalUri | default "") "value" "mongodb.externalUri" "secret" "mongodb.uriSecret" "name" "mongodb-uri") }}
{{- if and $db.externalUri $db.uriSecret.name }}
{{- fail "mongodb.externalUri and mongodb.uriSecret.name are both set: set only the one that holds the URI of your MongoDB" }}
{{- end }}
{{- if not (or $db.enabled $db.externalUri $db.uriSecret.name) }}
{{- fail "mongodb.enabled=false without mongodb.uriSecret.name or mongodb.externalUri: set the one that holds the URI of your MongoDB" }}
{{- end }}
{{- $store := .Values.amf.ueContextStore }}
{{- include "nextgcore.refuseDbCredentials" (dict "uri" ($store.dbUri | default "") "value" "amf.ueContextStore.dbUri" "secret" "amf.ueContextStore.uriSecret" "name" "amf-mongodb-uri") }}
{{- if and $store.dbUri $store.uriSecret.name }}
{{- fail "amf.ueContextStore.dbUri and amf.ueContextStore.uriSecret.name are both set: set only one" }}
{{- end }}
{{- end }}

{{/* "true" when the NFs use the MongoDB of this chart. */}}
{{- define "nextgcore.inChartMongo" -}}
{{- if and .Values.mongodb.enabled (not .Values.mongodb.externalUri) (not .Values.mongodb.uriSecret.name) -}}
true
{{- end -}}
{{- end }}

{{/*
An environment variable with the URI in mongodb.uriSecret. Call with (dict "name"
<variable> "secret" <{name, key}>).
*/}}
{{- define "nextgcore.dbUriFromSecret" -}}
- name: {{ .name }}
  valueFrom:
    secretKeyRef:
      name: {{ .secret.name }}
      key: {{ .secret.key | default "uri" }}
{{- end }}

{{/*
MongoDB connection URI, when it is not in a Secret. Points at the in-chart StatefulSet
unless the operator overrides mongodb.externalUri.
*/}}
{{- define "nextgcore.dbUri" -}}
{{- if .Values.mongodb.externalUri -}}
{{ .Values.mongodb.externalUri }}
{{- else -}}
mongodb://{{ .Release.Name }}-mongodb.{{ .Release.Namespace }}.svc.cluster.local:27017/{{ .Values.mongodb.database }}
{{- end -}}
{{- end }}

{{/* The image and the resources of an initContainer. */}}
{{- define "nextgcore.initPod" -}}
image: {{ .Values.global.initContainers.image }}
{{- with .Values.global.initContainers.resources }}
resources:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/*
The resources of the container of an NF: its own, or those for all NFs. Call with
(dict "root" . "nf" "udr").
*/}}
{{- define "nextgcore.nfResources" -}}
{{- with (index .root.Values .nf).resources | default .root.Values.global.resources -}}
resources:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end }}

{{/*
initContainer that rewrites the NF's advertised SBI address from 0.0.0.0 to the
pod IP.

WHY: configmap.yaml sets sbi.server[0].address to 0.0.0.0, and that one value
feeds BOTH the listen socket and the ipv4Addresses registered with the NRF. The
bind address must stay 0.0.0.0 inside a pod, but an NFProfile advertising
0.0.0.0 hands every consumer an address it cannot dial -- discovery "succeeds"
and the call fails. A ConfigMap mount is read-only and the pod IP is unknown
until scheduling, so the rewritten copy lands in an emptyDir.

Call with a dict: {{ include "nextgcore.advertiseInit" (dict "root" . "nf" "ausf") }}
The AMF does not use this: AMF_SBI_ADDR (the pod IP) overrides its
amf.sbi.server[0].address (#1311), so the env var is set instead.
*/}}
{{- define "nextgcore.advertiseInit" -}}
- name: rewrite-advertise-addr
  {{- include "nextgcore.initPod" .root | nindent 2 }}
  env:
    - name: POD_IP
      valueFrom:
        fieldRef:
          fieldPath: status.podIP
    - name: NF_NAME
      value: {{ .nf }}
  command:
    - sh
    - -c
    - |
      set -eu
      echo "[advertise] pod IP: $POD_IP"
      case "$POD_IP" in
        *[0-9].[0-9]*) ;;
        *) echo "[advertise] FATAL: POD_IP is not IPv4: '$POD_IP'" >&2; exit 1 ;;
      esac
      cp "/tmp/config-template/${NF_NAME}.yaml" "/etc/nextgcore-resolved/${NF_NAME}.yaml"
      sed -i "s|^\( *- address:\) *0\.0\.0\.0 *$|\1 $POD_IP|" "/etc/nextgcore-resolved/${NF_NAME}.yaml"
      if grep -qE '^ *- address: *0\.0\.0\.0 *$' "/etc/nextgcore-resolved/${NF_NAME}.yaml"; then
        echo "[advertise] FATAL: a 0.0.0.0 advertise address survived" >&2
        exit 1
      fi
      echo "[advertise] ${NF_NAME}.yaml advertise address set to $POD_IP"
  volumeMounts:
    - name: config
      mountPath: /tmp/config-template
      readOnly: true
    - name: config-resolved
      mountPath: /etc/nextgcore-resolved
{{- end }}

{{/*
initContainer that blocks until the NRF SBI port accepts a connection. Every NF
registers with the NRF at startup. A failed registration is retried with backoff
(#1482), so this wait only keeps the first attempt from being one that fails.
*/}}
{{- define "nextgcore.waitForNrf" -}}
- name: wait-nrf
  {{- include "nextgcore.initPod" . | nindent 2 }}
  command:
    - sh
    - -c
    - |
      until nc -z -w 2 {{ include "nextgcore.nrfHost" . }} {{ .Values.global.sbi.port }}; do
        echo "waiting for nrf"
        sleep 2
      done
{{- end }}

{{/*
initContainer that blocks until MongoDB accepts a connection.
*/}}
{{- define "nextgcore.waitForMongo" -}}
{{- if eq (include "nextgcore.inChartMongo" .) "true" -}}
- name: wait-mongodb
  {{- include "nextgcore.initPod" . | nindent 2 }}
  command:
    - sh
    - -c
    - |
      until nc -z -w 2 {{ .Release.Name }}-mongodb.{{ .Release.Namespace }}.svc.cluster.local 27017; do
        echo "waiting for mongodb"
        sleep 2
      done
{{- end }}
{{- end }}

{{/*
The two volumes every config-driven NF needs: the ConfigMap template and the
emptyDir the rewritten copy lands in.
*/}}
{{- define "nextgcore.configVolumes" -}}
- name: config
  configMap:
    name: {{ include "nextgcore.configMapName" . }}
- name: config-resolved
  emptyDir: {}
- name: logs
  emptyDir: {}
{{- end }}

{{/*
Config + log mounts for an NF container. The config mount points at the
REWRITTEN copy, never the raw ConfigMap.
*/}}
{{- define "nextgcore.configMounts" -}}
{{/*
`rewritten` selects the source volume and MUST match whether this NF has the
rewrite-advertise-addr initContainer:

  rewritten=true  -> config-resolved (the emptyDir the initContainer fills)
  rewritten=false -> config          (the ConfigMap itself)

Getting this wrong fails silently and confusingly: mounting config-resolved
with a subPath when nothing populated the emptyDir makes kubelet create an
empty DIRECTORY at that path, and the NF logs
"Could not read config file: Is a directory (os error 21). Using defaults."
then runs on defaults and never registers. Observed on the AMF.
*/}}
{{- if .rewritten }}
- name: config-resolved
{{- else }}
- name: config
{{- end }}
  mountPath: /etc/nextgcore/{{ .nf }}.yaml
  subPath: {{ .nf }}.yaml
  readOnly: true
- name: logs
  mountPath: /var/log/nextgcore
{{- end }}

{{/*
tcpSocket probes on the SBI port.

NEVER httpGet: nextgcore-sbi builds its server with hyper's http2::Builder only
(h2c prior knowledge, no HTTP/1.1 fallback, no ALPN), so kubelet's HTTP/1.1
probe can never succeed. /health and /ready exist but are unreachable from
kubelet, and the failing liveness probe SIGKILLs a healthy NF roughly every
90s. The chart used to do exactly this on 9 of its NFs.
*/}}
{{- define "nextgcore.sbiProbes" -}}
readinessProbe:
  tcpSocket:
    port: sbi
  initialDelaySeconds: 5
  periodSeconds: 10
livenessProbe:
  tcpSocket:
    port: sbi
  initialDelaySeconds: 15
  periodSeconds: 30
{{- end }}

{{/*
The nfType each NF registers (TS 29.510 §6.1.6.3.3), the one its certificate
names in RFC 9310 NFTypes, and so the <TYPE> of its NEXTGCORE_<TYPE>_INSTANCE_ID.
*/}}
{{- define "nextgcore.nfType" -}}
{{- $t := dict "nrf" "NRF" "amf" "AMF" "smf" "SMF" "ausf" "AUSF" "udm" "UDM" "udr" "UDR" "pcf" "PCF" "nssf" "NSSF" "bsf" "BSF" "smsf" "SMSF" -}}
{{- required (printf "no nfType for %s" .) (get $t .) -}}
{{- end -}}

{{/*
The NFs of this chart that dial the NRF (all but the UPF), and the NRF. Each
pins an nfInstanceId and mounts Secret nf-tls-<nf> (#1617).
*/}}
{{- define "nextgcore.nrfNfs" -}}
nrf amf smf ausf udm udr pcf nssf bsf smsf
{{- end -}}

{{/*
An NF's nfInstanceId: .Values.<nf>.nfInstanceId, or a UUID (version 4 layout)
derived from global.siteId, the release namespace, its name and the NF (#753,
#1617). Stable across pod restarts and upgrades, unlike uuidv4, and the same
under `helm template`, `helm install` and GitOps renderers, so the certificate
issued for it (deploy/helm/nf-tls-secrets.sh reads the rendered
<release>-nf-identities ConfigMap) names the ID the NF registers.

The chart used to fall back to the kube-system namespace UID through `lookup`
when global.siteId was empty. `lookup` is empty under `helm template`, so the
identities a certificate is issued from would differ from what `helm install`
pins, and every NF would be refused at the NRF. An empty siteId now fails the
render for any NF whose id is not pinned.

Call with a dict: {{ include "nextgcore.nfInstanceId" (dict "root" . "nf" "ausf") }}
*/}}
{{- define "nextgcore.nfInstanceId" -}}
{{- $v := index .root.Values .nf -}}
{{- if $v.nfInstanceId -}}
{{- if not (regexMatch "^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$" $v.nfInstanceId) -}}
{{- fail (printf "%s.nfInstanceId=%s is not a lower-case UUID version 4 (TS 29.571 §5.3.2)" .nf $v.nfInstanceId) -}}
{{- end -}}
{{- $v.nfInstanceId -}}
{{- else -}}
{{- if not .root.Values.global.siteId -}}
{{- fail (printf "global.siteId is empty and %s.nfInstanceId is unset: set global.siteId (unique per cluster, stable for its life). It salts every derived nfInstanceId, and each NF's certificate must name that ID (#753, #1617)" .nf) -}}
{{- end -}}
{{- $h := sha256sum (printf "%s/%s/%s/%s" .root.Values.global.siteId .root.Release.Namespace .root.Release.Name .nf) -}}
{{- printf "%s-%s-4%s-8%s-%s" (substr 0 8 $h) (substr 8 12 $h) (substr 13 16 $h) (substr 17 20 $h) (substr 20 32 $h) -}}
{{- end -}}
{{- end -}}

{{/*
The name of NF <nf>'s Secret: nf-tls-<nf>, or nf-tls-<nf>-<version> once
global.nrfTls.secretVersion names the version deploy/helm/nf-tls-secrets.sh
(or k8s/nf-tls-secrets.sh) printed.
*/}}
{{- define "nextgcore.nrfTlsSecret" -}}
{{- $ver := .root.Values.global.nrfTls.secretVersion -}}
{{- if $ver -}}
{{- if not (regexMatch "^[0-9a-f]{16}$" $ver) -}}
{{- fail (printf "global.nrfTls.secretVersion=%s is not the 16 hex digits nf-tls-secrets.sh prints" $ver) -}}
{{- end -}}
nf-tls-{{ .nf }}-{{ $ver }}
{{- else -}}
nf-tls-{{ .nf }}
{{- end -}}
{{- end -}}

{{/*
Pod securityContext for an NF that mounts its nf-tls Secret: the files are
mode 0440 to group fsGroup, and every container of the pod runs with fsGroup
as a supplementary group, so the image's non-root nextgcore user reads its key.
With an empty global.fsGroup the cluster gives the pod one (OpenShift does).
*/}}
{{- define "nextgcore.nrfTlsPodSecurity" -}}
{{- with .Values.global.fsGroup -}}
securityContext:
  fsGroup: {{ int64 . }}
{{- end -}}
{{- end -}}

{{/*
The nf-tls volume: NF <nf>'s certificate, its key and the CA certificate (never
the CA key), mode 0440. Not optional: a pod whose Secret does not exist does not
start, rather than starting without an identity the NRF would refuse.
*/}}
{{- define "nextgcore.nrfTlsVolume" -}}
- name: nf-tls
  secret:
    secretName: {{ include "nextgcore.nrfTlsSecret" . }}
    defaultMode: 0440
{{- end -}}

{{- define "nextgcore.nrfTlsMount" -}}
- name: nf-tls
  mountPath: /etc/nextgcore/certs
  readOnly: true
{{- end -}}

{{/*
The pinned nfInstanceId, and for an NRF client the NRF TLS client settings: its
own pair, the CA, and the name the NRF's certificate is verified against
(global.nrfTls.serverName; the dev nrf.crt names DNS:nrf, not the Service FQDN).
*/}}
{{- define "nextgcore.nrfTlsEnv" -}}
{{- $type := include "nextgcore.nfType" .nf -}}
# The urn:uuid its certificate names (#753, #1617); listed in ConfigMap
# <release>-nf-identities.
- name: NEXTGCORE_{{ $type }}_INSTANCE_ID
  value: {{ include "nextgcore.nfInstanceId" . | quote }}
{{- if ne .nf "nrf" }}
# NF -> NRF over TLS with this pod's own certificate (#1617).
- name: NEXTGCORE_NRF_TLS_CA
  value: /etc/nextgcore/certs/ca.crt
- name: NEXTGCORE_NRF_TLS_CLIENT_CERT
  value: /etc/nextgcore/certs/{{ .nf }}.crt
- name: NEXTGCORE_NRF_TLS_CLIENT_KEY
  value: /etc/nextgcore/certs/{{ .nf }}.key
{{- with .root.Values.global.nrfTls.serverName }}
- name: NEXTGCORE_NRF_TLS_SERVER_NAME
  value: {{ . | quote }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
One pod per pinned nfInstanceId: two pods under one ID are one NF instance at
the NRF, and a rolling update's old pod would NFDeregister the ID its
replacement just registered (#753, #1617).
*/}}
{{- define "nextgcore.singleInstance" -}}
{{- if gt (int (index .root.Values .nf).replicas) 1 -}}
{{- fail (printf "%s.replicas > 1 is not supported: every pod would share one nfInstanceId and one certificate (#753, #1617). Run one per release, or a StatefulSet with a per-ordinal NEXTGCORE_<TYPE>_INSTANCE_ID and certificate." .nf) -}}
{{- end -}}
{{- end -}}

{{/*
An NF's durable state file (udmd #1836, #1885; udrd #2965; smsfd), when
<nf>.durableState.enabled. Each takes (dict "root" . "nf" "udm"). One writer per
file: the state is one instance's, so a second replica, or a claim shared
ReadWriteMany, would be two processes rewriting one snapshot.
*/}}
{{- define "nextgcore.stateCheck" -}}
{{- $v := index .root.Values .nf -}}
{{- $ds := $v.durableState -}}
{{- if $ds.enabled -}}
{{- if gt (int $v.replicas) 1 -}}
{{- fail (printf "%s.durableState.enabled with %s.replicas > 1 is not supported: the state file is one instance's, and two pods would write one file (#1885)." .nf .nf) -}}
{{- end -}}
{{- if not (has $ds.type (list "pvc" "emptyDir" "auto")) -}}
{{- fail (printf "%s.durableState.type must be pvc, emptyDir or auto, not %q (#1885)." .nf $ds.type) -}}
{{- end -}}
{{- if not (has $ds.persistence.accessMode (list "ReadWriteOnce" "ReadWriteOncePod")) -}}
{{- fail (printf "%s.durableState.persistence.accessMode must be ReadWriteOnce or ReadWriteOncePod, not %q: a shared claim lets two pods write one state file (#1885)." .nf $ds.persistence.accessMode) -}}
{{- end -}}
{{- if not (hasPrefix "/" $ds.mountPath) -}}
{{- fail (printf "%s.durableState.mountPath must be absolute, not %q (#1885)." .nf $ds.mountPath) -}}
{{- end -}}
{{- if or (not $ds.fileName) (contains "/" $ds.fileName) -}}
{{- fail (printf "%s.durableState.fileName must be a plain file name, not %q (#1885)." .nf $ds.fileName) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* pvc or emptyDir; "auto" is what mongodb.persistence.enabled says. */}}
{{- define "nextgcore.stateType" -}}
{{- $type := (index .root.Values .nf).durableState.type -}}
{{- if eq $type "auto" -}}
{{- $type = ternary "pvc" "emptyDir" .root.Values.mongodb.persistence.enabled -}}
{{- end -}}
{{- $type -}}
{{- end -}}

{{- define "nextgcore.stateClaim" -}}
{{- (index .root.Values .nf).durableState.persistence.existingClaim | default (printf "%s-%s-state" .root.Release.Name .nf) -}}
{{- end -}}

{{- define "nextgcore.stateEnv" -}}
{{- with (index .root.Values .nf).durableState -}}
# The state survives a restart, on the {{ $.nf }}-state volume (#1885, #2965).
- name: NEXTGCORE_{{ upper $.nf }}_STATE_FILE
  value: {{ printf "%s/%s" (trimSuffix "/" .mountPath) .fileName | quote }}
{{- end }}
{{- end -}}

{{- define "nextgcore.stateMount" -}}
# Writable by the image's non-root user through the pod's fsGroup.
- name: {{ .nf }}-state
  mountPath: {{ (index .root.Values .nf).durableState.mountPath }}
{{- end -}}

{{- define "nextgcore.stateVolume" -}}
{{- if eq (include "nextgcore.stateType" .) "emptyDir" -}}
# emptyDir: survives a container restart, NOT a pod delete or reschedule.
- name: {{ .nf }}-state
  emptyDir: {}
{{- else -}}
- name: {{ .nf }}-state
  persistentVolumeClaim:
    claimName: {{ include "nextgcore.stateClaim" . }}
{{- end }}
{{- end -}}

{{/* ReadWriteOnce and one Recreate replica: one writer. */}}
{{- define "nextgcore.statePvc" -}}
{{- $ds := (index .root.Values .nf).durableState -}}
{{- if and $ds.enabled (eq (include "nextgcore.stateType" .) "pvc") (not $ds.persistence.existingClaim) }}
---
# The state file of {{ .nf }}d (#1885, #2965).
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: {{ include "nextgcore.stateClaim" . }}
  labels:
    app.kubernetes.io/name: {{ .nf }}
    app.kubernetes.io/component: control-plane
    {{- include "nextgcore.labels" .root | nindent 4 }}
spec:
  accessModes: [{{ $ds.persistence.accessMode | quote }}]
  {{- with $ds.persistence.storageClass }}
  storageClassName: {{ . | quote }}
  {{- end }}
  resources:
    requests:
      storage: {{ $ds.persistence.size | quote }}
{{- end }}
{{- end -}}

{{/*
#2069: global.plmn.mcc and global.plmn.mnc, validated, as their digit strings.
Every template renders the PLMN through these, and quoted (see
"nextgcore.plmnId"): unquoted, an NF parses mcc: 001 as the integer 1.

An MCC is 3 digits and an MNC 2 or 3 (TS 23.003 §2.2; TS 29.571 Mcc ^\d{3}$,
Mnc ^\d{2,3}$). The value must reach the chart as a STRING: one that arrives
as a number has already lost its leading zeros (an unquoted `mcc: 001` in a
values file is 1, and `mnc: 070` is even octal 56), so the chart cannot know
which PLMN was meant and refuses it. It never pads: MNC 70 and 070 are
different PLMNs (TS 23.003 §2.2, "MNC 012 and MNC 12"). Helm's --set keeps a
value with a leading zero a string, but parses any other digits (999, 70) as a
number, so those need --set-string too.
*/}}
{{- define "nextgcore.plmnDigits" -}}
{{- $root := index . 0 -}}
{{- $field := index . 1 -}}
{{- $v := index ($root.Values.global.plmn | default dict) $field -}}
{{- $isMcc := eq $field "mcc" -}}
{{- $rule := ternary "an MCC is 3 digits" "an MNC is 2 or 3 digits" $isMcc -}}
{{- $example := ternary "001" "01" $isMcc -}}
{{- if kindIs "invalid" $v -}}
{{- fail (printf "global.plmn.%s is not set: %s (TS 23.003 §2.2)" $field $rule) -}}
{{- end -}}
{{- if not (kindIs "string" $v) -}}
{{- fail (printf "global.plmn.%s=%v reached the chart as a number, not a string: its leading zeros, if it had any, are already lost (an unquoted 070 even reads as octal 56), and the chart will not guess them, since MNC 70 and 070 are different PLMNs. Quote it in the values file (for example %s: \"%s\") or pass it with --set-string global.plmn.%s=%s (#2069)" $field $v $field $example $field $example) -}}
{{- end -}}
{{- if not (regexMatch (ternary "^[0-9]{3}$" "^[0-9]{2,3}$" $isMcc) $v) -}}
{{- fail (printf "global.plmn.%s=%q: %s (TS 23.003 §2.2)" $field $v $rule) -}}
{{- end -}}
{{- $v -}}
{{- end -}}

{{- define "nextgcore.mcc" -}}
{{- include "nextgcore.plmnDigits" (list . "mcc") -}}
{{- end -}}

{{- define "nextgcore.mnc" -}}
{{- include "nextgcore.plmnDigits" (list . "mnc") -}}
{{- end -}}

{{/*
#2069: the body of a plmn_id map, global.plmn's MCC and MNC as quoted strings.
*/}}
{{- define "nextgcore.plmnId" -}}
mcc: {{ include "nextgcore.mcc" . | quote }}
mnc: {{ include "nextgcore.mnc" . | quote }}
{{- end -}}

{{/*
#2069: subscriber.imsi, validated: a string of at most 15 digits (TS 23.003
§2.2; TS 29.571 SUPI imsi-[0-9]{5,15}) whose MCC and MNC are global.plmn's,
since the seeded subscriber registers with this core, which serves that PLMN
only. A number is refused as the MCC and MNC are: its leading zeros are lost.
*/}}
{{- define "nextgcore.subscriberImsi" -}}
{{- $imsi := .Values.subscriber.imsi -}}
{{- if not (kindIs "string" $imsi) -}}
{{- fail (printf "subscriber.imsi reached the chart as a number (%v), not a string: its leading zeros, if it had any, are already lost. Quote it in the values file or pass it with --set-string subscriber.imsi=<digits> (#2069)" $imsi) -}}
{{- end -}}
{{- if not (regexMatch "^[0-9]{5,15}$" $imsi) -}}
{{- fail (printf "subscriber.imsi=%q: an IMSI is 5 to 15 digits, the MCC, MNC and MSIN (TS 23.003 §2.2, TS 29.571 Supi)" $imsi) -}}
{{- end -}}
{{- $plmn := printf "%s%s" (include "nextgcore.mcc" .) (include "nextgcore.mnc" .) -}}
{{- if not (hasPrefix $plmn $imsi) -}}
{{- fail (printf "subscriber.imsi=%q is not of global.plmn %s-%s: an IMSI starts with its home PLMN's MCC and MNC (TS 23.003 §2.2), and this core serves global.plmn only, so the seeded subscriber could not register (#2069)" $imsi (include "nextgcore.mcc" .) (include "nextgcore.mnc" .)) -}}
{{- end -}}
{{- $imsi -}}
{{- end -}}

{{/*
#3865: subscriber.msisdn and subscriber.sms of the seeded subscriber, when they are set.
*/}}
{{- define "nextgcore.subscriberMore" -}}
{{- $msisdn := .Values.subscriber.msisdn | default "" -}}
{{- if not (kindIs "string" $msisdn) -}}
{{- fail "subscriber.msisdn must be a string: quote it in the values file or pass it with --set-string" -}}
{{- end -}}
{{- if $msisdn -}}
{{- if not (regexMatch "^[0-9]{5,15}$" $msisdn) -}}
{{- fail "subscriber.msisdn must have 5 to 15 digits (TS 29.571 Gpsi)" -}}
{{- end }}
msisdn: [{{ $msisdn | quote }}],
{{- end }}
{{- with .Values.subscriber.sms }}
{{- range $name, $value := . }}
{{- if not (and (has $name (list "mo" "mt" "mo_barred" "mt_barred")) (kindIs "bool" $value)) }}
{{- fail (printf "subscriber.sms.%s: the members are mo, mt, mo_barred and mt_barred, each true or false" $name) }}
{{- end }}
{{- end }}
sms: {{ toJson . }},
{{- end }}
{{- end -}}

{{/*
#2052: the AMF Set NF Set ID of the chart's AMF (TS 23.003 §28.12), as nrfd
derives it from the AMF's GUAMI (#2035): set<AMF Set ID>.region<AMF Region
ID>.amfset.5gc.mnc<MNC>.mcc<MCC>, the IDs in the hex form of the published
amfSetId (3 digits) and amfRegionId (2 digits), the MNC padded to 3 digits.
The GUAMI is the one amf.yaml renders: global.plmn and amf.config.amfId.
*/}}
{{- define "nextgcore.amfSetNfSetId" -}}
{{- $region := toString .Values.amf.config.amfId.region -}}
{{- $set := toString .Values.amf.config.amfId.set -}}
{{- if or (not (regexMatch "^[0-9]{1,3}$" $region)) (gt (atoi $region) 255) -}}
{{- fail (printf "amf.config.amfId.region=%s: an AMF Region ID is an integer 0-255 (TS 23.003 §2.10.1)" $region) -}}
{{- end -}}
{{- if or (not (regexMatch "^[0-9]{1,4}$" $set)) (gt (atoi $set) 1023) -}}
{{- fail (printf "amf.config.amfId.set=%s: an AMF Set ID is an integer 0-1023 (TS 23.003 §2.10.1)" $set) -}}
{{- end -}}
{{- $mcc := include "nextgcore.mcc" . -}}
{{- $mnc := include "nextgcore.mnc" . -}}
{{- printf "set%03x.region%02x.amfset.5gc.mnc%03s.mcc%s" (atoi $set) (atoi $region) $mnc $mcc -}}
{{- end -}}

{{/*
#2069 (R32's #2064 minor 1): global.sbiProfile, normalised as the NFs read it
(nextgcore_sbi::security::SbiProfile::from_env_value): "dev" for dev,
development, insecure, local or test; "production" for production or prod,
any case, trimmed. Any other value fails the render: the NFs would run it as
production while a chart branch on the raw value (the NSSF's OAuth2 opt-out)
would take it as dev.

Only an ABSENT key takes the chart's default, dev (R41 on #2114). An empty
value (`--set global.sbiProfile=` with the variable unset), or one that is not
a string (`false`, `0`), fails the render too: the NFs read each of them as
production, so defaulting them to dev would fail open, rendering plaintext SBI
and the NSSF's OAuth2 opt-out.
*/}}
{{- define "nextgcore.sbiProfile" -}}
{{- $v := index (.Values.global | default dict) "sbiProfile" -}}
{{- if kindIs "invalid" $v -}}
{{- $v = "dev" -}}
{{- end -}}
{{- if not (kindIs "string" $v) -}}
{{- fail (printf "global.sbiProfile=%v reached the chart as a %s, not a string: the NFs would read it as production. Set it to production (or prod) or dev (or development, insecure, local, test), with --set-string if it comes from a variable (#2069)" $v (kindOf $v)) -}}
{{- end -}}
{{- $raw := $v | trim | lower -}}
{{- if eq $raw "" -}}
{{- fail "global.sbiProfile is empty: the NFs would read it as production. Set it to production (or prod) or dev (or development, insecure, local, test), or leave the key out for dev (#2069)" -}}
{{- end -}}
{{- if has $raw (list "dev" "development" "insecure" "local" "test") -}}
dev
{{- else if has $raw (list "production" "prod") -}}
production
{{- else -}}
{{- fail (printf "global.sbiProfile=%q is not a profile: use production (or prod) or dev (or development, insecure, local, test)" (toString .Values.global.sbiProfile)) -}}
{{- end -}}
{{- end -}}

{{/*
#2052: nrf.nf_set_allowlist (#1719, #2035), as a YAML list, or nothing.

nrf.nfSetAllowlist set (a list): that list, verbatim, in place of the derived
one. Each entry needs a non-empty nf_set_id; nf_types and nf_instance_ids,
when given, are lists. With the AMF enabled the list must admit the chart's
AMF for its AMF Set (the render fails otherwise): a production NRF would
refuse its registration. An empty list is accepted only with the AMF
disabled.

Unset (the default): with the AMF enabled, one entry for the AMF's AMF Set,
for type AMF and the AMF's nfInstanceId only. With it disabled, nothing (the
NRF then has no allowlist, as before #2052).
*/}}
{{- define "nextgcore.nfSetAllowlist" -}}
{{- $explicit := .Values.nrf.nfSetAllowlist -}}
{{- if not (kindIs "invalid" $explicit) -}}
{{- if not (kindIs "slice" $explicit) -}}
{{- fail (printf "nrf.nfSetAllowlist must be a list of {nf_set_id, nf_types, nf_instance_ids}, got %v" $explicit) -}}
{{- end -}}
{{- range $i, $e := $explicit -}}
{{- if not (kindIs "map" $e) -}}
{{- fail (printf "nrf.nfSetAllowlist[%d] must be a map with nf_set_id, got %v" $i $e) -}}
{{- end -}}
{{- if not (and (kindIs "string" $e.nf_set_id) (trim $e.nf_set_id)) -}}
{{- fail (printf "nrf.nfSetAllowlist[%d].nf_set_id must be a non-empty NF Set ID (TS 23.003 §28.12)" $i) -}}
{{- end -}}
{{- range $k := list "nf_types" "nf_instance_ids" -}}
{{- if and (hasKey $e $k) (not (kindIs "slice" (get $e $k))) -}}
{{- fail (printf "nrf.nfSetAllowlist[%d].%s must be a list" $i $k) -}}
{{- end -}}
{{- end -}}
{{- if and (eq (include "nextgcore.sbiProfile" $) "production") (not $e.nf_instance_ids) -}}
{{- fail (printf "nrf.nfSetAllowlist[%d] (%s) names no nf_instance_ids: under global.sbiProfile=production an entry must name the NF instances that may claim its set, or any certificate of its type could (#2069)" $i $e.nf_set_id) -}}
{{- end -}}
{{- end -}}
{{- if $.Values.amf.enabled -}}
{{- $setId := include "nextgcore.amfSetNfSetId" $ | lower -}}
{{- $amfId := include "nextgcore.nfInstanceId" (dict "root" $ "nf" "amf") | lower -}}
{{- $admitted := false -}}
{{- range $e := $explicit -}}
{{- $typeOk := not (hasKey $e "nf_types") -}}
{{- range $t := ($e.nf_types | default list) -}}
{{- if eq (lower (trim (toString $t))) "amf" -}}{{- $typeOk = true -}}{{- end -}}
{{- end -}}
{{- $idOk := not (hasKey $e "nf_instance_ids") -}}
{{- range $n := ($e.nf_instance_ids | default list) -}}
{{- if eq (lower (trim (toString $n))) $amfId -}}{{- $idOk = true -}}{{- end -}}
{{- end -}}
{{- if and (eq (lower (trim $e.nf_set_id)) $setId) $typeOk $idOk -}}{{- $admitted = true -}}{{- end -}}
{{- end -}}
{{- if not $admitted -}}
{{- fail (printf "nrf.nfSetAllowlist admits no AMF %s for its AMF Set %s (amf.config.amfId, global.plmn): a production NRF would refuse its registration (#2035, #2052). Add an entry for it, or leave nrf.nfSetAllowlist unset to derive it" $amfId $setId) -}}
{{- end -}}
{{- end -}}
{{- toYaml $explicit -}}
{{- else if .Values.amf.enabled -}}
- nf_set_id: {{ include "nextgcore.amfSetNfSetId" . }}
  nf_types: [AMF]
  nf_instance_ids:
    - {{ include "nextgcore.nfInstanceId" (dict "root" . "nf" "amf") | quote }}
{{- end -}}
{{- end -}}

{{/*
amf.ngap (#2688): the SCTP backend, the transport protocol of the port, and the mode of
amf.ngap.security. A value that would leave N2 without the protection it asks for fails the render.
*/}}
{{- define "nextgcore.ngapBackend" -}}
{{- $b := .Values.amf.ngap.sctpBackend -}}
{{- if not (has $b (list "userspace" "kernel")) -}}
{{- fail (printf "amf.ngap.sctpBackend=%v: use userspace or kernel" $b) -}}
{{- end -}}
{{- $b -}}
{{- end -}}

{{- define "nextgcore.ngapProtocol" -}}
{{- if eq (include "nextgcore.ngapBackend" .) "kernel" -}}SCTP{{- else -}}UDP{{- end -}}
{{- end -}}

{{- define "nextgcore.n2Mode" -}}
{{- $s := .Values.amf.ngap.security -}}
{{- if not (and (kindIs "string" $s.mode) (has $s.mode (list "off" "allowed" "required"))) -}}
{{- fail (printf "amf.ngap.security.mode=%v (a %s): use \"off\", \"allowed\" or \"required\", in quotes" $s.mode (kindOf $s.mode)) -}}
{{- end -}}
{{- if not (kindIs "bool" $s.externalProtection) -}}
{{- fail (printf "amf.ngap.security.externalProtection=%v is not true or false" $s.externalProtection) -}}
{{- end -}}
{{- if ne $s.mode "off" -}}
{{- if ne (include "nextgcore.ngapBackend" .) "kernel" -}}
{{- fail "amf.ngap.security: DTLS on N2 needs amf.ngap.sctpBackend=kernel" -}}
{{- end -}}
{{- if not $s.secretName -}}
{{- fail "amf.ngap.security: DTLS on N2 needs amf.ngap.security.secretName, a Secret with tls.crt, tls.key and ca.crt" -}}
{{- end -}}
{{- else if or $s.secretName $s.gnbs -}}
{{- fail "amf.ngap.security: secretName and gnbs are for DTLS, but the mode is off" -}}
{{- end -}}
{{- $s.mode -}}
{{- end -}}
