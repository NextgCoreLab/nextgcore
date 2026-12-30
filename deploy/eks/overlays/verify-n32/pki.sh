#!/usr/bin/env bash
# pki.sh DIR: the certificates of verify-n32, one directory per Secret under DIR:
# sepp-home/, sepp-visited/ and n32-peer/. Each PLMN has its own CA (TS 33.501 §13.1.2).
# Nothing is written outside DIR, and the CA keys are not copied into a Secret's
# directory. Valid for 2 days. Runs with OpenSSL and LibreSSL, bash 3.2 and later.
#
# Each certificate names the list of its CA at the pod n32-peer, for --n32-crl-host. The lists
# are DIR/lists/<CA>.crl; other.crl ends after CRL_SECONDS, and other-next.crl also names the
# certificate n32-peer/other.
#
# DIR/token is an access token of the home NRF for the NF of 001-01, signed with the key
# that the NRF gets (sepp-home/nrf-token.key): a request that a SEPP relays shows its
# consumer by that token. DIR/token-udm is one for the UDM of 999-70, to register with.
set -euo pipefail
umask 077
D="${1:?usage: pki.sh DIR}"
mkdir -p "${D}/ca" "${D}/sepp-home" "${D}/sepp-visited" "${D}/n32-peer" "${D}/lists"
cd "${D}"

key() { openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -pkeyopt ec_param_enc:named_curve -out "$1" 2>/dev/null; }

ca() { # NAME
  key "ca/$1.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'x509_extensions=v3' 'prompt=no' '[dn]' "CN=verify-n32 $1 CA" \
    '[v3]' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' \
    'subjectKeyIdentifier=hash' >ca/req.cnf
  openssl req -new -x509 -sha256 -days 2 -key "ca/$1.key" -out "ca/$1.crt" -config ca/req.cnf
  : >"ca/$1.index"
  echo 01 >"ca/$1.number"
  printf '%s\n' '[ca]' 'default_ca=ca' "database=ca/$1.index" "crlnumber=ca/$1.number" 'default_md=sha256' \
    'default_crl_days=2' 'crl_extensions=ext' '[ext]' 'authorityKeyIdentifier=keyid' >"ca/$1.cnf"
}
revoke() { # CA FILE
  openssl ca -config "ca/$1.cnf" -cert "ca/$1.crt" -keyfile "ca/$1.key" -revoke "$2.crt" 2>/dev/null
}
# The revocation list of a CA, on stdout.
crl() { # CA
  openssl ca -config "ca/$1.cnf" -cert "ca/$1.crt" -keyfile "ca/$1.key" -gencrl 2>/dev/null
}

# cert FILE CA DNS-NAME UUID [NF-TYPE]: FILE.key and FILE.crt, for a TLS client and server.
cert() {
  key "$1.key"
  printf '%s\n' '[req]' 'distinguished_name=dn' 'prompt=no' '[dn]' "CN=$3" >ca/req.cnf
  printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
    'extendedKeyUsage=serverAuth,clientAuth' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' \
    "subjectAltName=DNS:$3,URI:urn:uuid:$4" "crlDistributionPoints=URI:http://n32-crl:8080/$2.crl" >ca/ext.cnf
  # NFTypes (RFC 9310, TS 33.310 §6.1.3c.3).
  [[ -z "${5:-}" ]] || printf '%s\n' '1.3.6.1.5.5.7.1.34=ASN1:SEQUENCE:nf_types' '[nf_types]' "t=IA5STRING:$5" >>ca/ext.cnf
  openssl req -new -sha256 -key "$1.key" -out ca/req.csr -config ca/req.cnf
  serial=$((serial + 1))
  openssl x509 -req -sha256 -days 2 -in ca/req.csr -CA "ca/$2.crt" -CAkey "ca/$2.key" \
    -set_serial "${serial}" -extfile ca/ext.cnf -out "$1.crt" 2>/dev/null
}

serial=1000
id=5e990000-0032-4000-8000-0000000000
home=5gc.mnc070.mcc999.3gppnetwork.org
visited=5gc.mnc001.mcc001.3gppnetwork.org
other=5gc.mnc002.mcc002.3gppnetwork.org
for n in home visited other; do ca "${n}"; done

cert sepp-home/sepp home "sepp.${home}" "${id}01" SEPP
cert sepp-home/nrf home "nrf.${home}" "${id}02"
cert sepp-home/udm home "udm.${home}" "${id}07" UDM
cp ca/home.crt sepp-home/home-ca.crt
cp ca/visited.crt sepp-home/visited-ca.crt
cp ca/other.crt sepp-home/other-ca.crt

cert sepp-visited/sepp visited "sepp.${visited}" "${id}03"
cert sepp-visited/nrf visited "nrf.${visited}" "${id}09"
cp ca/visited.crt sepp-visited/visited-ca.crt
cp ca/home.crt sepp-visited/home-ca.crt

# What n32-peer sends its requests with: the visited SEPP's own certificate, that of the
# SEPP of 002-02, one that names the visited SEPP and is of the CA of 002-02, and that of
# an NF of the visited PLMN.
cp sepp-visited/sepp.crt n32-peer/visited.crt
cp sepp-visited/sepp.key n32-peer/visited.key
cert n32-peer/other other "sepp.${other}" "${id}04"
cert n32-peer/wrong-ca other "sepp.${visited}" "${id}05"
cert n32-peer/nf visited "amf.${visited}" "${id}06" AMF
# An earlier certificate of the SEPP of 002-02, which its CA has revoked.
cert n32-peer/revoked other "sepp.${other}" "${id}08"
revoke other n32-peer/revoked
# For --n32-crl: the lists of the CAs of the peers of each SEPP, in one file.
crl visited >sepp-home/peer-crls.pem
crl other >>sepp-home/peer-crls.pem
crl home >sepp-visited/peer-crls.pem
for n in home visited other; do crl "${n}" | openssl crl -outform DER -out "lists/${n}.crl"; done
revoke other n32-peer/other
crl other | openssl crl -outform DER -out lists/other-next.crl
# Another end for lists/other.crl: LibreSSL cannot make a list for less than an hour.
python3 - "${CRL_SECONDS:-600}" <<'PY'
import re, subprocess, sys, time
name = 'lists/other.crl'
def element(der, at=0):  # its header and content, and where the next one starts
    n, start = der[at + 1], at + 2
    if n & 128:
        start += n & 127
        n = int.from_bytes(der[at + 2:start], 'big')
    return der[at:start], der[start:start + n], start + n
def wrap(tag, content):
    n = len(content)
    size = bytes([n]) if n < 128 else bytes([128 + (n.bit_length() + 7) // 8]) + n.to_bytes((n.bit_length() + 7) // 8, 'big')
    return bytes([tag]) + size + content
_, whole, _ = element(open(name, 'rb').read())
head, tbs, end = element(whole)
algorithm = whole[end:element(whole, end)[2]]
# thisUpdate, nextUpdate: two UTCTime.
end = time.strftime('%y%m%d%H%M%SZ', time.gmtime(time.time() + int(sys.argv[1]))).encode()
tbs, n = re.subn(rb'(\x17\x0d\d{12}Z\x17\x0d)\d{12}Z', lambda m: m[1] + end, tbs, count=1)
assert n == 1, 'no nextUpdate'
tbs = head + tbs
signature = subprocess.run(['openssl', 'dgst', '-sha256', '-sign', 'ca/other.key'], check=True, input=tbs, stdout=subprocess.PIPE).stdout
open(name, 'wb').write(wrap(0x30, tbs + algorithm + wrap(3, b'\0' + signature)))
PY
# For --topology-hiding-key.
openssl rand -hex 32 >sepp-home/hiding.key
openssl rand -hex 32 >sepp-visited/hiding.key
cp ca/home.crt n32-peer/home-ca.crt
cp ca/visited.crt n32-peer/visited-ca.crt

key ca/token.key
python3 - "${id}02" "${id}06" "${id}07" <<'PY'
import base64, hashlib, json, re, subprocess, sys, time
nrf, nf, udm = sys.argv[1:]
openssl = lambda *a, **k: subprocess.run(['openssl', *a], check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, **k).stdout
text = openssl('ec', '-in', 'ca/token.key', '-noout', '-text').decode()
scalar = re.sub(r'[^0-9a-f]', '', re.search(r'priv:([0-9a-f:\s]*)pub:', text)[1])
with open('sepp-home/nrf-token.key', 'w') as f:
    f.write(scalar[-64:].zfill(64))
enc = lambda b: base64.urlsafe_b64encode(b).rstrip(b'=').decode()
# The NRF names its key by its thumbprint (RFC 7638).
public = bytes.fromhex(re.sub(r'[^0-9a-f]', '', re.search(r'pub:([0-9a-f:\s]*)', text)[1]))[-64:]
kid = enc(hashlib.sha256(f'{{"crv":"P-256","kty":"EC","x":"{enc(public[:32])}","y":"{enc(public[32:])}"}}'.encode()).digest())
now = int(time.time())
home, visited = {'mcc': '999', 'mnc': '70'}, {'mcc': '001', 'mnc': '01'}
for name, subject, plmn in ('token', nf, visited), ('token-udm', udm, home):
    claims = {'iss': nrf, 'sub': subject, 'aud': 'NRF', 'scope': 'nnrf-nfm nnrf-disc', 'iat': now, 'exp': now + 172800,
              'consumerPlmnId': plmn, 'producerPlmnId': home}
    signed = '.'.join(enc(json.dumps(o).encode()) for o in ({'alg': 'ES256', 'typ': 'JWT', 'kid': kid}, claims))
    der = openssl('dgst', '-sha256', '-sign', 'ca/token.key', input=signed.encode())
    # SEQUENCE { INTEGER r, INTEGER s } to r || s (RFC 7518 §3.4).
    r, rest = der[4:4 + der[3]], der[4 + der[3]:]
    raw = b''.join(n.lstrip(b'\0').rjust(32, b'\0') for n in (r, rest[2:2 + rest[1]]))
    with open(name, 'w') as f:
        f.write(signed + '.' + enc(raw))
PY
rm -rf ca
