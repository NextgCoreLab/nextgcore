# TLS Certificates for SEPP

This directory should contain TLS certificates for SEPP (Security Edge Protection Proxy) N32 interface.

## Required Files

For SEPP1 (Home PLMN):
- `sepp1.key` - Private key for SEPP1
- `sepp1.crt` - Certificate for SEPP1

For SEPP2 (Visited PLMN):
- `sepp2.key` - Private key for SEPP2
- `sepp2.crt` - Certificate for SEPP2

Common:
- `ca.crt` - CA certificate for verification
- `ca.crl` - Revocation list of that CA, for `--n32-crl`. seppd does not start under the
  `production` SBI profile without one or `--n32-crl-host`

## Generating Test Certificates

You can generate test certificates and the revocation list with the script of this
directory. They are valid for one year.

```bash
./generate-certs.sh
```

## Production Use

For production deployments, use properly signed certificates from a trusted CA.
