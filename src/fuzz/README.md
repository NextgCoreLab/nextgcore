# NextGCore Fuzzing Infrastructure

This directory contains fuzzing targets for NextGCore protocol parsers.

## Prerequisites

Install `cargo-fuzz`:

```bash
cargo install cargo-fuzz
```

You'll also need the nightly Rust toolchain:

```bash
rustup install nightly
```

## Available Fuzz Targets

| Target | Protocol | Description |
|--------|----------|-------------|
| `fuzz_pfcp_message` | PFCP | N4 interface (SMF ↔ UPF) |
| `fuzz_gtp_message` | GTPv1-C/GTPv2-C | Gn/Gp/S5/S8/S11 interfaces |
| `fuzz_nas_message` | 5G NAS / EPS NAS | 5GMM/5GSM/EMM/ESM messages |
| `fuzz_diameter_message` | Diameter | S6a/S6b/Gx/Gy/Rx/Cx/SWx interfaces |
| `fuzz_ngap_message` | NGAP | N2: generated codec (`nextgcore-ngap-gen`) |
| `fuzz_s1ap_message` | S1AP | S1-MME: generated codec (`nextgcore-s1ap-gen`) |
| `fuzz_nrppa_message` | NRPPa | NG-RAN positioning: generated codec (`nextgcore-nrppa-gen`) |
| `fuzz_lpp_message` | LPP | UE positioning: generated codec (`nextgcore-lpp-gen`) |
| `fuzz_ucmf_capability` | TS 38.331 / TS 36.331 UE radio capability | The UCMF's transcoding and paging derivation (`nextgcore-ucmfd/src/rac.rs`) |
| `fuzz_sms_message` | CP/RP layer, SMS TPDUs | Short messages in the NAS SMS container (`nextgcore-sms`) |

Every target calls the real library decoders (the PFCP/GTP/NAS/Diameter targets
pick one decoder per input from its first byte). This directory is its own cargo
workspace, excluded from `src/Cargo.toml`; CI's `fuzz-build` job keeps it compiling:

```bash
cd src/fuzz && cargo clippy --locked --bins -- -D warnings
```

## Running Fuzzers

### Run a specific fuzzer

```bash
cd /path/to/nextgcore/src/fuzz
cargo +nightly fuzz run fuzz_pfcp_message
```

### Run with specific options

```bash
# Run for 60 seconds
cargo +nightly fuzz run fuzz_pfcp_message -- -max_total_time=60

# Run with 4 parallel jobs
cargo +nightly fuzz run fuzz_pfcp_message -- -jobs=4 -workers=4

# Run with a libFuzzer dictionary (none ship with the repo)
cargo +nightly fuzz run fuzz_pfcp_message -- -dict=/path/to/pfcp.dict
```

### Check coverage

```bash
cargo +nightly fuzz coverage fuzz_pfcp_message
```

### List crashes

```bash
cargo +nightly fuzz list
```

### Minimize a crash

```bash
cargo +nightly fuzz tmin fuzz_pfcp_message artifacts/fuzz_pfcp_message/crash-xxxxx
```

## Adding Seed Corpus

Create seed files with valid protocol messages to improve fuzzing efficiency:

```bash
mkdir -p corpus/fuzz_pfcp_message/
# Add valid PFCP message samples as binary files
```

## Security Notes

- These fuzzers test parser robustness against malformed input
- Any crashes should be investigated as potential security vulnerabilities
- Report security issues responsibly

## Protocol References

- PFCP: 3GPP TS 29.244
- GTPv1-C: 3GPP TS 29.060
- GTPv2-C: 3GPP TS 29.274
- 5G NAS: 3GPP TS 24.501
- EPS NAS: 3GPP TS 24.301
- Diameter: RFC 6733, 3GPP TS 29.272/273/212/214/229
- NGAP: 3GPP TS 38.413; S1AP: 3GPP TS 36.413
- NRPPa: 3GPP TS 38.455; LPP: 3GPP TS 37.355
- SMS: 3GPP TS 24.011, TS 23.040
