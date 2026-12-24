The logs `chain.py --self-test` and the overlay's `test-scenario.sh` replay, one
directory per arm. They come from runs of the overlay's `scenario.sh` against
one nrfd and four nwdafd as local processes, with the rendered configuration (no
cluster), cut down to the demo, model and start-up lines. `profiles.json` is that
NRF's discovery answer, cut down to the identity and `nwdafInfo`.

Regenerate a file only from a real run: the values in it (the digest, the
errors) are what the checker is tested against.
