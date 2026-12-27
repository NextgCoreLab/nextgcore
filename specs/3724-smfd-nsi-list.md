# smfd: the network slice instances of the NF profile (#3724)

**Problem.** smfd registers without an `nsiList` and has no setting for it. An NF without the list serves any network slice instance (TS 29.510 §6.1.6.2.2), so an AMF that got an NSI ID from the NSSF (TS 23.501 §5.15.5.2.1, TS 23.502 §4.3.2.2.3.2) cannot tell the SMFs of the instances of one S-NSSAI apart.

**Change.** `smf.nsi_list`, a YAML list of NSI IDs, is sent as `nsiList` in the NF profile. The registration, and a registration again after a 404 to a heartbeat, use the same profile.

- An NSI ID is free text (TS 29.531, `NsiId`) and can have a comma or a space. So the setting is a list and not one text with commas, and nothing is trimmed: the NRF and the AMF compare the IDs exactly.
- `nsiList` has at least one entry (`minItems: 1`). Without the setting, or with an empty list, the attribute is not sent, and the profile is what it was.
- An empty ID, a repeated one and a value that is no list of texts stop the start, as a wrong entry of `smf.served_slices` does.
- The SMF refuses no session because of the list. The AMF chooses, and may take an SMF of another instance when there is no better one.

**Not in here.** The UPF and the PCF: the SMF and the AMF do not select them by instance.

**Tests.** From the file to the profile, with the texts above and the errors. The case `two-pcfs` of verify-smf reads the list in the registration that the real smfd sends.
