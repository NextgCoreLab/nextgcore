# What the UPF does with traffic without a quota (#3626, first part)

The CHF can end a quota with a final unit action other than TERMINATE: RESTRICT_ACCESS leaves some
destinations open, REDIRECT sends the subscriber to a page. The SMF stops all traffic for both. It
needs a UPF that can do more than drop when a quota is used up. This part is the UPF's; a second
one has the redirection to a URL, and a third the SMF.

## What the UPF applies

Two IEs of a Create and an Update URR (TS 29.244 Tables 7.5.2.4-1 and 7.5.4.4-1, §5.2.2.2.1), which
it refused before (#2756):

- **FAR ID for Quota Action** (feature QUOAC): the FAR that takes the place of the PDR's while the
  URR has no quota.
- **Exempted SDF Filter for Quota Action** (feature QUASF): traffic that goes on by the PDR's FAR.

The switch is the UPF's own and needs no message: the state of the quota is read for each packet.
So a new quota switches back at once.

## Decisions

- **Exempted traffic** is not counted by the URR without a quota (NOTE 10: it need not be), and is
  counted by the others, for it is forwarded.
- **NOTE 11:** what the FAR for Quota Action drops or buffers is counted by no URR. The exception
  for "Measurement Before QoS Enforcement" does not arise: this UPF does not measure before.
- **The packet that uses the quota up** is counted, and dropped as before, unless it is exempted.
- **A quota of zero:** its first packet is reported, also when the FAR for Quota Action drops it.
- **A FAR ID that names no FAR** of the session is as no FAR ID (NOTE 3), and is logged. The message
  is accepted: the FAR may come later, and the same state arises when the FAR is removed.
- **A FAR that forwards the wrong way** is not used. A URR is often that of an uplink and a downlink
  PDR; the FAR for the uplink has no Outer Header Creation, and a downlink packet would reach the UE
  by it on the tunnel of the session.
- **Several URRs without a quota:** the strictest applies.
- **BUFF:** the uplink packets are buffered too (§5.32.2, "shall"). They share the buffer and the
  limits of the downlink ones, and are checked anew by the rules when they leave. They raise no
  Downlink Data Report. They are discarded when the forwarding ends, since they are for its TUN.
- **An SDF filter that cannot be applied** refuses the message with the URR as Failed Rule ID, as in
  a PDR (#2394). It is written for the downlink and is swapped for uplink packets (§5.2.1A.2A).
- **Exempted Application ID for Quota Action** stays refused, as an Application ID in a PDI is: this
  UPF has no application detection.
- **Redirect Information** stays refused until the second part; TREU is not announced.
