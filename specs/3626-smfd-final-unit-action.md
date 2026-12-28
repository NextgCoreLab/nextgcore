# After the last quota the SMF has the UPF redirect or restrict (#3626, third part)

The CHF can say with the last quota what follows it (`FinalUnitIndication`, TS 32.291 §6.1.6.2.1.12):
TERMINATE, REDIRECT or RESTRICT_ACCESS. The SMF stopped the traffic for all three. The UPF can do the
other two since the first and second part (TS 29.244 §5.2.2.2.1, §5.4.7), and the SMF uses that now.

## What the UPF gets

The URR of the rating group gets both with the last quota, so the UPF changes by itself when that is
used up:

- RESTRICT_ACCESS: an Exempted SDF Filter for Quota Action for each filter. All else is dropped.
- REDIRECT: these, and a FAR ID for Quota Action. That FAR has Redirect Information with the URL and
  Destination Interface Access.

## Decisions

- **Another URR for another action.** An Update URR cannot take these IEs away. So a URR with another
  action, or without one, takes the place of the one before in one modification, as for a limit that
  gets another kind. The usage of the old one comes with the answer.
- **The ID of the FAR** is that of its URR with bit 0x40000000. URR IDs are not used twice in a
  session, so neither is the FAR's. A FAR that a modification without an answer may have created is
  not removed: nothing names it, and it ends with the session.
- **What is known when.** The state file has what the CHF said. The features of the UPF, the DNS servers
  and the settings are looked at when the UPF is brought in line. If the features are not known at that
  moment, the UPF keeps what it has.
- **All or nothing.** A UPF without QUASF, or for a redirection QUOAC and TREU, gets none of it, and the
  traffic stops. A redirection without the exempted DNS would show no page. The same if the UPF refuses
  the rules: the gate is given without the action, so that traffic never goes on because of it.
- **The page.** Its address stays accessible, else a page on port 80 would be redirected to itself. The
  SMF does not resolve host names: the setting `redirect_addresses` or filters of the CHF have the
  addresses, and a warning says when neither is there.
- **DNS** (ports 53 and 853) stays accessible for a redirection, for the servers the UE got. For
  RESTRICT_ACCESS only what the CHF names does, as TS 32.291 says.
- **IPFilterRule** (RFC 6733 §4.3.1): "in" is turned round, since the UPF takes the remote end as the
  source for both directions. The first rule that matches counts there, and the UPF knows no deny; so
  nothing after a deny is used. A rule that cannot be read lets nothing pass.
- **Usage without a quota** is reported as OFFLINE_CHARGING. The container with the last units is still
  ONLINE_CHARGING.
- **A new quota** ends it at once, whether the CHF asks for a request or the validity time ends.
- **Logs** say what kind of thing is not done, once for a DNN, and never the URL or a rule: they can be
  about the subscriber.

## Not done

Service specific units; a redirection in sessions from EPS, which have no quota (#2737).
