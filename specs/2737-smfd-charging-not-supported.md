# smfd: say that a charged PCC rule is not charged (#2737, step 1)

The SMF charges at a CHF now (`2737-chf-charging.md`). What follows holds for a rule whose usage
goes to no CHF: there is none, or the rule has no rating group.

The PCF can have a PCC rule charged (`refChgData` and `chgDecs`, TS 29.512 §5.6.2.11). The SMF has no interface to a CHF, and until now it stored the decision and said nothing.

## What it does now

- `charging::decided` runs where a decision of the PCF is stored: at the create, after a notification or an answer to an update, and after an answer to a changed subscription. It compares the rules in force with those from before.
- Each rule that is newly charged adds one to `smf_pcc_rules_not_charged_total`.
- One warning names the PCF and the DNN, once for each pair, at most 256 pairs. It has no subscriber in it.
- A rule is charged if it refers to a charging decision, unless `offline` and `online` are both false there. If the decision has neither, the default method of the session applies (Table 5.6.2.11-1 NOTE 1), so the rule is charged.

The session is accepted and the traffic is carried, as before. Refusing it would stop each session of a PCF that charges by default, which the PCF of this core does.

## Not here

The N40 interface itself (Nchf_ConvergedCharging, quotas, the default charging method and the CHF address from the PCF) is the rest of #2737.
