#!/usr/bin/env bash
# The verdict of one D443F phase on Kubernetes (nextgsim#476 plan §8,
# nextgcore#2466): a port of nextgsim's scripts/demo/d443f-verdict.sh, the
# compose stack's verdict, with the same checks and the same messages. Sourced
# by scenario.sh (after a phase) and test-scenario.sh (canned timelines); it
# needs no cluster.
#
#   d443f_verdict DIR KIND ORDER
#
# What differs from compose, and only that: the UPFs are pods, so their
# addresses are not the compose /24's .7 and .8 but the pod IPs of the phase,
# and smfd names them by their headless Services' FQDNs (UPF_PFCP_ADDR,
# patches/smf-upf-pool.yaml). DIR/upf-map.txt, written by scenario.sh from the
# cluster, holds one line per UPF:
#
#   upf-a <pod ip> upf-a-pods.<namespace>.svc.cluster.local
#   upf-b <pod ip> upf-b-pods.<namespace>.svc.cluster.local
#
# The logs are `kubectl logs` of the phase, so each line is the process's own
# (an EAS sidecar's lines carry its `[eas-x] ` prefix); every pattern below is
# unanchored at the start.
#
# DIR holds the phase's logs and scrapes:
#   smf.log upf-a.log upf-b.log ees.log eas-a.log eas-b.log ue.log ue-tenant.log
#   metrics-smf.txt metrics-upf-a.txt metrics-upf-a.before.txt (the last two:
#   upf-a's /metrics at the end and right before the load act; KIND compute)
# KIND is what the phase must show:
#   compute     colocated-eas: the demo UE on upf-b, its jobs on eas-b, >= 8/10 ok
#   sessions    the baseline: the demo UE on upf-a, its jobs on eas-a, >= 8/10
#               deadline-miss with compute=20ms
#   upf-b-down  colocated-eas with upf-b not associated: upf-a (only-associated),
#               eas-a, >= 8/10 deadline-miss; no tenant UE
# ORDER is smfd's UPF pool in order (UPF_PFCP_ADDR: upf-b,upf-a by default).
#
# It writes DIR/behaviour.txt (B1-B4), DIR/chain.txt (the evidence chain, C1-C7),
# DIR/rtt.csv and DIR/verdict.txt, prints every failure as `DEMO CHECK FAILED:
# <why>` (so a revert arm's --expect can name it) and returns 1 if any item
# failed. Both halves are always evaluated: a broken chain does not hide the
# behaviour, and the reverse (lens B M3).
#
# The behavioural verdict, independent of the demo's own log lines:
#   B1  smf's `PFCP Session Establishment: UPF=<addr>, UE IP=<demo ip>` names the
#       expected UPF, and the select_upf line before it (if any) was a real
#       choice: not a pool of one, not a tie-break.
#   B2  that UPF logged `Session established: ... UE_IP=Some(<demo ip>)`, the
#       other did not.
#   B3  eesd selected the expected EAS for the demo UE's jobs, and only it logged
#       `EAS-EXEC ... src=<demo ip>`. dn-a is reachable only through upf-a and
#       dn-b only through upf-b.
#   B4  >= 8 of the 10 jobs ended as expected (8/10 tolerates two jitter
#       outliers at D443A's measured 8-11 ms RTT against the 15 ms deadline).
# The evidence chain (ids, not cross-process order; POSIX ERE):
#   C1  eas-a's `LOAD eas=eas-a avlComp 50 -> 5`.
#   C2  compute: upfd-a's `LCI metric=90 lci_seq=<s> (eas busy 90%, occupancy 0%
#       of 10)` and smf's `LCI peer=upf-a metric=90 seq=<s>`, paired by EQUAL seq
#       (the two processes' lines are not ordered against each other).
#       sessions: no non-zero load for upf-a, in either log, and smf's gauge
#       smf_d443f_upf_load{peer="upf-a"} 0.
#   C3  the tenant's session on upf-b, then smf's `LCI peer=upf-b metric=10`.
#   C4  the demo UE's `select_upf pool=2 candidates=[...] chosen=<upf> mode=<m>
#       reason=<r>`, then its B1 line (same smf log, in order).
#   C5  eesd's `EES-EDN src=<upf addr> edn=<dn> kept=[<eas>] dropped=[<other>]`,
#       then `EES-SEL ac=ac-d443f src=static selected=[<eas>]`.
#   C6  compute: upf-a's upf_d443f_lci_fallback_total did not grow from the load
#       act on (the EAS keeps its file fresh).
#   C7  smf, upf-a and upf-b run d443f-compute-upf in the phase's mode, ees in
#       either mode (it behaves the same in both).

# The phase's UPF map (DIR/upf-map.txt), set by d443f_verdict.
D443F_MAP=/dev/null
d443f_map_field() { awk -v k="$1" -v f="$2" '$1 == k { print $f; exit }' "$D443F_MAP" 2>/dev/null || true; }
# upf-a|upf-b -> its pod IP in this phase.
d443f_upf_ip() {
    case "$1" in
        upf-a|upf-b) d443f_map_field "$1" 2 ;;
        *) return 1 ;;
    esac
}
# upf-a|upf-b -> smfd's name for it (its headless Service's FQDN).
d443f_upf_peer() { d443f_map_field "$1" 3; }
# A pod IP -> upf-a|upf-b.
d443f_upf_name() {
    local n
    n="$(awk -v ip="$1" '$2 == ip { print $1; exit }' "$D443F_MAP" 2>/dev/null || true)"
    printf '%s' "${n:-an unknown UPF}"
}

# nextgsim's scripts/demo/lib.sh helpers the verdict uses, with their messages.
demo_info() { printf '[demo] %s\n' "$*"; }
demo_fail() { printf 'DEMO CHECK FAILED: %s\n' "$*" >&2; return 1; }
# FILE LABEL ERE...: each ERE matches a line strictly after the previous one's
# (POSIX ERE through awk, as lib.sh's).
assert_log_order() {
    local file="$1" label="$2"
    shift 2
    local total=$# step=0 after=0 re hit line
    [ -f "$file" ] || { demo_fail "[$label] no log file $file"; return 1; }
    for re in "$@"; do
        step=$((step + 1))
        hit="$(DEMO_RE="$re" awk -v after="$after" 'NR > after && $0 ~ ENVIRON["DEMO_RE"] { print NR; exit }' "$file")"
        if [ -z "$hit" ]; then
            if DEMO_RE="$re" awk '$0 ~ ENVIRON["DEMO_RE"] { found = 1; exit } END { exit !found }' "$file"; then
                demo_fail "[$label] step ${step}/${total} out of order: /$re/ appears only before step $((step - 1))"
            else
                demo_fail "[$label] step ${step}/${total} missing: /$re/"
            fi
            return 1
        fi
        line="$(sed -n "${hit}p" "$file")"
        printf '[%s] %d/%d %s\n' "$label" "$step" "$total" "$line"
        after="$hit"
    done
}
# TEXT as a POSIX ERE matching it literally.
# shellcheck disable=SC2016  # a literal sed bracket expression
d443f_ere() { printf '%s' "$1" | sed 's/[][\.*^$()+?{}|]/\\&/g'; }
# Lines of FILE matching ERE (0 when FILE is missing).
d443f_count() { if [ -f "$2" ]; then grep -cE -- "$1" "$2" || true; else echo 0; fi; }
# The address of the last `PDU Session N established with IP <a>` in FILE.
d443f_ue_ip() {
    [ -f "$1" ] || return 0
    sed -n 's/.*PDU Session [0-9][0-9]* established with IP \([0-9][0-9.]*\).*/\1/p' "$1" | tail -1
}
# The sum of a Prometheus counter family's samples in FILE (0 when absent).
d443f_metric_sum() {
    [ -f "$2" ] || { echo 0; return; }
    awk -v m="$1" 'index($0, m) == 1 && ($0 ~ "^" m "[{ ]") { s += $NF } END { print s + 0 }' "$2"
}

d443f_verdict() {
    local dir="$1" kind="$2" order="$3"
    D443F_MAP="$dir/upf-map.txt"
    local peer_a peer_b
    peer_a="$(d443f_ere "$(d443f_upf_peer upf-a)")"
    peer_b="$(d443f_ere "$(d443f_upf_peer upf-b)")"
    if [ -z "$(d443f_upf_ip upf-a)" ] || [ -z "$(d443f_upf_ip upf-b)" ] \
        || [ -z "$(d443f_upf_peer upf-a)" ] || [ -z "$(d443f_upf_peer upf-b)" ]; then
        demo_fail "d443f_verdict: $D443F_MAP does not name upf-a's and upf-b's pod IP and peer"
        return 1
    fi
    local mode exp_upf exp_eas other_upf other_eas exp_dn result reason loads_a loads_b
    case "$kind" in
        compute) mode=colocated-eas exp_upf=upf-b exp_eas=eas-b result=ok reason=least-loaded loads_a=90 loads_b=10 ;;
        sessions) mode=sessions exp_upf=upf-a exp_eas=eas-a result=deadline-miss reason=least-loaded loads_a=0 loads_b=10 ;;
        upf-b-down) mode=colocated-eas exp_upf=upf-a exp_eas=eas-a result=deadline-miss reason=only-associated loads_a=90 loads_b= ;;
        *) demo_fail "d443f_verdict: unknown kind '$kind'"; return 1 ;;
    esac
    if [ "$exp_upf" = upf-a ]; then other_upf=upf-b other_eas=eas-b exp_dn=dn-a; else other_upf=upf-a other_eas=eas-a exp_dn=dn-b; fi
    local exp_ip demo_ip demo_re
    exp_ip="$(d443f_upf_ip "$exp_upf")"
    demo_ip="$(d443f_ue_ip "$dir/ue.log")"
    demo_re="$(d443f_ere "$demo_ip")"
    : > "$dir/behaviour.txt"
    : > "$dir/chain.txt"
    local failed=0
    # ITEM-FILE MESSAGE: a failed item, recorded and printed.
    bad() { printf 'FAIL %s\n' "$2" >> "$1"; demo_fail "$2" || true; failed=1; }
    good() { printf 'PASS %s\n' "$2" >> "$1"; demo_info "$2"; }
    local B="$dir/behaviour.txt" C="$dir/chain.txt"

    # --- B1 ------------------------------------------------------------------
    local b1="" sel="" got_ip="" got
    if [ -z "$demo_ip" ]; then
        bad "$B" "B1: the demo UE logged no 'PDU Session N established with IP': no demo UE address"
    else
        # The demo UE's B1 line and the select_upf line logged before it (the
        # one that chose for it; reset by every session, so the tenant's does
        # not carry over).
        b1="$(D443F_RE="PFCP Session Establishment: UPF=[0-9.]+:[0-9]+, UE IP=${demo_re}([^0-9]|\$)" awk '
            /select_upf pool=/ { sel = $0; next }
            /PFCP Session Establishment: UPF=/ {
                if ($0 ~ ENVIRON["D443F_RE"]) { hit = $0; hsel = sel }
                sel = ""
            }
            END { if (hit != "") { print hit; print hsel } }' "$dir/smf.log" 2>/dev/null || true)"
        if [ -z "$b1" ]; then
            bad "$B" "B1: smf logged no PFCP Session Establishment for the demo UE ($demo_ip)"
        else
            got_ip="$(printf '%s\n' "$b1" | sed -n '1s/.*PFCP Session Establishment: UPF=\([0-9.]*\):.*/\1/p')"
            sel="$(printf '%s\n' "$b1" | sed -n '2p')"
            got="$(d443f_upf_name "$got_ip")"
            case "$sel" in
                *"(single UPF: default peer)"*)
                    bad "$B" "B1: single UPF: the demo UE's select_upf had a pool of one, so no load decided it (${sel##*select_upf })" ;;
                *"reason=tie-break"*)
                    bad "$B" "B1: decided by tie-break, not by load (${sel##*select_upf })" ;;
                *)
                    if [ "$got" != "$exp_upf" ]; then
                        bad "$B" "B1: demo UE on $got ($got_ip), expected $exp_upf ($exp_ip)"
                    else
                        good "$B" "B1: demo UE ($demo_ip) on $exp_upf ($got_ip)"
                    fi ;;
            esac
        fi
    fi

    # --- B2 ------------------------------------------------------------------
    if [ -n "$demo_ip" ]; then
        local est="Session established: .*UE_IP=Some\\(${demo_re}\\)" n_exp n_other
        n_exp="$(d443f_count "$est" "$dir/$exp_upf.log")"
        n_other="$(d443f_count "$est" "$dir/$other_upf.log")"
        if [ "$n_exp" -ge 1 ] && [ "$n_other" -eq 0 ]; then
            good "$B" "B2: $exp_upf established the demo UE's session ($demo_ip), $other_upf did not"
        else
            bad "$B" "B2: demo UE's session ($demo_ip) established on $exp_upf $n_exp time(s), on $other_upf $n_other time(s); expected only $exp_upf"
        fi
    else
        bad "$B" "B2: no demo UE address"
    fi

    # --- B3 ------------------------------------------------------------------
    local jobs_to exec_a exec_b exec_exp exec_other njobs
    njobs="$(d443f_count 'JOB job=[0-9]+ ' "$dir/ue.log")"
    jobs_to="$( { grep -oE 'JOB job=[0-9]+ eas=[a-z0-9-]+' "$dir/ue.log" 2>/dev/null || true; } \
        | sed 's/.* eas=//' | sort | uniq -c | sort -rn | awk 'NR == 1 { print $2 }')"
    exec_a="$(d443f_count "EAS-EXEC job=[0-9]+ src=${demo_re} eas=eas-a " "$dir/eas-a.log")"
    exec_b="$(d443f_count "EAS-EXEC job=[0-9]+ src=${demo_re} eas=eas-b " "$dir/eas-b.log")"
    if [ "$exp_eas" = eas-a ]; then exec_exp="$exec_a" exec_other="$exec_b"; else exec_exp="$exec_b" exec_other="$exec_a"; fi
    local execs="EAS-EXEC from ${demo_ip:-?}: eas-a $exec_a, eas-b $exec_b"
    # A JOB line's eas= is the EAS eesd returned, not where the job ran: say so,
    # and say when no job reached any EAS (an unreachable or stopped EAS).
    [ $((exec_a + exec_b)) -eq 0 ] && execs="$execs; no job reached an EAS"
    if [ -z "$demo_ip" ]; then
        bad "$B" "B3: no demo UE address"
    elif [ "$njobs" -eq 0 ]; then
        bad "$B" "B3: the demo UE logged no JOB line ($execs)"
    elif [ -z "$jobs_to" ]; then
        bad "$B" "B3: the demo UE ran its jobs on-device, expected $exp_eas ($execs)"
    elif [ "$jobs_to" != "$exp_eas" ]; then
        bad "$B" "B3: eesd selected $jobs_to for the demo UE's jobs, expected $exp_eas ($execs)"
    elif [ "$exec_other" -gt 0 ]; then
        bad "$B" "B3: EAS-EXEC on $other_eas for the demo UE, expected $exp_eas only ($execs)"
    elif [ "$exec_exp" -eq 0 ]; then
        bad "$B" "B3: no EAS-EXEC on $exp_eas from the demo UE, though its jobs went there ($execs)"
    else
        good "$B" "B3: the demo UE's jobs ran on $exp_eas ($execs)"
    fi

    # --- B4 ------------------------------------------------------------------
    {
        echo "job,eas,rtt_ms,predicted_ms,result"
        { grep -oE 'JOB job=[0-9]+ .*' "$dir/ue.log" 2>/dev/null || true; } | awk '
            {
                job = eas = rtt = pred = res = ""
                for (i = 1; i <= NF; i++) {
                    if ($i ~ /^job=/) job = substr($i, 5)
                    else if ($i ~ /^eas=/) eas = substr($i, 5)
                    else if ($i ~ /^rtt=/) rtt = substr($i, 5)
                    else if ($i ~ /^predicted=/) pred = substr($i, 11)
                    else if ($i ~ /^result=/) res = substr($i, 8)
                }
                if ($0 ~ /on-device fallback/) { eas = "on-device"; res = "on-device" }
                print job "," eas "," rtt "," pred "," res
            }'
    } > "$dir/rtt.csv"
    local n_good
    if [ "$result" = ok ]; then
        n_good="$(d443f_count "JOB job=[0-9]+ eas=${exp_eas} rtt=[0-9]+ .*result=ok" "$dir/ue.log")"
        if [ "$n_good" -ge 8 ]; then
            good "$B" "B4: $n_good/$njobs jobs result=ok on $exp_eas"
        else
            bad "$B" "B4: $n_good/$njobs jobs result=ok on $exp_eas, need 8 of 10"
        fi
    else
        # Answered late (a numeric rtt): the EAS ran the job and its compute
        # made it miss, not a lost packet.
        local n_slow
        n_good="$(d443f_count "JOB job=[0-9]+ eas=${exp_eas} rtt=[0-9]+ .*result=deadline-miss" "$dir/ue.log")"
        n_slow="$(d443f_count "EAS-EXEC job=[0-9]+ src=${demo_re:-none} eas=${exp_eas} .*compute=20ms" "$dir/$exp_eas.log")"
        if [ "$n_good" -ge 8 ] && [ "$n_slow" -ge 8 ]; then
            good "$B" "B4: $n_good/$njobs jobs answered late (deadline-miss) by $exp_eas, $n_slow EAS-EXEC with compute=20ms"
        else
            bad "$B" "B4: $n_good/$njobs jobs answered late (deadline-miss) by $exp_eas and $n_slow EAS-EXEC with compute=20ms, need 8 of 10 each"
        fi
    fi

    # --- C1 ------------------------------------------------------------------
    if [ "$(d443f_count '\[demo:d443a-edge-budget\] LOAD eas=eas-a avlComp 50 -> 5' "$dir/eas-a.log")" -ge 1 ]; then
        good "$C" "C1: eas-a LOAD avlComp 50 -> 5"
    else
        bad "$C" "C1: eas-a logged no 'LOAD eas=eas-a avlComp 50 -> 5'"
    fi

    # --- C2 ------------------------------------------------------------------
    if [ "$kind" = sessions ]; then
        local nz_smf nz_upf gauge
        nz_smf="$(d443f_count "LCI peer=${peer_a} metric=[1-9][0-9]* seq=" "$dir/smf.log")"
        nz_upf="$(d443f_count 'LCI metric=[1-9][0-9]* lci_seq=' "$dir/upf-a.log")"
        gauge="$(d443f_count "^smf_d443f_upf_load\\{peer=\"${peer_a}\"\\} 0\$" "$dir/metrics-smf.txt")"
        if [ "$nz_smf" -eq 0 ] && [ "$nz_upf" -eq 0 ] && [ "$gauge" -eq 1 ]; then
            good "$C" "C2: upf-a's load stayed 0 after the load act (no non-zero LCI; smf_d443f_upf_load{peer=\"upf-a\"} 0)"
        else
            bad "$C" "C2: sessions mode let the EAS load reach upf-a's LCI: smf non-zero LCI lines $nz_smf, upfd-a $nz_upf, gauge 0 found $gauge time(s)"
        fi
    else
        local upf_seqs smf_seqs pair
        upf_seqs="$( { grep -oE 'LCI metric=90 lci_seq=[0-9]+ \(eas busy 90%, occupancy 0% of 10\)' "$dir/upf-a.log" 2>/dev/null || true; } \
            | sed 's/.*lci_seq=\([0-9]*\).*/\1/' | sort -u)"
        smf_seqs="$( { grep -oE "LCI peer=${peer_a} metric=90 seq=[0-9]+" "$dir/smf.log" 2>/dev/null || true; } \
            | sed 's/.*seq=//' | sort -u)"
        pair="$(comm -12 <(printf '%s\n' "$upf_seqs") <(printf '%s\n' "$smf_seqs") | sed '/^$/d' | head -1)"
        if [ -z "$upf_seqs" ]; then
            bad "$C" "C2: upfd-a logged no 'LCI metric=90 lci_seq=<s> (eas busy 90%, occupancy 0% of 10)'"
        elif [ -z "$pair" ]; then
            bad "$C" "C2: no smf 'LCI peer=upf-a metric=90 seq=<s>' with upfd-a's lci_seq (upfd-a: $(printf '%s' "$upf_seqs" | tr '\n' ' '); smf: $(printf '%s' "$smf_seqs" | tr '\n' ' '))"
        else
            good "$C" "C2: upfd-a LCI metric=90 lci_seq=$pair (eas busy 90%) paired with smf LCI peer=upf-a metric=90 seq=$pair"
        fi
    fi

    # --- C3 ------------------------------------------------------------------
    local b_re
    b_re="$(d443f_ere "$(d443f_upf_ip upf-b)")"
    if [ "$kind" != upf-b-down ]; then
        local tenant_ip
        tenant_ip="$(d443f_ue_ip "$dir/ue-tenant.log")"
        if [ -z "$tenant_ip" ]; then
            bad "$C" "C3: the tenant UE logged no 'PDU Session N established with IP'"
        elif assert_log_order "$dir/smf.log" C3 \
            "PFCP Session Establishment: UPF=${b_re}:[0-9]+, UE IP=$(d443f_ere "$tenant_ip")([^0-9]|\$)" \
            "LCI peer=${peer_b} metric=10 seq=[0-9]+" >> "$C"; then
            good "$C" "C3: the tenant ($tenant_ip) on upf-b, then smf LCI peer=upf-b metric=10"
        else
            printf 'FAIL C3: the tenant on upf-b, then LCI peer=upf-b metric=10 (above)\n' >> "$C"
            failed=1
        fi
    fi

    # --- C4 ------------------------------------------------------------------
    local cands="" p entry
    # shellcheck disable=SC2086  # the pool order splits on purpose
    for p in ${order//,/ }; do
        case "$p:$kind" in
            upf-a:*) entry="${peer_a} load=$loads_a assoc=true" ;;
            upf-b:upf-b-down) entry="${peer_b} load=[a-z0-9]+ assoc=false" ;;
            upf-b:*) entry="${peer_b} load=$loads_b assoc=true" ;;
            *) entry="$(d443f_ere "$p") load=[a-z0-9]+ assoc=[a-z]+" ;;
        esac
        cands="${cands:+$cands, }$entry"
    done
    if [ -z "$demo_ip" ]; then
        bad "$C" "C4: no demo UE address"
    elif assert_log_order "$dir/smf.log" C4 \
        "select_upf pool=2 candidates=\\[${cands}\\] chosen=$(d443f_ere "$(d443f_upf_peer "$exp_upf")") mode=${mode} reason=${reason}\$" \
        "PFCP Session Establishment: UPF=$(d443f_ere "$exp_ip"):[0-9]+, UE IP=${demo_re}([^0-9]|\$)" >> "$C"; then
        good "$C" "C4: select_upf chose $exp_upf ($reason) for the demo UE"
    else
        printf 'FAIL C4: select_upf for the demo UE (above)\n' >> "$C"
        failed=1
    fi

    # --- C5 ------------------------------------------------------------------
    if assert_log_order "$dir/ees.log" C5 \
        "EES-EDN src=$(d443f_ere "$exp_ip") edn=${exp_dn} kept=\\[${exp_eas}\\] dropped=\\[${other_eas}\\]" \
        "EES-SEL ac=ac-d443f src=static selected=\\[${exp_eas}\\]" >> "$C"; then
        good "$C" "C5: eesd mapped $exp_ip to $exp_dn and selected $exp_eas"
    else
        printf 'FAIL C5: EES-EDN and EES-SEL for %s (above)\n' "$exp_eas" >> "$C"
        failed=1
    fi

    # --- C6 ------------------------------------------------------------------
    if [ "$kind" = compute ]; then
        local fb_before fb_after
        fb_before="$(d443f_metric_sum upf_d443f_lci_fallback_total "$dir/metrics-upf-a.before.txt")"
        fb_after="$(d443f_metric_sum upf_d443f_lci_fallback_total "$dir/metrics-upf-a.txt")"
        if [ ! -s "$dir/metrics-upf-a.txt" ]; then
            bad "$C" "C6: no scrape of upf-a's /metrics"
        elif [ "$fb_after" -eq "$fb_before" ]; then
            good "$C" "C6: upf-a upf_d443f_lci_fallback_total stayed $fb_after from the load act on"
        else
            bad "$C" "C6: upf-a fell back to occupancy from the load act on: upf_d443f_lci_fallback_total $fb_before -> $fb_after"
        fi
    fi

    # --- C7 ------------------------------------------------------------------
    # eesd behaves the same in both modes (compute_upf.rs), so either will do
    # there; the UPFs' and smfd's must be the phase's.
    local svc seen want
    for svc in smf upf-a upf-b ees; do
        want="$mode"
        [ "$svc" = ees ] && want="colocated-eas|sessions"
        seen="$( { grep -oE 'DEMO MODE ACTIVE: [a-z0-9=,-]+' "$dir/$svc.log" 2>/dev/null || true; } | tail -1)"
        if printf ',%s,\n' "${seen#DEMO MODE ACTIVE: }" | grep -qE ",d443f-compute-upf=($want),"; then
            good "$C" "C7: $svc runs ${seen#DEMO MODE ACTIVE: }"
        else
            bad "$C" "C7: $svc runs '${seen:-no demo}', expected d443f-compute-upf=$want"
        fi
    done

    {
        echo "kind=$kind mode=$mode order=$order demo_ip=${demo_ip:-?}"
        if [ "$failed" -eq 0 ]; then echo "PASS"; else echo "FAIL"; fi
        grep -h '^FAIL' "$B" "$C" || true
    } > "$dir/verdict.txt"
    return "$failed"
}
