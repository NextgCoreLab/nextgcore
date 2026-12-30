# shellcheck shell=bash
# own_sbi, for a scenario.sh of an overlay: a request to the SBI of an NF, sent in the pod of that
# NF to the address of the pod (#3904). The AMF, AUSF, BSF, NSSF, PCF, SMF, UDM and UDR of k8s/
# listen on that address only, not on 127.0.0.1. An NF that listens on every address answers there
# too. test_own_address.py fails when an overlay asks 127.0.0.1 of an NF that does not listen on it.
#
# It needs K (kubectl in the namespace). The deployment and its container have the name of the NF.
own_sbi() { # NF PATH [CURL ARGS]: what curl prints; with `@-` among ARGS the body is stdin
  local nf="$1" path="$2" stdin=""; shift 2
  [[ " $* " != *" @- "* ]] || stdin=yes
  # A pod with two addresses has that of status.podIP first.
  # shellcheck disable=SC2016  # expanded in the pod
  "${K[@]}" exec ${stdin:+-i} "deploy/${nf}" -c "${nf}" -- sh -c '
    path="$1"; shift
    exec curl -s --http2-prior-knowledge "$@" "http://$(hostname -i | cut -d" " -f1):7777/${path}"' \
    own-sbi "${path}" "$@"
}
