#!/usr/bin/perl
# Ends this pod's gNB while its AMF is busy with a UE, run as `perl - SECS <cut.pl`. One
# second after the gNB has sent an INITIAL UE MESSAGE, it is told to end, and /two/off keeps it from
# starting again. That second is enough for the AMF to ask the old AMF for the context of the UE
# and to begin with the SMF, which scenario.sh has stopped. Too fast for a look from outside.
#
# Prints `watching`, then `cut` or `nothing`. Core Perl only (perl-base). Needs NET_RAW.
use strict;
use warnings;
use Socket;

$| = 1;
my $end = time + ($ARGV[0] // 60);
# AF_PACKET, SOCK_DGRAM, ETH_P_ALL: with ETH_P_IP it has no packet that goes out.
socket(my $s, 17, 2, unpack 'S', pack 'n', 3) or die "no packet socket: $!\n";
print "watching\n";
while ((my $left = $end - time) > 0) {
    vec(my $r = '', fileno $s, 1) = 1;
    next unless select $r, undef, undef, $left;
    next unless defined recv $s, my $p, 65535, 0;
    # SCTP's payload protocol identifier of NGAP (60), then an initiatingMessage of the procedure
    # Initial UE Message (15).
    next unless index($p, "\0\0\0\x3c\0\x0f") >= 0;
    sleep 1;
    open my $off, '>', '/two/off' or die "cannot write /two/off: $!\n";
    close $off;
    for my $comm (glob '/proc/[0-9]*/comm') {
        open my $f, '<', $comm or next;
        my $name = <$f> // '';
        kill 'TERM', $comm =~ /(\d+)/ if $name eq "nr-gnb\n";
    }
    print "cut\n";
    exit;
}
print "nothing\n";
