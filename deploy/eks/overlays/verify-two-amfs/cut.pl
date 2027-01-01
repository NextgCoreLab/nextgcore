#!/usr/bin/perl
# Ends this pod's gNB while its AMF is busy with a UE, run as `perl - SECS <cut.pl`. Some time
# after the gNB has sent an INITIAL UE MESSAGE, it is told to end, and /two/off keeps it from
# starting again. That time is enough for the AMF to ask the old AMF for the context of the UE and
# to begin with the SMF, which scenario.sh has stopped, and less than the AMF waits for the SMF.
# Too fast for a look from outside.
#
# An ABORT with the address and the port of the gNB follows. Without it the AMF learns that the gNB
# is gone only when nothing has answered it for a while.
#
# Prints `watching`, then `cut` or `nothing`. Core Perl only (perl-base). Needs NET_RAW.
use strict;
use warnings;
use Socket;

my $AFTER = 2.5; # the AMF waits 3 s for the SMF

my @crc = map { my $c = $_; $c = $c & 1 ? ($c >> 1) ^ 0x82F63B78 : $c >> 1 for 1 .. 8; $c } 0 .. 255;
sub crc32c {
    my $c = 0xFFFFFFFF;
    $c = ($c >> 8) ^ $crc[($c ^ $_) & 0xFF] for unpack 'C*', $_[0];
    return $c ^ 0xFFFFFFFF;
}

# The ABORT for the association of `$p`, an IPv4 packet with SCTP in UDP (RFC 6951).
sub end_association {
    my ($p) = @_;
    my $udp = (ord($p) & 15) * 4;
    my ($gnb, $amf) = unpack 'x12 a4 a4', $p;
    my ($from, $to, $of_gnb, $of_amf, $tag) = unpack 'n2 x4 n2 N', substr $p, $udp;
    my $abort = pack 'CCn', 6, 0, 4;
    my $sum = crc32c(pack('nnNN', $of_gnb, $of_amf, $tag, 0) . $abort);
    socket(my $s, PF_INET, SOCK_DGRAM, 0) or die "no socket: $!\n";
    # The port is free when the gNB has ended.
    my $tries = 100;
    until (bind $s, pack_sockaddr_in $from, $gnb) {
        die "the gNB does not end: $!\n" unless $tries--;
        select undef, undef, undef, 0.05;
    }
    send $s, pack('nnNV', $of_gnb, $of_amf, $tag, $sum) . $abort, 0, pack_sockaddr_in $to, $amf
        or die "no ABORT: $!\n";
}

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
    select undef, undef, undef, $AFTER;
    open my $off, '>', '/two/off' or die "cannot write /two/off: $!\n";
    close $off;
    for my $comm (glob '/proc/[0-9]*/comm') {
        open my $f, '<', $comm or next;
        my $name = <$f> // '';
        kill 'TERM', $comm =~ /(\d+)/ if $name eq "nr-gnb\n";
    }
    end_association($p);
    print "cut\n";
    exit;
}
print "nothing\n";
