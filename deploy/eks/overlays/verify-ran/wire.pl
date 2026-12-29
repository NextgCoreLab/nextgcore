#!/usr/bin/perl
# Packets for verify-ran, run inside a pod as `perl - MODE ... <wire.pl`. Core Perl only
# (perl-base), which every image of the stack has; it is without Time::HiRes.
#
#   tap SECS PORT...                      each IPv4 UDP packet from or to a PORT that the pod's
#                                         interfaces see, one line each. Needs NET_RAW.
#   send SECS MBITS FROM TO PORT...       UDP packets of 1200 octets, to the PORTs in turn
#   sink SECS PORT                        counts what arrives: `mbits=N`, over the SECS that
#                                         begin one second after the first packet
#   gtp HOST TEID FROM UE                 three G-PDUs for the tunnel TEID, each with a UDP packet
#                                         to the UE: port 4001 behind an extension header of the
#                                         unknown type 0x04, which may be skipped; port 4002
#                                         behind one of type 0x83, which may not; port 4003 with
#                                         the S flag, no E flag and 0x85 in the last octet
#
# A line of tap: `in|out FROM:PORT TO:PORT dscp=N` and `hex=` with the octets, or for GTP-U
# `type=N qfi=N to=PORT`, the port of the packet in the G-PDU.
use strict;
use warnings;
use POSIX ();
use Socket;

$| = 1;
my ($mode, @args) = @ARGV;
die "usage: tap|send|sink|gtp ...\n" unless defined $mode;

sub now { return (POSIX::times())[0] / POSIX::sysconf(POSIX::_SC_CLK_TCK()) } # seconds, by 1/100
sub nap { return select undef, undef, undef, $_[0] }

# The PDU session container and the inner port of a GTP-U message.
sub gtp {
    my ($m) = @_;
    my ($flags, $type) = unpack 'CC', $m;
    my ($at, $next, $qfi) = (8, 0, 'none');
    if ($flags & 7) {
        $next = $flags & 4 ? unpack('C', substr $m, 11, 1) : 0;
        $at = 12;
    }
    while ($next && $at < length $m) {
        my $n = 4 * unpack 'C', substr $m, $at, 1;
        last unless $n;
        $qfi = unpack('C', substr $m, $at + 2, 1) & 63 if $next == 0x85;
        $next = unpack 'C', substr $m, $at + $n - 1, 1;
        $at += $n;
    }
    my $ip = substr $m, $at;
    my $to = 'none';
    if (length $ip >= 28 && unpack('C', $ip) >> 4 == 4 && unpack('C', substr $ip, 9, 1) == 17) {
        $to = unpack 'n', substr $ip, 4 * (unpack('C', $ip) & 15) + 2, 2;
    }
    return "type=$type qfi=$qfi to=$to";
}

sub tap {
    my ($secs, @ports) = @_;
    my %port = map { $_ => 1 } @ports;
    # AF_PACKET, SOCK_DGRAM, ETH_P_ALL: with ETH_P_IP it has no packet that goes out.
    socket(my $s, 17, 2, unpack 'S', pack 'n', 3) or die "no packet socket: $!\n";
    print "tapping\n";
    my $end = now() + $secs;
    while ((my $left = $end - now()) > 0) {
        vec(my $r = '', fileno $s, 1) = 1;
        next unless select $r, undef, undef, $left;
        my $from = recv $s, my $p, 65535, 0;
        next unless defined $from && length $p >= 28;
        my ($vihl, $tos, $len, $proto, $src, $dst) = unpack 'CCnx5Cx2a4a4', $p;
        my $ihl = 4 * ($vihl & 15);
        next unless $vihl >> 4 == 4 && $proto == 17;
        my ($sport, $dport) = unpack 'nn', substr $p, $ihl, 4;
        next unless $port{$sport} || $port{$dport};
        my $m = substr $p, $ihl + 8, $len - $ihl - 8;
        my $way = unpack('x10C', $from) == 4 ? 'out' : 'in';
        my $gtp = ($sport == 2152 || $dport == 2152) && length $m >= 8;
        printf "%s %s:%d %s:%d dscp=%d %s\n", $way, inet_ntoa($src), $sport, inet_ntoa($dst),
            $dport, $tos >> 2, $gtp ? gtp($m) : 'hex=' . unpack 'H*', $m;
    }
}

sub udp {
    my ($address, $port) = @_;
    socket(my $s, PF_INET, SOCK_DGRAM, 17) or die "no socket: $!\n";
    setsockopt $s, SOL_SOCKET, SO_RCVBUF, pack 'l', 4 << 20;
    bind($s, pack_sockaddr_in($port, inet_aton $address)) or die "cannot bind $address:$port: $!\n";
    return $s;
}

sub send_udp {
    my ($secs, $mbits, $from, $to, @ports) = @_;
    my $s = udp($from, 0);
    my @to = map { pack_sockaddr_in $_, inet_aton $to } @ports;
    my ($start, $n, $rate) = (now(), 0, $mbits * 1e6 / 8 / 1228);
    while ((my $now = now() - $start) < $secs) {
        while ($n < $now * $rate) {
            send $s, 'v' x 1200, 0, $to[$n % @to];
            $n++;
        }
        nap(0.002);
    }
    print "sent=$n\n";
}

sub sink {
    my ($secs, $port) = @_;
    my $s = udp('0.0.0.0', $port);
    print "listening\n";
    my ($first, $octets, $end) = (undef, 0, now() + $secs + 30);
    while ((my $left = $end - now()) > 0) {
        vec(my $r = '', fileno $s, 1) = 1;
        last unless select $r, undef, undef, $left;
        recv $s, my $p, 65535, 0;
        my $now = now();
        ($first, $end) = ($now, $now + 1 + $secs) unless defined $first;
        # With the IP and UDP headers, as the network counts.
        $octets += 28 + length $p if $now >= $first + 1 && $now < $first + 1 + $secs;
    }
    printf "mbits=%.1f\n", $octets * 8 / $secs / 1e6;
}

sub inner {
    my ($from, $to, $port) = @_;
    my $data = 'verify-ran';
    my $udp = pack('nnnn', 4000, $port, 8 + length $data, 0) . $data;
    my $ip = pack 'CCnnnCCna4a4', 0x45, 0, 20 + length $udp, 0, 0, 64, 17, 0, inet_aton($from), inet_aton $to;
    my $sum = 0;
    $sum += $_ for unpack 'n*', $ip;
    $sum = ($sum & 0xffff) + ($sum >> 16) while $sum >> 16;
    substr($ip, 10, 2) = pack 'n', ~$sum & 0xffff;
    return $ip . $udp;
}

sub send_gtp {
    my ($host, $teid, $from, $ue) = @_;
    my $s = udp('0.0.0.0', 0);
    my $to = pack_sockaddr_in 2152, inet_aton($host) || die "no address of $host\n";
    my $container = pack 'CCCC', 1, 0, 1, 0;    # downlink, QFI 1, no further header
    for (['34', 0x04, 4001], ['34', 0x83, 4002], ['32', 0x85, 4003]) {
        my ($flags, $next, $port) = @$_;
        my $rest = pack('nCC', 7, 0, $next)
            . ($flags eq '34' ? pack('CCCC', 1, 0, 0, 0x85) . $container : '') . inner($from, $ue, $port);
        send $s, pack('H2Cn', $flags, 255, length $rest) . pack('N', oct $teid) . $rest, 0, $to;
        nap(0.2);
    }
    print "sent=3\n";
}

my %modes = (tap => \&tap, send => \&send_udp, sink => \&sink, gtp => \&send_gtp);
($modes{$mode} or die "no mode $mode\n")->(@args);
