#!/usr/bin/perl
# Packets for verify-ran, run inside a pod as `perl - MODE ... <wire.pl`. Core Perl only
# (perl-base), which every image of the stack has; it is without Time::HiRes.
#
#   tap SECS PORT...                      each IPv4 UDP packet from or to a PORT that the pod's
#                                         interfaces see, one line each. Needs NET_RAW.
#   send SECS MBITS FROM TO PORT...       numbered UDP packets of 1200 octets, to the PORTs in turn.
#                                         FROM is an address, or ADDRESS:PORT
#   sink SECS PORT                        counts what arrives: `mbits=N`, over the SECS that
#                                         begin one second after the first packet
#   numbers SECS PORT                     what `send` sent to this one PORT, until SECS without a
#                                         packet: `received=N lost=N reordered=N`, where lost are
#                                         the numbers missing between the first and the last
#   notified SECS PORT                    an HTTP/2 server that takes every request with 204, and
#                                         prints the body of each on a line
#   gtp HOST TEID FROM UE                 three G-PDUs for the tunnel TEID, each with a UDP packet
#                                         to the UE: port 4001 behind an extension header of the
#                                         unknown type 0x04, which may be skipped; port 4002
#                                         behind one of type 0x83, which may not; port 4003 with
#                                         the S flag, no E flag and 0x85 in the last octet
#   read PORT                             for the self-test: what tap says of each line of stdin,
#                                         the octets of a UDP packet to this PORT
#
# A line of tap: `in|out FROM:PORT TO:PORT octets=N dscp=N`, where N octets is the payload of the
# packet that the line is of, and `hex=` with the octets, or for GTP-U
# `type=N qfi=N to=PORT`, the port of the packet in the G-PDU. SCTP in UDP (N2) has one line for
# each NGAP message, `ngap=initiating|successful|unsuccessful/PROCEDURE-CODE hex=...`.
#
# The kernel can join UDP packets of a flow that follow each other closely (GRO). A UDP socket has
# them apart again, but a packet socket has one long packet, with the payloads one after the other.
# tap takes those of GTP-U and N2 apart: their lines have the same `octets`. Others it cannot, as
# they do not say where they end. What it cannot read has a line with `unread=N`, the octets left.
use strict;
use warnings;
use POSIX ();
use Socket;

$| = 1;
my ($mode, @args) = @ARGV;
die "usage: tap|send|sink|numbers|notified|gtp ...\n" unless defined $mode;

sub now { return (POSIX::times())[0] / POSIX::sysconf(POSIX::_SC_CLK_TCK()) } # seconds, by 1/100
sub nap { return select undef, undef, undef, $_[0] }

# The GTP-U messages of a packet, by the length that each has, and how many octets are left.
sub gtp_messages {
    my ($m) = @_;
    my @messages;
    while (length $m >= 8) {
        my $n = 8 + unpack 'n', substr $m, 2, 2;
        last if $n > length $m;
        push @messages, substr $m, 0, $n, '';
    }
    return length $m, @messages;
}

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

# The NGAP messages that a packet of SCTP in UDP completes. A message can be in parts, and a part
# can come again.
my (%seen, %part);
sub ngap {
    my ($m, $from) = @_;
    my ($at, $chunks, @messages) = (12, 0);
    while ($at + 4 <= length $m) {
        # After a whole chunk, the header of the next packet of joined ones: the same ports and
        # verification tag.
        if ($chunks && $at + 12 <= length $m && substr($m, $at, 8) eq substr $m, 0, 8) {
            $at += 12;
            $chunks = 0;
            next;
        }
        my ($type, $flags, $n) = unpack 'CCn', substr $m, $at, 4;
        last if $n < 4 || $at + $n > length $m;
        if ($type == 0 && $n > 16) {
            my ($tsn, $stream, undef, $ppid) = unpack 'NnnN', substr $m, $at + 4, 12;
            my $key = "$from/$stream";
            if ($ppid == 60 && !$seen{"$from/$tsn"}++) {
                $part{$key} = '' if $flags & 2;
                $part{$key} .= substr $m, $at + 16, $n - 16;
                push @messages, delete $part{$key} if $flags & 1;
            }
        }
        $at += ($n + 3) & ~3;
        $chunks++;
    }
    my %kind = (0 => 'initiating', 0x20 => 'successful', 0x40 => 'unsuccessful');
    my @lines = map {
        my ($kind, $code) = unpack 'CC', $_;
        sprintf 'ngap=%s/%d hex=%s', $kind{$kind} // $kind, $code, unpack 'H*', $_;
    } @messages;
    return @lines, $at < length $m ? 'unread=' . (length($m) - $at) : ();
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
        show($way, inet_ntoa($src) . ":$sport", inet_ntoa($dst) . ":$dport", $tos >> 2, $m);
    }
}

sub show { # a line for each message of a packet
    my ($way, $from, $to, $dscp, $m) = @_;
    my $of = sprintf '%s %s %s octets=%d dscp=%d', $way, $from, $to, length $m, $dscp;
    my @said = 'hex=' . unpack 'H*', $m;
    if ("$from $to" =~ /:38412\b/) {
        @said = ngap($m, $from);
    } elsif ("$from $to" =~ /:2152\b/) {
        my ($left, @messages) = gtp_messages($m);
        @said = ((map { gtp($_) } @messages), $left ? "unread=$left" : ());
    }
    print "$of $_\n" for @said;
}

sub read_hex {
    my ($port) = @_;
    while (my $line = <STDIN>) {
        chomp $line;
        show('in', "10.0.0.1:$port", '10.0.0.2:55475', 0, pack 'H*', $line);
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
    my ($address, $port) = split /:/, $from;
    my $s = udp($address, $port // 0);
    my @to = map { pack_sockaddr_in $_, inet_aton $to } @ports;
    my ($start, $n, $rate) = (now(), 0, $mbits * 1e6 / 8 / 1228);
    while ((my $now = now() - $start) < $secs) {
        while ($n < $now * $rate) {
            send $s, pack('N', $n) . 'v' x 1196, 0, $to[$n % @to];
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

sub numbers {
    my ($secs, $port) = @_;
    my $s = udp('0.0.0.0', $port);
    print "listening\n";
    my (%got, $first, $last, $reordered);
    my $wait = $secs + 30;
    while (1) {
        vec(my $r = '', fileno $s, 1) = 1;
        last unless select $r, undef, undef, $wait;
        recv $s, my $p, 65535, 0;
        my $n = unpack 'N', $p;
        next if $got{$n}++;
        $first = $n if !defined $first || $n < $first;
        if (defined $last && $n < $last) { $reordered++ } else { $last = $n }
        $wait = $secs;
    }
    my $n = keys %got;
    printf "received=%d lost=%d reordered=%d\n", $n, $n ? $last - $first + 1 - $n : 0, $reordered // 0;
}

# Just enough of HTTP/2 for a client with prior knowledge: no header is read, and one connection
# has 64 KiB of bodies.
sub notified {
    my ($secs, $port) = @_;
    socket(my $l, PF_INET, SOCK_STREAM, 6) or die "no socket: $!\n";
    setsockopt $l, SOL_SOCKET, SO_REUSEADDR, 1;
    bind($l, pack_sockaddr_in($port, INADDR_ANY)) && listen($l, 16) or die "cannot listen on $port: $!\n";
    print "listening\n";
    my $frame = sub { my ($type, $flags, $stream, $data) = @_;
        return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data };
    my (%buffer, %body, %socket);
    my $end = now() + $secs;
    while ((my $left = $end - now()) > 0) {
        my $r = '';
        vec($r, fileno $_, 1) = 1 for $l, values %socket;
        next unless select $r, undef, undef, $left;
        if (vec $r, fileno $l, 1) {
            accept(my $c, $l) or next;
            my $id = fileno $c;
            ($socket{$id}, $buffer{$id}) = ($c, '');
            syswrite $c, $frame->(4, 0, 0, '');
        }
        for my $id (grep { vec $r, $_, 1 } keys %socket) {
            my $c = $socket{$id};
            if (!sysread $c, $buffer{$id}, 65536, length $buffer{$id}) {
                delete $socket{$id};
                next;
            }
            my $preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
            next if index($preface, $buffer{$id}) == 0;
            $buffer{$id} =~ s/^\Q$preface\E//;
            while (length $buffer{$id} >= 9) {
                my ($high, $low, $type, $flags, $stream) = unpack 'CnCCN', $buffer{$id};
                my $n = ($high << 16) + $low;
                last if length $buffer{$id} < 9 + $n;
                my $data = substr substr($buffer{$id}, 0, 9 + $n, ''), 9;
                syswrite $c, $frame->(4, 1, 0, '') if $type == 4 && !($flags & 1);
                syswrite $c, $frame->(6, 1, 0, $data) if $type == 6 && !($flags & 1);
                if ($type == 0) {
                    $data = substr $data, 1, $n - 1 - unpack 'C', $data if $flags & 8;
                    $body{"$id/$stream"} .= $data;
                }
                if ($type < 2 && $flags & 1) {
                    my $body = delete $body{"$id/$stream"} // '';
                    print $body =~ tr/\r\n/  /r, "\n";
                    syswrite $c, $frame->(1, 5, $stream, "\x89");    # :status 204
                }
            }
        }
    }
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

my %modes = (tap => \&tap, send => \&send_udp, sink => \&sink, numbers => \&numbers, notified => \&notified,
    gtp => \&send_gtp, read => \&read_hex);
($modes{$mode} or die "no mode $mode\n")->(@args);
