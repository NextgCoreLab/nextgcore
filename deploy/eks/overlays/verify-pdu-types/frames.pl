#!/usr/bin/perl
# Packets and frames for verify-pdu-types, run inside a pod as `perl - MODE ... <frames.pl`. Core
# Perl only (perl-base), which the images of the UPF and of the UE have.
#
#   n3 SECS                          what the G-PDUs carry that this pod gets and sends, one line
#                                    each: `in|out qfi=N`, and `udp FROM TO` with the ports,
#                                    `eth TYPE` for a frame, `vlan ID TYPE` for one with a
#                                    C-TAG, or `other`
#   frames IFACE SECS                the frames that come in: `SOURCE DESTINATION TYPE`
#   send IFACE TO TYPE N [VLAN [SOURCE]]
#                                    N frames with this Ethertype, one each 0.2 s; without a tag if
#                                    VLAN is `none`, and from the address of IFACE or from SOURCE
#   udp FROM PORT TO PORT N          N datagrams, the same, IPv4 or IPv6
#   arp IFACE FROM TO SECS           asks who has the IPv4 address TO, and prints the MAC address
#                                    of the first answer, or `none`
#   ns IFACE FROM TO SECS            the same for an IPv6 address, by a Neighbour Solicitation
#
# n3 and frames print `ready` first. All but udp need NET_RAW.
use strict;
use warnings;
use Socket qw(:DEFAULT inet_pton inet_ntop pack_sockaddr_in6);
use POSIX ();

$| = 1;
use constant { AF_PACKET => 17, ALL => 3, OUTGOING => 4 };
my ($mode, @args) = @ARGV;

sub now { return (POSIX::times())[0] / POSIX::sysconf(POSIX::_SC_CLK_TCK()) } # seconds, by 1/100
sub nap { return select undef, undef, undef, $_[0] }
sub mac { return join ':', unpack '(H2)6', $_[0] }
sub bytes { return pack '(H2)*', split /[:-]/, $_[0] }

# The number and the MAC address of an interface.
sub of {
    my ($iface, $what) = @_;
    open my $f, '<', "/sys/class/net/$iface/$what" or die "no interface $iface\n";
    chomp(my $value = <$f>);
    return $value;
}

# A socket for whole frames; with an IFACE for this one alone.
sub raw {
    my ($iface) = @_;
    socket my $s, AF_PACKET, SOCK_RAW, unpack 'S', pack 'n', ALL or die "no packet socket: $!\n";
    if (defined $iface) {
        bind $s, address($iface) or die "cannot bind to $iface: $!\n";
    }
    return $s;
}
sub address { return pack 'S n l S C C a8', AF_PACKET, ALL, of($_[0], 'ifindex'), 0, 0, 6, '' }

# Calls $take with each frame and whether it goes out, until SECS are over or it returns true.
sub each_frame {
    my ($s, $secs, $take) = @_;
    my $end = now() + $secs;
    while ((my $left = $end - now()) > 0) {
        vec(my $r = '', fileno $s, 1) = 1;
        next unless select $r, undef, undef, $left;
        my $from = recv $s, my $frame, 65535, 0;
        next unless defined $from && length $frame >= 14;
        return 1 if $take->($frame, unpack('x10C', $from) == OUTGOING);
    }
    return 0;
}

# What a PDU is. The G-PDU does not say it, so a packet is one whose length is right.
sub pdu {
    my ($p) = @_;
    my $n = length $p;
    my $version = $n ? unpack('C', $p) >> 4 : 0;
    my ($proto, $at) = (0, 0);
    if ($version == 4 && $n >= 20 && unpack('x2n', $p) == $n) {
        ($proto, $at) = (unpack('x9C', $p), 4 * (unpack('C', $p) & 15));
    } elsif ($version == 6 && $n >= 40 && unpack('x4n', $p) == $n - 40) {
        ($proto, $at) = (unpack('x6C', $p), 40);
    } else {
        return 'other' if $n < 14;
        my ($type, $tag, $inner) = unpack 'x12H4' . ($n < 18 ? '' : 'nH4'), $p;
        return $type eq '8100' && defined $tag ? sprintf 'vlan %d %s', $tag & 0xfff, $inner : "eth $type";
    }
    return $proto == 17 && $n >= $at + 8 ? join ' ', 'udp', unpack "x${at}nn", $p : 'other';
}

sub gpdu {
    my ($m) = @_;
    my ($flags, $type) = unpack 'CC', $m;
    return unless $type == 255;
    my ($at, $next, $qfi) = (8, 0, 'none');
    if ($flags & 7) {
        $next = $flags & 4 ? unpack('x11C', $m) : 0;
        $at = 12;
    }
    while ($next && $at < length $m) {
        my $n = 4 * unpack "x${at}C", $m;
        last if !$n || $at + $n > length $m;
        $qfi = unpack('C', substr $m, $at + 2, 1) & 63 if $next == 0x85;
        $next = unpack 'C', substr $m, $at + $n - 1, 1;
        $at += $n;
    }
    return "qfi=$qfi " . pdu(substr $m, $at);
}

sub n3 {
    my ($secs) = @_;
    my $s = raw();
    print "ready\n";
    each_frame($s, $secs, sub {
        my ($frame, $out) = @_;
        return 0 unless unpack('x12n', $frame) == 0x0800 && length $frame >= 50;
        my $ip = substr $frame, 14;
        my ($first, $length, $proto) = unpack 'Cxnx5C', $ip;
        my $at = 4 * ($first & 15);
        return 0 unless $proto == 17 && length $ip >= $at + 16;
        my ($from, $to) = unpack "x${at}nn", $ip;
        return 0 unless $from == 2152 || $to == 2152;
        my $what = gpdu(substr $ip, $at + 8, $length - $at - 8);
        printf "%s %s\n", $out ? 'out' : 'in', $what if defined $what;
        return 0;
    });
}

sub frames {
    my ($iface, $secs) = @_;
    my $s = raw($iface);
    print "ready\n";
    each_frame($s, $secs, sub {
        my ($frame, $out) = @_;
        my ($to, $from, $type) = unpack 'a6a6H4', $frame;
        printf "%s %s %s\n", mac($from), mac($to), $type unless $out;
        return 0;
    });
}

sub send_frames {
    my ($iface, $to, $type, $n, $vlan, $source) = @_;
    my $s = raw($iface);
    my $frame = bytes($to) . bytes($source // of($iface, 'address'))
        . (($vlan // 'none') ne 'none' ? pack 'nn', 0x8100, $vlan : '') . pack('H4', $type) . "\0" x 46;
    for (1 .. $n) {
        send $s, $frame, 0, address($iface) or die "not sent: $!\n";
        nap(0.2);
    }
    print "sent $n\n";
}

sub udp {
    my ($from, $port, $to, $to_port, $n) = @_;
    my $family = $to =~ /:/ ? AF_INET6 : AF_INET;
    my $at = sub {
        my ($address, $p) = @_;
        my $raw = inet_pton($family, $address) // die "not an address: $address\n";
        return $family == AF_INET6 ? pack_sockaddr_in6($p, $raw) : pack_sockaddr_in($p, $raw);
    };
    socket my $s, $family, SOCK_DGRAM, 17 or die "no socket: $!\n";
    bind $s, $at->($from, $port) or die "cannot bind to $from: $!\n";
    for (1 .. $n) {
        send $s, 'verify-pdu-types', 0, $at->($to, $to_port); # an ICMP error of the one before is no matter
        nap(0.2);
    }
    print "sent $n\n";
}

sub checksum {
    my ($data) = @_;
    my $sum = unpack '%32n*', $data;
    $sum = ($sum & 0xffff) + ($sum >> 16) while $sum >> 16;
    return ~$sum & 0xffff;
}

sub ask {
    my ($iface, $question, $answer, $secs) = @_;
    my $s = raw($iface);
    send $s, $question, 0, address($iface) or die "not sent: $!\n";
    my $found = 'none';
    each_frame($s, $secs, sub {
        my ($frame, $out) = @_;
        my $mac = $out ? undef : $answer->($frame);
        $found = mac($mac) if defined $mac;
        return defined $mac;
    });
    print "$found\n";
}

sub arp {
    my ($iface, $from, $to, $secs) = @_;
    my ($own, $source, $target) = (bytes(of($iface, 'address')), inet_aton($from), inet_aton($to));
    my $question = "\xff" x 6 . $own . pack('nnnCCn', 0x0806, 1, 0x0800, 6, 4, 1)
        . $own . $source . "\0" x 6 . $target . "\0" x 18;
    ask($iface, $question, sub {
        my ($type, $operation, $mac, $ip) = unpack 'x12nx6na6a4', $_[0];
        return length $_[0] >= 42 && $type == 0x0806 && $operation == 2 && $ip eq $target ? $mac : undef;
    }, $secs);
}

sub ns {
    my ($iface, $from, $to, $secs) = @_;
    my ($own, $source, $target) = (bytes(of($iface, 'address')), map { inet_pton(AF_INET6, $_) } $from, $to);
    my $group = pack('H26', 'ff0200000000000000000001ff') . substr $target, 13;
    my $body = pack('CCnN', 135, 0, 0, 0) . $target . pack('CC', 1, 1) . $own;
    substr $body, 2, 2, pack 'n', checksum($source . $group . pack('NN', length $body, 58) . $body);
    my $question = "\x33\x33" . substr($group, 12) . $own . pack('nNnCC', 0x86DD, 6 << 28, length $body, 58, 255)
        . $source . $group . $body;
    ask($iface, $question, sub {
        my ($frame) = @_;
        return undef unless length $frame >= 86;
        my ($type, $next, $kind, $flags, $about, $option, $mac) = unpack 'x12nx6Cx33CxxxCx3a16na6', $frame;
        my $solicited = $type == 0x86DD && $next == 58 && $kind == 136 && $flags & 0x40;
        return $solicited && $about eq $target && $option == 0x0201 ? $mac : undef;
    }, $secs);
}

my %modes = (n3 => \&n3, frames => \&frames, send => \&send_frames, udp => \&udp, arp => \&arp, ns => \&ns);
my $run = $modes{ $mode // '' } or die 'usage: ' . join('|', sort keys %modes) . " ...\n";
$run->(@args);
