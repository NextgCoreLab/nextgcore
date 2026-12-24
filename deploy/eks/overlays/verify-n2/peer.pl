#!/usr/bin/perl
# An SCTP peer for verify-n2: SCTP in UDP, as the AMF's `userspace` backend speaks it. It sets
# associations up and answers what an SCTP peer must answer, but sends no NGAP. Core Perl only
# (perl-base), so it runs in the stock AMF image.
#
#   peer.pl HOST PORT wait SECS       one association: how does it end, and when?
#   peer.pl HOST PORT restart         one association, then another from the same address and
#                                     port with a new tag, as after a restart of the peer
#   peer.pl HOST PORT handshake N AGE N INITs without a COOKIE ECHO, then three cookies: an
#                                     altered one, one that is AGE seconds old, and a fresh one
#
# One line per result on stdout, `key=value` pairs. Exit 1 if the handshake is not answered.
use strict;
use warnings;
use IO::Socket::INET;

$| = 1;
my ($host, $port, $mode, @args) = @ARGV;
die "usage: $0 HOST PORT wait|restart|handshake ...\n" unless defined $mode;

my @crc = map { my $c = $_; $c = $c & 1 ? ($c >> 1) ^ 0x82F63B78 : $c >> 1 for 1 .. 8; $c } 0 .. 255;
sub crc32c {
    my $c = 0xFFFFFFFF;
    $c = ($c >> 8) ^ $crc[($c ^ $_) & 0xFF] for unpack 'C*', $_[0];
    return $c ^ 0xFFFFFFFF;
}

sub chunk {
    my ($type, $value) = @_;
    return pack('CCn', $type, 0, 4 + length $value) . $value . "\0" x (-length($value) % 4);
}

# An end point with its own UDP port and, for each association, a new tag.
sub endpoint {
    my $socket = IO::Socket::INET->new(PeerAddr => $host, PeerPort => $port, Proto => 'udp')
        or die "no socket to $host:$port: $@\n";
    return { socket => $socket, port => $socket->sockport };
}

sub transmit {
    my ($e, $tag, @chunks) = @_;
    my $body = join '', @chunks;
    my $sum = crc32c(pack('nnNN', 5000, 5000, $tag, 0) . $body);
    $e->{socket}->send(pack('nnNV', 5000, 5000, $tag, $sum) . $body);
}

# The chunks of the next packet for this association, as [type, value]; none after `secs`.
sub receive {
    my ($e, $secs) = @_;
    my $end = time + $secs;
    while ((my $left = $end - time) >= 0) {
        my $bits = '';
        vec($bits, fileno $e->{socket}, 1) = 1;
        next unless select $bits, undef, undef, $left > 1 ? 1 : $left || 0.2;
        next unless defined $e->{socket}->recv(my $packet, 65535);
        next if length $packet < 16 or unpack('x4N', $packet) != $e->{tag};
        my ($at, @chunks) = 12;
        while ($at + 4 <= length $packet) {
            my ($type, undef, $length) = unpack "x${at}CCn", $packet;
            last if $length < 4 or $at + $length > length $packet;
            push @chunks, [$type, substr $packet, $at + 4, $length - 4];
            $at += $length + (-$length % 4);
        }
        return @chunks;
    }
    return;
}

# Sends an INIT. Returns the State Cookie of the INIT ACK, or nothing.
sub init {
    my ($e, $secs) = @_;
    $e->{tag} = 1 + int rand 0xFFFFFFFE;
    transmit($e, 0, chunk(1, pack 'NNnnN', $e->{tag}, 65536, 2, 2, 1));
    return cookie($e, $secs);
}

sub cookie {
    my ($e, $secs) = @_;
    for my $c (receive($e, $secs)) {
        next unless $c->[0] == 2 and length $c->[1] > 16;
        my ($at, $value) = (16, $c->[1]);
        $e->{peer} = unpack 'N', $value;
        while ($at + 4 <= length $value) {
            my ($type, $length) = unpack "x${at}nn", $value;
            last if $length < 4;
            return substr $value, $at + 4, $length - 4 if $type == 7;
            $at += $length + (-$length % 4);
        }
    }
    return;
}

# Sends a COOKIE ECHO. Returns what the answer is: COOKIE-ACK, ERROR-<cause>, ABORT or none.
sub echo {
    my ($e, $cookie, $secs) = @_;
    transmit($e, $e->{peer}, chunk(10, $cookie));
    for my $c (receive($e, $secs)) {
        return 'COOKIE-ACK' if $c->[0] == 11;
        return 'ERROR-' . unpack 'n', $c->[1] if $c->[0] == 9 and length $c->[1] >= 2;
        return 'ABORT' if $c->[0] == 6;
    }
    return 'none';
}

sub connected {
    my ($e) = @_;
    for (1 .. 5) {
        my $cookie = init($e, 3);
        return if defined $cookie and echo($e, $cookie, 3) eq 'COOKIE-ACK';
    }
    print "connect=none port=$e->{port}\n";
    exit 1;
}

if ($mode eq 'wait') {
    my $e = endpoint();
    connected($e);
    my ($start, $heartbeats, $end) = (time, 0, '');
    print "connect=COOKIE-ACK port=$e->{port}\n";
    while (!$end and time - $start < $args[0]) {
        for my $c (receive($e, 1)) {
            if ($c->[0] == 4) { $heartbeats++; transmit($e, $e->{peer}, chunk(5, $c->[1])); }
            elsif ($c->[0] == 6) { $end = 'ABORT'; }
            elsif ($c->[0] == 7) {
                transmit($e, $e->{peer}, chunk(8, ''));
                $end = 'SHUTDOWN';
            }
        }
    }
    my $after = time - $start;
    my $complete = $end eq 'SHUTDOWN' && grep({ $_->[0] == 14 } receive($e, 5)) ? 'yes' : 'no';
    transmit($e, $e->{peer}, chunk(6, '')) unless $end;
    printf "end=%s after=%d complete=%s heartbeats=%d\n", $end || 'none', $after, $complete, $heartbeats;
} elsif ($mode eq 'restart') {
    my $e = endpoint();
    for (1, 2) {
        connected($e);
        print "connect=COOKIE-ACK port=$e->{port}\n";
        sleep 1;
    }
    transmit($e, $e->{peer}, chunk(6, ''));
} elsif ($mode eq 'handshake') {
    my ($n, $age) = @args;
    my $answered = 0;
    for (1 .. $n) {
        $answered++ if defined init(endpoint(), 2);
    }
    print "inits=$n answered=$answered\n";
    my ($altered, $old, $fresh) = map { endpoint() } 1 .. 3;
    my $cookie = init($old, 3);
    defined $cookie or die "no INIT ACK\n";
    my $changed = init($altered, 3);
    defined $changed or die "no INIT ACK\n";
    my $middle = length($changed) >> 1;
    substr($changed, $middle, 1) = chr(ord(substr $changed, $middle, 1) ^ 1);
    printf "cookie=altered answer=%s port=%d\n", echo($altered, $changed, 3), $altered->{port};
    sleep $age;
    printf "cookie=old answer=%s port=%d\n", echo($old, $cookie, 3), $old->{port};
    $cookie = init($fresh, 3);
    defined $cookie or die "no INIT ACK\n";
    printf "cookie=fresh answer=%s port=%d\n", echo($fresh, $cookie, 3), $fresh->{port};
    transmit($fresh, $fresh->{peer}, chunk(6, ''));
} else {
    die "no mode '$mode'\n";
}
