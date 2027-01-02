#!/usr/bin/perl
# What the SCP of relay.sh sends requests to: HTTP/2 over cleartext with prior knowledge
# (RFC 9113), in the Perl of the NF images (perl-base). Each argument is PORT:STATUS, or
# PORT:STATUS:CAUSE. A request to PORT is answered with STATUS, a ProblemDetails with CAUSE and,
# for 503, `retry-after: 30`. PORT:dead is an address where a connect gets no answer at all, as
# that of a pod that is gone: nobody takes the connections, and there is no room for another. A line of the output is a request: the port and the octets of its
# header block, which is not read, as there is no HPACK decoder here.
use strict;
use warnings;
use IO::Socket::INET;
use Socket qw(inet_aton pack_sockaddr_in);

$| = 1;
my (%server, @dead);
sub dead { my ($port) = @_; # the sockets that keep it so
    my @held = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Listen => 1, ReuseAddr => 1)
        or die "no listener on $port: $!\n";
    for (1 .. 64) {
        push @held, my $c = IO::Socket::INET->new(Proto => 'tcp', Blocking => 0) || die "no socket: $!\n";
        connect $c, pack_sockaddr_in($port, inet_aton('127.0.0.1'));
        vec(my $made = '', fileno $c, 1) = 1;
        return @held unless select undef, $made, undef, 0.3;
    }
    die "the listener on $port takes all connections\n";
}
for (@ARGV) {
    my ($port, $status, $cause) = split /:/;
    if ($status eq 'dead') { push @dead, dead($port); next }
    my $socket = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Listen => 64, ReuseAddr => 1)
        or die "no listener on $port: $!\n";
    $server{ fileno $socket } = { socket => $socket, port => $port, status => $status, cause => $cause };
}

sub frame { my ($type, $flags, $stream, $data) = @_;
    return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data;
}
sub header { my ($name, $value) = @_; return pack 'C C/a C/a', 0, $name, $value } # not indexed
# SETTINGS and a WINDOW_UPDATE: windows that do not close in a run.
my $OPEN = frame(4, 0, 0, pack 'nN', 4, 0x7FFFFFFF) . frame(8, 0, 0, pack 'N', 0x7FFF0000);

sub answer { my ($c, $stream) = @_;
    my ($s, $body) = ($c->{server}, '{}');
    $body = qq({"status":$s->{status},"cause":"$s->{cause}"}) if $s->{cause};
    print "$s->{port} ", delete $c->{size}{$stream}, "\n";
    my $head = pack('C C/a', 8, $s->{status})
        . header('content-type', $s->{cause} ? 'application/problem+json' : 'application/json');
    $head .= header('retry-after', 30) if $s->{status} == 503;
    syswrite $c->{socket}, frame(1, 4, $stream, $head) . frame(0, 1, $stream, $body);
}

sub serve { my ($c) = @_; # false when the connection is over
    sysread($c->{socket}, $c->{in}, 65536, length $c->{in}) or return 0;
    if (!$c->{greeted}) {
        return 1 if length $c->{in} < 24;
        substr $c->{in}, 0, 24, ''; # the client's preface
        $c->{greeted} = 1;
    }
    while (length $c->{in} >= 9) {
        my ($high, $low, $type, $flags, $stream) = unpack 'CnCCN', $c->{in};
        my $length = $high << 16 | $low;
        last if length $c->{in} < 9 + $length;
        my $data = substr $c->{in}, 9, $length;
        substr $c->{in}, 0, 9 + $length, '';
        if ($type == 4 && !($flags & 1)) { syswrite $c->{socket}, frame(4, 1, 0, '') }
        elsif ($type == 6 && !($flags & 1)) { syswrite $c->{socket}, frame(6, 1, 0, $data) }
        elsif ($type == 1 || $type == 9) { # HEADERS and CONTINUATION
            $c->{size}{$stream} += $length;
            $c->{ended}{$stream} = 1 if $type == 1 && $flags & 1;
            answer($c, $stream) if $flags & 4 && delete $c->{ended}{$stream};
        }
        elsif ($type == 0 && $flags & 1) { answer($c, $stream) }
    }
    return 1;
}

$SIG{PIPE} = 'IGNORE';
my %connection;
while (1) {
    my $ready = '';
    vec($ready, $_, 1) = 1 for keys %server, keys %connection;
    next if select($ready, undef, undef, undef) < 1;
    for my $n (grep { vec $ready, $_, 1 } keys %connection) {
        next if serve($connection{$n});
        close((delete $connection{$n})->{socket});
    }
    for my $s (map { $server{$_} } grep { vec $ready, $_, 1 } keys %server) {
        my $socket = $s->{socket}->accept or next;
        $connection{ fileno $socket } = { socket => $socket, in => '', server => $s };
        syswrite $socket, $OPEN;
    }
}
