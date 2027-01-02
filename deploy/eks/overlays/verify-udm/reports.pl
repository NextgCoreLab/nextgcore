#!/usr/bin/perl
# A consumer of notifications for the case `report`, run in the pod of an NF as
# `perl - SECS <reports.pl`. Core Perl only (perl-base), no privilege. It listens on a free port,
# tells `listening ADDRESS:PORT`, answers each request with 204 and prints its body on a line:
#
#   body {...}
#
# HTTP/2 over cleartext with prior knowledge (RFC 9113). The headers are not read.
use strict;
use warnings;
use IO::Socket::INET;

$| = 1;
$SIG{PIPE} = 'IGNORE';
alarm(shift // die "usage: SECS\n"); # it ends itself when nobody else does
my $listener = IO::Socket::INET->new(LocalAddr => '0.0.0.0', Listen => 16) or die "no listener: $!\n";
my ($address) = split ' ', `hostname -i`;
print "listening $address:", $listener->sockport, "\n";

sub frame { my ($type, $flags, $stream, $data) = @_;
    return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data;
}
sub request { my ($c, $stream) = @_;
    my $body = delete $c->{body}{$stream} // '';
    $body =~ s/\s*\n\s*/ /g;
    print "body $body\n";
    syswrite $c->{socket}, frame(1, 5, $stream, "\x89"); # :status 204, of the static table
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
        elsif ($type == 0) {
            my $pad = $flags & 8 ? ord substr $data, 0, 1, '' : 0;
            $c->{body}{$stream} .= substr $data, 0, length($data) - $pad;
            request($c, $stream) if $flags & 1;
        }
        elsif ($type == 1 && $flags & 1) { request($c, $stream) } # no body
    }
    return 1;
}

my %connection;
while (1) {
    my $ready = '';
    vec($ready, $_, 1) = 1 for fileno $listener, keys %connection;
    next if select($ready, undef, undef, undef) < 1;
    for my $n (grep { vec $ready, $_, 1 } keys %connection) {
        next if serve($connection{$n});
        close((delete $connection{$n})->{socket});
    }
    next unless vec $ready, fileno $listener, 1;
    my $socket = $listener->accept or next;
    $connection{ fileno $socket } = { socket => $socket, in => '' };
    syswrite $socket, frame(4, 0, 0, '');
}
