#!/usr/bin/perl
# The PEMC and the application server of verify-pin, as a receiver on 127.0.0.1: HTTP/2 over
# cleartext with prior knowledge (RFC 9113), in the Perl of the NF images (perl-base). The body
# of each request is a line of the log after `got `. The answer is {"response": "ACCEPT"}, and
# REJECT to one about the application session `refused`. The headers are not read, so there is
# no HPACK here. An argument is another port than 7780.
use strict;
use warnings;
use IO::Socket::INET;

$| = 1;
my $port = shift // 7780;
my $server = IO::Socket::INET->new(LocalAddr => '127.0.0.1', LocalPort => $port, Listen => 64, ReuseAddr => 1)
    or die "no listener: $!\n";
print "the peer listens on ", $server->sockport, "\n";

sub frame { my ($type, $flags, $stream, $data) = @_;
    return substr(pack('N', length $data), 1) . pack('CCN', $type, $flags, $stream) . $data;
}
# SETTINGS and a WINDOW_UPDATE: windows that do not close in a run.
my $OPEN = frame(4, 0, 0, pack 'nN', 4, 0x7FFFFFFF) . frame(8, 0, 0, pack 'N', 0x7FFF0000);

sub serve { # CONNECTION: false when it is over
    my ($c) = @_;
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
            if ($flags & 8) { my $pad = ord substr $data, 0, 1, ''; substr $data, -$pad, $pad, '' if $pad }
            $c->{body}{$stream} .= $data;
        }
        if ($type <= 1 && $flags & 1) { # DATA or HEADERS, the last of the request
            my $body = delete $c->{body}{$stream} // 'null';
            $body =~ s/\s+/ /g;
            print "got $body\n";
            my $word = $body =~ /"applicationSessionId": ?"refused"/ ? 'REJECT' : 'ACCEPT';
            syswrite $c->{socket}, frame(1, 4, $stream, "\x88") # :status 200
                . frame(0, 1, $stream, qq({"response":"$word"}));
        }
    }
    return 1;
}

$SIG{PIPE} = 'IGNORE';
my %connection;
while (1) {
    my $ready = '';
    vec($ready, fileno $_, 1) = 1 for $server, map { $_->{socket} } values %connection;
    next if select($ready, undef, undef, undef) < 1;
    for my $c (values %connection) {
        my $n = fileno $c->{socket};
        next if !vec($ready, $n, 1) || serve($c);
        delete $connection{$n};
        close $c->{socket};
    }
    if (vec $ready, fileno $server, 1) {
        my $s = $server->accept or next;
        $connection{ fileno $s } = { socket => $s, in => '' };
        syswrite $s, $OPEN;
    }
}
