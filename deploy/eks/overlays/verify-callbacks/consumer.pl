#!/usr/bin/perl
# The listeners of the consumer, with the certificate files that an NF has for the NRF
# (NEXTGCORE_NRF_TLS_*). HTTP/2 (RFC 9113) on
#
#   7781 to 7786   with TLS, for a client that has a certificate of the CA
#   7791 to 7796   in clear, with prior knowledge
#
# Each request is answered with 204, and is a line of the log: `got PORT BODY`. The headers are
# not read, so there is no HPACK here. Perl is that of the NF images (perl-base), which has no
# TLS: `openssl s_server` does it, one process for each port and connection. It writes the
# subject of the client's certificate in pieces, so its lines come to the log through this one:
# two processes would mix theirs.
use strict;
use warnings;
use IO::Socket::INET;
use Socket qw(AF_UNIX SOCK_STREAM PF_UNSPEC);

$| = 1;
$SIG{PIPE} = 'IGNORE';
my ($ca, $cert, $key) = map { $ENV{"NEXTGCORE_NRF_TLS_$_"} // die "no $_\n" } qw(CA CLIENT_CERT CLIENT_KEY);
my $base = $ENV{VERIFY_BASE} // 7780; # another one only in the self-test
my @tls = map { $base + $_ } 1 .. 6;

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
        syswrite $c->{socket}, $OPEN;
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
            print "got $c->{port} $body\n";
            syswrite $c->{socket}, frame(1, 5, $stream, "\x89"); # :status 204
        }
    }
    return 1;
}

my %connection;
sub taken { # PORT SOCKET [PID]
    my ($port, $socket, $pid) = @_;
    $connection{ fileno $socket } = { port => $port, socket => $socket, pid => $pid, in => '' };
}
sub with_tls { # PORT: a process that takes one connection there; what is in it is on our socket
    my ($port) = @_;
    socketpair(my $ours, my $its, AF_UNIX, SOCK_STREAM, PF_UNSPEC) or die "no socket: $!\n";
    pipe(my $said, my $says) or die "no pipe: $!\n";
    my $pid = fork // die "no process: $!\n";
    if (!$pid) {
        $SIG{TERM} = 'DEFAULT';
        open(STDIN, '<&', $its) && open(STDOUT, '>&', $its) && open(STDERR, '>&', $says) or die "no socket: $!\n";
        exec 'openssl', 's_server', '-accept', $port, '-naccept', 1, '-quiet', '-alpn', 'h2',
            '-cert', $cert, '-key', $key, '-CAfile', $ca, '-Verify', 3, '-verify_return_error';
        die "no openssl: $!\n";
    }
    close $its;
    close $says;
    taken($port, $ours, $pid);
    $connection{ fileno $said } = { said => $said, in => '' };
}
sub relay { # CONNECTION: the whole lines that openssl has written; false when it is over
    my ($c) = @_;
    my $more = sysread $c->{said}, $c->{in}, 65536, length $c->{in};
    $c->{in} .= "\n" if !$more && length $c->{in};
    print $1 while $c->{in} =~ s/\A(.*\n)//;
    return $more;
}

$SIG{TERM} = sub { kill 'TERM', grep { $_ } map { $_->{pid} } values %connection; exit };

my %server;
for my $port (map { $_ + 10 } @tls) {
    my $s = IO::Socket::INET->new(LocalPort => $port, Listen => 16, ReuseAddr => 1) or die "no listener: $!\n";
    $server{ fileno $s } = { port => $port, socket => $s };
}
with_tls($_) for @tls;
print "the consumer listens\n";
while (1) {
    my $ready = '';
    vec($ready, $_, 1) = 1 for keys %server, keys %connection;
    next if select($ready, undef, undef, undef) < 1;
    for my $n (grep { vec $ready, $_, 1 } keys %connection) {
        my $c = $connection{$n};
        if ($c->{said}) {
            relay($c) or delete $connection{$n};
            next;
        }
        next if serve($c);
        delete $connection{$n};
        close $c->{socket};
        next if !$c->{pid};
        waitpid $c->{pid}, 0;
        select undef, undef, undef, 0.2; # not a busy loop if openssl cannot start
        with_tls($c->{port});
    }
    for my $n (grep { vec $ready, $_, 1 } keys %server) {
        my $s = $server{$n}{socket}->accept or next;
        taken($server{$n}{port}, $s);
    }
}
