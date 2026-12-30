#!/usr/bin/perl
# The data network of verify-charging-aaa and what its UE does there, run inside a pod as
# `perl - MODE ... <net.pl`. Core Perl only (perl-base), which the images of the UPF and the UE have.
#
# In the UPF's pod, whose loopback interface has the three addresses of the data network:
#   hosts                      starts the servers and goes on without this process: a DNS server, a
#                              web server on the ports 80 and 443, a page on port 8080, and a
#                              counter for the datagrams of `send`
#   report RUN                 `RECEIVED IN-A-ROW`: how many datagrams of the run came, and how many
#                              of them before the first gap
#   ask ADDRESS N              how many answers come to N datagrams for `behind`
#   stop                       ends the servers
# In the UE's pod, through the interface of its session:
#   send RUN FROM TO RATE PORT the datagrams FROM to TO of a run, RATE each second. Each is an IP
#                              packet of 1000 octets
#   get HOST PORT              the status of `GET /`, and where a redirection goes; `none` without
#                              an answer. A name is looked up first
#   lookup NAME                its address, or `none`
#   open HOST PORT             `yes` when a TCP connection is made, else `no`
#   behind ADDRESS             a host behind the UE, which has this address: it sends back what comes
#                              from the session for 30 s, without this process
use strict;
use warnings;
use Socket;
use IO::Socket::INET;
use POSIX ();

$| = 1;
my ($WEB, $PAGE, $DNS) = $ENV{NET_ADDRESSES} ? split /,/, $ENV{NET_ADDRESSES} : qw(192.0.2.80 192.0.2.10 192.0.2.53);
my %ADDRESS = ('web.example' => $WEB, 'page.example' => $PAGE);
# Another one for a run without the rights for the well-known ports.
my $SHIFT = $ENV{NET_PORT_SHIFT} // 0;
my ($IFACE, $PID) = ($ENV{NET_IFACE} // 'uesimtun0', $ENV{NET_PID} // '/tmp/net.pid');
my @COUNTED = (5004, 5005);
my $BEHIND = 5006;
use constant { PAYLOAD => 972, BIND_TO_DEVICE => 25, PATIENCE => 4 };
my ($mode, @args) = @ARGV;

sub now { return (POSIX::times())[0] / POSIX::sysconf(POSIX::_SC_CLK_TCK()) } # seconds, by 1/100
sub ready { # SOCKET SECS: whether there is something to read
    vec(my $r = '', fileno $_[0], 1) = 1;
    return 0 < select $r, undef, undef, $_[1];
}

# --- in the UPF's pod -------------------------------------------------------------------------
sub stop {
    open my $f, '<', $PID or return;
    my $pid = <$f>;
    unlink $PID;
    kill TERM => $pid if ($pid // '') =~ /^\d+$/;
}
sub answer_dns { # QUERY: the answer, an address or NXDOMAIN
    my ($q) = @_;
    return unless length $q > 16;
    my ($at, @labels) = 12;
    while ((my $n = ord substr $q, $at, 1) && $at < length $q) { push @labels, substr $q, $at + 1, $n; $at += 1 + $n }
    my $question = substr $q, 12, $at + 5 - 12;
    my $address = $ADDRESS{ lc join '.', @labels };
    my $is_a = $address && unpack('n', substr $question, -4, 2) == 1;
    return substr($q, 0, 2) . pack('n5', $address ? 0x8180 : 0x8183, 1, $is_a ? 1 : 0, 0, 0) . $question
        . ($is_a ? pack('nnnNn', 0xC00C, 1, 1, 1, 4) . inet_aton($address) : '');
}
sub away { # goes on without this process, which has the ID of the other one
    defined(my $pid = fork) or die "no process: $!\n";
    return $pid if $pid;
    POSIX::setsid();
    open STDIN, '<', '/dev/null'; open STDOUT, '>', '/dev/null'; open STDERR, '>', '/dev/null';
    return 0;
}
sub hosts {
    stop();
    my $udp = sub { IO::Socket::INET->new(Proto => 'udp', LocalAddr => $_[0], LocalPort => $_[1] + $SHIFT, ReuseAddr => 1) || die "no port $_[1]: $!\n" };
    my $tcp = sub { IO::Socket::INET->new(Proto => 'tcp', LocalAddr => $_[0], LocalPort => $_[1] + $SHIFT, ReuseAddr => 1, Listen => 16) || die "no port $_[1]: $!\n" };
    my %is = map { (fileno $_->[0]) => $_ } [$udp->($DNS, 53), 'dns'], (map { [$udp->($WEB, $_), 'count'] } @COUNTED),
        [$tcp->($WEB, 80), 'web'], [$tcp->($WEB, 443), 'nothing'], [$tcp->($PAGE, 8080), 'page'];
    setsockopt $_->[0], SOL_SOCKET, SO_RCVBUF, 4 << 20 for grep { $_->[1] eq 'count' } values %is;
    if (my $pid = away()) {
        open my $f, '>', $PID or die "$PID: $!\n";
        print $f $pid;
        close $f;
        print "ready\n";
        return;
    }
    $SIG{PIPE} = 'IGNORE';
    my (%came, %row);
    while (1) {
        my $r = '';
        vec($r, $_, 1) = 1 for keys %is;
        next unless 0 < select $r, undef, undef, undef;
        for my $n (grep { vec $r, $_, 1 } keys %is) {
            my ($s, $what) = @{ $is{$n} };
            if ($what eq 'dns' || $what eq 'count') {
                defined(my $from = recv $s, my $data, 2048, 0) or next;
                if ($what eq 'dns') { my $a = answer_dns($data); send $s, $a, 0, $from if $a }
                elsif ($data =~ /^report (\S+)/) { send $s, join(' ', $came{$1} // 0, $row{$1} // 0), 0, $from }
                elsif ($data =~ /^(\S+) (\d+) /) { $came{$1}++; $row{$1}++ if $2 == ($row{$1} // 0) + 1 }
                next;
            }
            my $c = $s->accept or next;
            if ($what ne 'nothing' && ready($c, 1) && sysread $c, my $request, 4096) {
                syswrite $c, "HTTP/1.1 200 OK\r\nContent-Length: " . length($what) . "\r\nConnection: close\r\n\r\n$what";
            }
            close $c;
        }
    }
}
sub report {
    my $s = IO::Socket::INET->new(Proto => 'udp', PeerAddr => $WEB, PeerPort => $COUNTED[0] + $SHIFT) or die "$!\n";
    $s->send("report $_[0]");
    ready($s, 2) && defined $s->recv(my $said, 100) or die "the counter does not answer\n";
    print "$said\n";
}
sub ask {
    my ($address, $n) = @_;
    my $s = IO::Socket::INET->new(Proto => 'udp', LocalAddr => $WEB, PeerAddr => $address, PeerPort => $BEHIND + $SHIFT) or die "$!\n";
    my $back = 0;
    for (1 .. $n) {
        $s->send("asked $_");
        $back++ if ready($s, 0.5) && defined $s->recv(my $said, 100);
    }
    return $back;
}

# --- in the UE's pod --------------------------------------------------------------------------
sub through { # TYPE PROTOCOL: a socket whose packets go through the session
    my ($type, $protocol) = @_;
    socket my $s, PF_INET, $type, getprotobyname_of($protocol) or die "no socket: $!\n";
    $IFACE eq '-' or setsockopt $s, SOL_SOCKET, BIND_TO_DEVICE, "$IFACE\0" or die "not through $IFACE: $!\n";
    return $s;
}
sub getprotobyname_of { return { tcp => 6, udp => 17 }->{ $_[0] } } # the images have no /etc/protocols
sub to { return pack_sockaddr_in($_[1] + $SHIFT, inet_aton($_[0])) }

sub lookup {
    my ($name) = @_;
    return $name if $name =~ /^[\d.]+$/;
    my $s = through(SOCK_DGRAM, 'udp');
    for (1, 2) {
        send $s, pack('n6', 4242, 0x0100, 1, 0, 0, 0) . join('', map { chr(length $_) . $_ } split /\./, $name) . pack('Cnn', 0, 1, 1), 0, to($DNS, 53);
        next unless ready($s, PATIENCE / 2) && defined recv $s, my $a, 512, 0;
        return unpack('n', substr $a, 6, 2) ? inet_ntoa(substr $a, -4) : undef;
    }
    return;
}
sub connected { # HOST PORT: the socket, if the other end takes it
    my ($host, $port) = @_;
    my $s = through(SOCK_STREAM, 'tcp');
    $SIG{ALRM} = sub { die "no answer\n" };
    my $done = eval { alarm PATIENCE; my $ok = connect $s, to($host, $port); alarm 0; $ok };
    alarm 0;
    return $done ? $s : undef;
}
sub get {
    my ($host, $port) = @_;
    my $address = lookup($host) or return 'none';
    my $s = connected($address, $port) or return 'none';
    syswrite $s, "GET / HTTP/1.1\r\nHost: $host\r\nConnection: close\r\n\r\n";
    my $text = '';
    while ($text !~ /\r\n\r\n/ && ready($s, PATIENCE)) { sysread $s, $text, 4096, length $text or last }
    my ($status) = $text =~ m{^HTTP/1\.[01] (\d+)} or return 'none';
    return $text =~ /^Location: *(\S+)/im ? "$status:$1" : $status;
}
sub behind {
    my $s = through(SOCK_DGRAM, 'udp');
    bind $s, to($_[0], $BEHIND) or die "not this address: $!\n";
    return print "ready\n" if away();
    my $end = now() + 30;
    while ((my $left = $end - now()) > 0) {
        next unless ready($s, $left) && defined(my $from = recv $s, my $data, 100, 0);
        send $s, $data, 0, $from;
    }
}
sub send_run {
    my ($run, $from, $to, $rate, $port) = @_;
    my $s = through(SOCK_DGRAM, 'udp');
    my ($at, $sent) = (to($WEB, $port), 0);
    # 20 times a second, by a clock: a pod that waits for its CPU catches up afterwards.
    my $begun = now();
    for my $n ($from .. $to) {
        select undef, undef, undef, 0.05 while $n - $from >= $rate * (now() - $begun + 0.05);
        $sent++ if defined send $s, pack('A' . PAYLOAD, "$run $n "), 0, $at;
    }
    return "sent $sent";
}

if ($mode eq 'hosts') { hosts() }
elsif ($mode eq 'stop') { stop() }
elsif ($mode eq 'report') { report(@args) }
elsif ($mode eq 'ask') { print ask(@args), "\n" }
elsif ($mode eq 'behind') { behind(@args) }
elsif ($mode eq 'send') { print send_run(@args), "\n" }
elsif ($mode eq 'get') { print get(@args), "\n" }
elsif ($mode eq 'lookup') { print lookup(@args) // 'none', "\n" }
elsif ($mode eq 'open') { print connected(@args) ? 'yes' : 'no', "\n" }
else { die "no mode $mode\n" }
